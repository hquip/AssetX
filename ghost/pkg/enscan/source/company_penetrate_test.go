package enscansource

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/enscan/common"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/tidwall/gjson"
)

// mockScanner 实现 enscaniface.ENScan，用于离线验证 penetrateEquity 的 BFS 逻辑。
// holds[pid] / icp[pid] 给出各父公司的控股企业列表 / ICP 域名列表（JSON 数组串）。
type mockScanner struct {
	holds    map[string]string            // pid -> holds JSON array
	icp      map[string]string            // pid -> icp JSON array
	fields   map[string]map[string]string // field -> pid -> JSON array（app/wechat/weibo 等）
	enMap    map[string]*common.EnsGo     // 非 nil 时覆盖默认 GetENMap（用于验证字段支持/跳过）
	holdsErr map[string]error             // pid -> holds 查询返回的错误（模拟风控/断连熔断）
}

func (m *mockScanner) AdvanceFilter(name string) ([]gjson.Result, error) { return nil, nil }
func (m *mockScanner) GetEnsD() common.ENsD                              { return common.ENsD{} }
func (m *mockScanner) GetCompanyBaseInfoById(pid string) (gjson.Result, map[string]*common.EnsGo) {
	return gjson.Result{}, nil
}
func (m *mockScanner) GetENMap() map[string]*common.EnsGo {
	if m.enMap != nil {
		return m.enMap
	}
	return map[string]*common.EnsGo{
		"holds": {Name: "holds"},
		"icp":   {Name: "icp"},
	}
}

// GetInfoByPage 按 em.Name 区分 holds/icp 及其它字段(app/wechat/weibo)，按 pid 取对应数据；
// 第 2 页起返回空以终止分页。
func (m *mockScanner) GetInfoByPage(pid string, page int, em *common.EnsGo) (common.InfoPage, error) {
	info := common.InfoPage{Page: 100}
	if page > 1 {
		return info, nil
	}
	var raw string
	switch em.Name {
	case "holds":
		if m.holdsErr != nil {
			if err, ok := m.holdsErr[pid]; ok {
				return info, err
			}
		}
		raw = m.holds[pid]
	case "icp":
		raw = m.icp[pid]
	default:
		if m.fields != nil {
			raw = m.fields[em.Name][pid]
		}
	}
	if raw == "" {
		return info, nil
	}
	info.Data = gjson.Parse(raw).Array()
	return info, nil
}

func newPenetrateSource(cfg map[string]any) *CompanySource {
	s := NewAiqicha()
	if cfg != nil {
		_ = s.SetConfig(cfg)
	}
	return s
}

// 收集资产里的 related_company（控股关系）与 Domain（采集到的子公司域名），便于断言。
func collectNamesAndDomains(assets []*models.Asset) (rel map[string]*models.Asset, domains []string) {
	rel = map[string]*models.Asset{}
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Domain != "" {
			domains = append(domains, a.Domain)
		}
		if n := a.Raw["related_company"]; n != "" && a.Domain == "" {
			rel[n] = a
		}
	}
	return rel, domains
}

// 比例过滤 + 层级/母公司标记：低于阈值过滤，未知比例保留。
func TestPenetrateEquity_RatioFilterAndLevel(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子公司A","pid":"P1","proportion":"60"},
			        {"entName":"子公司B","pid":"P2","proportion":"30"},
			        {"entName":"子公司C","pid":"P3"}]`,
		},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":   2,
		"equity_collect": false, // 本例只验证关系与过滤，不查 icp
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "母公司", &assets, seen, 100)
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	rel, _ := collectNamesAndDomains(assets)
	if _, ok := rel["子公司A"]; !ok {
		t.Errorf("60%% 子公司应保留")
	}
	if _, ok := rel["子公司B"]; ok {
		t.Errorf("30%% 子公司应被 min_ratio=50 过滤")
	}
	cC, ok := rel["子公司C"]
	if !ok {
		t.Errorf("比例未知的子公司应保留")
	}
	if cC != nil {
		if cC.Raw["hold_level"] != "2" {
			t.Errorf("二级子公司 hold_level 应为 2，得 %q", cC.Raw["hold_level"])
		}
		if cC.Raw["parent_company"] != "母公司" {
			t.Errorf("parent_company 应为母公司，得 %q", cC.Raw["parent_company"])
		}
	}
}

// 多层穿透 + 防环：depth=3 递归到孙公司；自环 pid 不重复穿透且不重复产出。
func TestPenetrateEquity_MultiLevelAndCycle(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"二级","pid":"P1","proportion":"60"}]`,
			"P1": `[{"entName":"三级","pid":"P2","proportion":"80"},
			        {"entName":"二级","pid":"P1","proportion":"60"}]`, // 自环回 P1
		},
	}
	s := newPenetrateSource(map[string]any{"equity_depth": 3, "equity_collect": false})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)
	rel, _ := collectNamesAndDomains(assets)
	if _, ok := rel["二级"]; !ok {
		t.Errorf("应含二级子公司")
	}
	third, ok := rel["三级"]
	if !ok {
		t.Errorf("depth=3 应穿透到三级(孙公司)")
	}
	if third != nil && third.Raw["hold_level"] != "3" {
		t.Errorf("三级 hold_level 应为 3，得 %q", third.Raw["hold_level"])
	}
	// 自环不应让"二级"重复出现（同 Key 被 seen 去重）
	count := 0
	for _, a := range assets {
		if a.Raw["related_company"] == "二级" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("自环导致二级重复产出 %d 次，应为 1", count)
	}
}

// budget 封顶：max_subsidiaries 限制累计处理的子公司数。
func TestPenetrateEquity_Budget(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"A","pid":"P1","proportion":"60"},
			        {"entName":"B","pid":"P2","proportion":"60"},
			        {"entName":"C","pid":"P3","proportion":"60"}]`,
		},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":     2,
		"equity_collect":   false,
		"max_subsidiaries": 1, // 只允许处理 1 个子公司
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)
	rel, _ := collectNamesAndDomains(assets)
	if len(rel) != 1 {
		t.Errorf("budget=1 应只处理 1 个子公司，得 %d 个 (%v)", len(rel), rel)
	}
}

// equity_collect：采集子公司 ICP 域名，产出带 Domain 的资产（自动进采集链）。
func TestPenetrateEquity_CollectDomains(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子公司A","pid":"P1","proportion":"60"}]`,
		},
		icp: map[string]string{
			"P1": `[{"domain":"suba.com"}]`,
		},
	}
	s := newPenetrateSource(map[string]any{"equity_depth": 2, "equity_collect": true})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)
	_, domains := collectNamesAndDomains(assets)
	found := false
	for _, d := range domains {
		if d == "suba.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("应采集到子公司 ICP 域名 suba.com，得 domains=%v", domains)
	}
}

// ctx 取消：已取消的 ctx 不产出、不 panic。
func TestPenetrateEquity_ContextCanceled(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{"P0": `[{"entName":"A","pid":"P1","proportion":"60"}]`},
	}
	s := newPenetrateSource(map[string]any{"equity_depth": 2})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var assets []*models.Asset
	seen := map[string]struct{}{}
	s.penetrateEquity(ctx, sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)
	if len(assets) != 0 {
		t.Errorf("ctx 已取消不应产出资产，得 %d 条", len(assets))
	}
}

// 格式误判暴露：holds 返回子公司但比例是小数(0.6=60%)，被 min_ratio=50 全部误滤。
// 此时应追加可见 warn（而非静默空表），提示比例字段疑似小数格式。
func TestPenetrateEquity_DecimalRatioWarns(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			// 三个子公司真实持股 60%/80%/51%，但接口返回小数 → 全部 <1 → 全被 min_ratio=50 滤掉。
			"P0": `[{"entName":"子A","pid":"P1","proportion":"0.6"},
			        {"entName":"子B","pid":"P2","proportion":"0.8"},
			        {"entName":"子C","pid":"P3","proportion":"0.51"}]`,
		},
	}
	s := newPenetrateSource(map[string]any{"equity_depth": 2, "equity_collect": false})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "母公司", &assets, seen, 100)

	if len(assets) != 0 {
		t.Fatalf("小数比例应全被过滤，得 %d 条资产", len(assets))
	}
	found := false
	for _, e := range errs {
		if strings.Contains(e, "疑似小数格式") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("全部子公司被小于1的比例滤空时应追加格式警告，实际 errs=%v", errs)
	}
}

// 正常整数比例不应触发格式警告（避免误报）。
func TestPenetrateEquity_IntegerRatioNoWarn(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子A","pid":"P1","proportion":"30"}]`, // 30<50 被滤，但 30>=1 不是小数嫌疑
		},
	}
	s := newPenetrateSource(map[string]any{"equity_depth": 2, "equity_collect": false})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "母公司", &assets, seen, 100)
	for _, e := range errs {
		if strings.Contains(e, "疑似小数格式") {
			t.Fatalf("整数比例(30)被阈值过滤属正常，不应触发格式警告：%q", e)
		}
	}
}

// equityCollectFields：默认只采 icp（向后兼容）；可配置多字段；自动跳过 holds 及源不支持字段。
func TestEquityCollectFields(t *testing.T) {
	// 该源 enMap 支持 icp/app/wechat，但不支持 weibo。
	enMap := map[string]*common.EnsGo{
		"holds":  {Name: "holds"},
		"icp":    {Name: "icp"},
		"app":    {Name: "app"},
		"wechat": {Name: "wechat"},
	}

	// 1) 未配置 → 默认仅 icp。
	def := newPenetrateSource(nil)
	if got := def.equityCollectFields(enMap); len(got) != 1 || got[0] != "icp" {
		t.Errorf("默认应仅采 icp，得 %v", got)
	}

	// 2) 配置多字段：icp/app/wechat 保留；holds 剔除；weibo 源不支持自动跳过。
	multi := newPenetrateSource(map[string]any{
		"equity_collect_fields": []any{"icp", "app", "holds", "wechat", "weibo"},
	})
	got := multi.equityCollectFields(enMap)
	want := map[string]bool{"icp": true, "app": true, "wechat": true}
	if len(got) != len(want) {
		t.Fatalf("应保留 icp/app/wechat 三个字段，得 %v", got)
	}
	for _, f := range got {
		if !want[f] {
			t.Errorf("字段 %q 不应出现（holds/不支持字段应被剔除），得 %v", f, got)
		}
	}
}

// 多字段穿透采集：equity_collect_fields=[icp,app,wechat] 时对子公司一并采域名/APP/公众号。
func TestPenetrateEquity_CollectMultiFields(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子公司A","pid":"P1","proportion":"60"}]`,
		},
		icp: map[string]string{
			"P1": `[{"domain":"suba.com"}]`,
		},
		fields: map[string]map[string]string{
			"app":    {"P1": `[{"name":"子公司APP"}]`},
			"wechat": {"P1": `[{"name":"子公司公众号"}]`},
		},
		enMap: map[string]*common.EnsGo{
			"holds":  {Name: "holds"},
			"icp":    {Name: "icp"},
			"app":    {Name: "app"},
			"wechat": {Name: "wechat"},
		},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":          2,
		"equity_collect":        true,
		"equity_collect_fields": []any{"icp", "app", "wechat"},
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)

	// 断言：域名 + APP + 公众号资产都采到了，且都带层级/母公司标记。
	var gotDomain, gotApp, gotWechat bool
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Domain == "suba.com" {
			gotDomain = true
			if a.Raw["hold_level"] != "2" || a.Raw["parent_company"] != "root" {
				t.Errorf("子公司域名应带 hold_level=2/parent_company=root，得 %v", a.Raw)
			}
		}
		for _, tag := range a.Tags {
			if tag == "app" {
				gotApp = true
			}
			if tag == "wechat" {
				gotWechat = true
			}
		}
	}
	if !gotDomain {
		t.Errorf("应采集到子公司 ICP 域名 suba.com")
	}
	if !gotApp {
		t.Errorf("应采集到子公司 APP 资产")
	}
	if !gotWechat {
		t.Errorf("应采集到子公司公众号资产")
	}
}

// isBlockingError：命中风控/Cookie失效/断连特征串为 true；普通错误(超时/解析失败)为 false。
func TestIsBlockingError(t *testing.T) {
	blocking := []string{
		"【AQC】请求被拦截或断连(空响应)，疑似验证码风控: pid=P1 api=x",
		"holds page 1: 触发百度图形验证码",
		"跳转 wappass.baidu.com/static/captcha",
		"【TYC】需要更新Cookie",
		"Cookie失效请重新获取",
		"429请求被拦截",
		"nologin",
	}
	for _, m := range blocking {
		if !isBlockingError(m) {
			t.Errorf("应判为致命(被拦截)错误：%q", m)
		}
	}
	nonBlocking := []string{
		"icp page 2: context deadline exceeded",
		"holds page 1: 无法解析页面数据",
		"connection reset by peer",
		"",
	}
	for _, m := range nonBlocking {
		if isBlockingError(m) {
			t.Errorf("不应判为致命错误(会误熔断)：%q", m)
		}
	}
}

// 熔断：holds 查询连续 3 次被拦截(风控 error) → 中止穿透，返回已采资产 + 熔断说明。
func TestPenetrateEquity_FailFastTrips(t *testing.T) {
	blockErr := errors.New("【AQC】请求被拦截或断连(空响应)，疑似验证码风控")
	sc := &mockScanner{
		// 根公司有 3 个子公司待穿透，但每个子公司的 holds 查询都被拦截。
		holds: map[string]string{
			"P0": `[{"entName":"子A","pid":"P1","proportion":"60"},
			        {"entName":"子B","pid":"P2","proportion":"60"},
			        {"entName":"子C","pid":"P3","proportion":"60"}]`,
		},
		holdsErr: map[string]error{"P1": blockErr, "P2": blockErr, "P3": blockErr},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":     3, // 允许下钻，才会对 P1/P2/P3 发 holds 查询
		"equity_collect":   false,
		"equity_fail_fast": 3,
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "母公司", &assets, seen, 100)

	// 三个一级子公司(P1/P2/P3)本身仍应作为控股关系被采到(它们来自 P0 的 holds，未被拦截)。
	if len(assets) != 3 {
		t.Fatalf("熔断前已采到的 3 个子公司关系应保留，得 %d 条", len(assets))
	}
	found := false
	for _, e := range errs {
		if strings.Contains(e, "已熔断中止") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("连续 3 次被拦截应触发熔断说明，实际 errs=%v", errs)
	}
}

// 熔断阈值内的偶发拦截 + 之后成功 → 计数清零，不熔断。
func TestPenetrateEquity_FailFastResetsOnSuccess(t *testing.T) {
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子A","pid":"P1","proportion":"60"},
			        {"entName":"子B","pid":"P2","proportion":"60"}]`,
			"P1": `[{"entName":"孙A","pid":"P3","proportion":"60"}]`, // P1 下钻成功(清零)
			"P2": `[{"entName":"孙B","pid":"P4","proportion":"60"}]`,
		},
		// 只有 P1 被拦截一次；P2 正常。fail_fast=3 不应触发。
		holdsErr: map[string]error{"P1": errors.New("触发百度图形验证码")},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":     3,
		"equity_collect":   false,
		"equity_fail_fast": 3,
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "母公司", &assets, seen, 100)
	for _, e := range errs {
		if strings.Contains(e, "已熔断中止") {
			t.Fatalf("单次偶发拦截且后续成功不应熔断，errs=%v", errs)
		}
	}
	// P2 成功下钻应采到孙B。
	rel, _ := collectNamesAndDomains(assets)
	if _, ok := rel["孙B"]; !ok {
		t.Errorf("P2 分支未被拦截，应下钻采到孙B，得 %v", assets)
	}
}

// 未知比例严格模式：equity_keep_unknown_ratio=false 时，比例未知的下级企业被滤除。
func TestPenetrateEquity_StrictUnknownRatio(t *testing.T) {
	holds := map[string]string{
		"P0": `[{"entName":"子A","pid":"P1","proportion":"60"},
		        {"entName":"子B","pid":"P2"}]`, // 子B 无比例(未知)
	}
	// 默认(保留未知)：子A、子B 都在。
	sKeep := newPenetrateSource(map[string]any{"equity_depth": 2, "equity_collect": false})
	scKeep := &mockScanner{holds: holds}
	var aKeep []*models.Asset
	sKeep.penetrateEquity(context.Background(), scKeep, scKeep.GetENMap(), "P0", "母", &aKeep, map[string]struct{}{}, 100)
	relKeep, _ := collectNamesAndDomains(aKeep)
	if _, ok := relKeep["子B"]; !ok {
		t.Errorf("默认应保留比例未知的子B")
	}

	// 严格模式：子B 被滤除，只留已知比例达标的子A。
	sStrict := newPenetrateSource(map[string]any{
		"equity_depth":              2,
		"equity_collect":            false,
		"equity_keep_unknown_ratio": false,
	})
	scStrict := &mockScanner{holds: holds}
	var aStrict []*models.Asset
	sStrict.penetrateEquity(context.Background(), scStrict, scStrict.GetENMap(), "P0", "母", &aStrict, map[string]struct{}{}, 100)
	relStrict, _ := collectNamesAndDomains(aStrict)
	if _, ok := relStrict["子B"]; ok {
		t.Errorf("严格模式应滤除比例未知的子B，得 %v", aStrict)
	}
	if _, ok := relStrict["子A"]; !ok {
		t.Errorf("严格模式仍应保留比例已知达标的子A")
	}
}

// invest 穿透方向：默认不穿 invest；开启 equity_penetrate_invest 后 invest 关系也纳入穿透。
func TestPenetrateEquity_InvestDirection(t *testing.T) {
	enMap := map[string]*common.EnsGo{
		"holds":  {Name: "holds"},
		"invest": {Name: "invest"},
		"icp":    {Name: "icp"},
	}
	newSc := func() *mockScanner {
		return &mockScanner{
			holds: map[string]string{"P0": `[{"entName":"控股子","pid":"P1","proportion":"60"}]`},
			fields: map[string]map[string]string{
				"invest": {"P0": `[{"entName":"投资子","pid":"P2","regRate":"70"}]`},
			},
			enMap: enMap,
		}
	}

	// 默认：不穿 invest，只采到控股子。
	scDef := newSc()
	sDef := newPenetrateSource(map[string]any{"equity_depth": 2, "equity_collect": false})
	var aDef []*models.Asset
	sDef.penetrateEquity(context.Background(), scDef, enMap, "P0", "母", &aDef, map[string]struct{}{}, 100)
	relDef, _ := collectNamesAndDomains(aDef)
	if _, ok := relDef["控股子"]; !ok {
		t.Errorf("应采到 holds 控股子")
	}
	if _, ok := relDef["投资子"]; ok {
		t.Errorf("默认不应穿透 invest，投资子不该出现，得 %v", aDef)
	}

	// 开启：invest 也纳入，两者都采到。
	scInv := newSc()
	sInv := newPenetrateSource(map[string]any{
		"equity_depth":            2,
		"equity_collect":          false,
		"equity_penetrate_invest": true,
	})
	var aInv []*models.Asset
	sInv.penetrateEquity(context.Background(), scInv, enMap, "P0", "母", &aInv, map[string]struct{}{}, 100)
	relInv, _ := collectNamesAndDomains(aInv)
	if _, ok := relInv["控股子"]; !ok {
		t.Errorf("开启后仍应采到 holds 控股子")
	}
	if _, ok := relInv["投资子"]; !ok {
		t.Errorf("开启 equity_penetrate_invest 后应穿透 invest 采到投资子，得 %v", aInv)
	}
}

// 并发采集：equity_concurrency>1 时对多个子公司并发采 collectFields，结果应与串行一致(无竞态)。
// 用 -race 运行以验证 assets/seen merge 无数据竞争。
func TestPenetrateEquity_ConcurrentCollect(t *testing.T) {
	// 根公司有 3 个达标子公司，各自有独立 icp 域名。
	sc := &mockScanner{
		holds: map[string]string{
			"P0": `[{"entName":"子A","pid":"P1","proportion":"60"},
			        {"entName":"子B","pid":"P2","proportion":"60"},
			        {"entName":"子C","pid":"P3","proportion":"60"}]`,
		},
		icp: map[string]string{
			"P1": `[{"domain":"a.com"}]`,
			"P2": `[{"domain":"b.com"}]`,
			"P3": `[{"domain":"c.com"}]`,
		},
	}
	s := newPenetrateSource(map[string]any{
		"equity_depth":       2,
		"equity_collect":     true,
		"equity_concurrency": 3, // 并发采集
	})
	var assets []*models.Asset
	seen := map[string]struct{}{}
	errs := s.penetrateEquity(context.Background(), sc, sc.GetENMap(), "P0", "root", &assets, seen, 100)
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	_, domains := collectNamesAndDomains(assets)
	want := map[string]bool{"a.com": false, "b.com": false, "c.com": false}
	for _, d := range domains {
		if _, ok := want[d]; ok {
			want[d] = true
		}
	}
	for d, found := range want {
		if !found {
			t.Errorf("并发采集应采到子公司域名 %s，得 domains=%v", d, domains)
		}
	}
}

// 并发采集结果与串行一致：同一输入下 concurrency=1 与 concurrency=4 产出的域名集合相同。
func TestPenetrateEquity_ConcurrentMatchesSerial(t *testing.T) {
	mk := func() *mockScanner {
		return &mockScanner{
			holds: map[string]string{
				"P0": `[{"entName":"子A","pid":"P1","proportion":"60"},
				        {"entName":"子B","pid":"P2","proportion":"60"}]`,
			},
			icp: map[string]string{
				"P1": `[{"domain":"a.com"},{"domain":"a2.com"}]`,
				"P2": `[{"domain":"b.com"}]`,
			},
		}
	}
	run := func(conc int) []string {
		s := newPenetrateSource(map[string]any{
			"equity_depth":       2,
			"equity_collect":     true,
			"equity_concurrency": conc,
		})
		var assets []*models.Asset
		s.penetrateEquity(context.Background(), mk(), mk().GetENMap(), "P0", "root", &assets, map[string]struct{}{}, 100)
		_, domains := collectNamesAndDomains(assets)
		return domains
	}
	serial := run(1)
	concurrent := run(4)
	toSet := func(xs []string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, x := range xs {
			m[x] = struct{}{}
		}
		return m
	}
	sSet, cSet := toSet(serial), toSet(concurrent)
	if len(sSet) != len(cSet) {
		t.Fatalf("并发与串行域名数不一致：serial=%v concurrent=%v", serial, concurrent)
	}
	for d := range sSet {
		if _, ok := cSet[d]; !ok {
			t.Errorf("并发缺少串行采到的域名 %s：serial=%v concurrent=%v", d, serial, concurrent)
		}
	}
}
