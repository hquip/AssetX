package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
	"github.com/hquip/agent_ai/pkg/source"
)

func TestClassifyOne(t *testing.T) {
	cases := []struct {
		in    string
		class smartTargetClass
	}{
		{"8.8.8.8", classIP},
		{"1.1.1.0/24", classCIDR},
		{"222.186.212.57-222.186.212.61", classIPRange},
		{"222. 186. 212. 57-222. 186. 212. 61", classIPRange}, // xlsx 里常见的带空格写法
		{"10.0.0.5-9", classIPRange},                          // 短格式
		{"https://example.com/foo", classURL},
		{"example.com:8080", classURL},
		{"127.0.0.1:22", classURL},
		{"example.com", classRoot},
		{"www.example.com", classSub},
		{"sub.deep.example.co.uk", classSub},
		{"example.co.uk", classRoot},
		{"阿里巴巴集团", classCorp},
		{"Acme Inc.", classCorp},
		{"some company", classCorp},
		{"random gibberish", classUnkown}, // 无关键字/CJK/点：归 unknown
		{"justaword", classUnkown},
		{"", classUnkown},
		// ICP 备案号：含大写 ICP + "备/证"，须在 CJK 判定前被识别为 classICP。
		{"京ICP备10046444号", classICP},
		{"沪ICP证050218号", classICP},
		{"粤ICP备2021000001号-3", classICP},
	}
	for _, c := range cases {
		got, _ := classifyOne(c.in)
		if got != c.class {
			t.Errorf("classifyOne(%q) = %q, want %q", c.in, got, c.class)
		}
	}
}

// TestClassifyICPNotCompany 锁死：含中文的备案号绝不能被误判成公司名，
// 反之含"公司/集团"但不含 ICP 的必须仍是公司名。
func TestClassifyICPNotCompany(t *testing.T) {
	if got, _ := classifyOne("京ICP备10046444号"); got != classICP {
		t.Errorf("备案号应为 classICP，得 %q", got)
	}
	if got, _ := classifyOne("小米科技有限责任公司"); got != classCorp {
		t.Errorf("公司名应为 classCorp，得 %q", got)
	}
	// 边界：不含"备/证"的纯 ICP 字样不算备案号（避免误吞），仍按公司名/未知处理。
	if isICPBeian("some icp thing") {
		t.Error("不含 备/证 不应判为备案号")
	}
	if !isICPBeian("闽ICP备20005555号") {
		t.Error("标准备案号应判为备案号")
	}
}

// TestICPStageRunnerConfig 锁死备案号引导阶段：两个免 cookie 兜底源必须在其中。
func TestICPStageRunnerConfig(t *testing.T) {
	// 用户没启用任何 ICP 源 → 回退列表必含 icp_search + icplishi。
	base := &runner.Config{EnabledSources: []string{"ct_log", "fofa"}}
	got := icpStageRunnerConfig(base).EnabledSources
	if !contains(got, "icplishi") {
		t.Errorf("回退列表应含 icplishi，实际 %v", got)
	}
	if !contains(got, "icp_search") {
		t.Errorf("回退列表应含 icp_search，实际 %v", got)
	}
	// 用户只启用 icplishi + 无关源 → 只留 icplishi。
	base2 := &runner.Config{EnabledSources: []string{"icplishi", "fofa"}}
	got2 := icpStageRunnerConfig(base2).EnabledSources
	if !contains(got2, "icplishi") || contains(got2, "fofa") {
		t.Errorf("应只保留 icplishi，实际 %v", got2)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestCompanyStageRunnerConfig 锁死公司引导阶段的源选择：
//   - 从用户启用的源里挑出"公司名→域名"生产者
//   - 绝不放进 tianyancha_public（它不产域名，进来只会白跑且提不出根域名）
//   - 用户没启用任何公司域名源时，回退到全部已知生产者
func TestCompanyStageRunnerConfig(t *testing.T) {
	// 场景1：用户启用了 beianx + 一堆无关源 → 公司阶段只留 beianx。
	base := &runner.Config{
		EnabledSources: []string{"beianx", "ct_log", "fofa", "tianyancha_public"},
	}
	got := companyStageRunnerConfig(base).EnabledSources
	if !contains(got, "beianx") {
		t.Errorf("已启用 beianx 应进入公司阶段，实际 %v", got)
	}
	if contains(got, "tianyancha_public") {
		t.Errorf("tianyancha_public 不产域名，不应进入公司阶段，实际 %v", got)
	}
	if contains(got, "ct_log") || contains(got, "fofa") {
		t.Errorf("非公司域名源不应进入公司阶段，实际 %v", got)
	}

	// 场景2：用户启用了多个公司域名源 → 全部保留。
	base2 := &runner.Config{
		EnabledSources: []string{"aiqicha", "bdziyi_icp", "qichacha"},
	}
	got2 := companyStageRunnerConfig(base2).EnabledSources
	for _, want := range []string{"aiqicha", "bdziyi_icp", "qichacha"} {
		if !contains(got2, want) {
			t.Errorf("%s 应进入公司阶段，实际 %v", want, got2)
		}
	}

	// 场景3：用户没启用任何公司域名源 → 回退到全部已知生产者（让配了 cookie 的生效）。
	base3 := &runner.Config{EnabledSources: []string{"ct_log", "fofa"}}
	got3 := companyStageRunnerConfig(base3).EnabledSources
	if len(got3) == 0 {
		t.Fatalf("无公司域名源启用时应回退到全部已知生产者，实际为空")
	}
	if !contains(got3, "aiqicha") || !contains(got3, "beianx") {
		t.Errorf("回退列表应含全部已知生产者，实际 %v", got3)
	}
	if contains(got3, "tianyancha_public") {
		t.Errorf("回退列表也不应含 tianyancha_public，实际 %v", got3)
	}
}

func TestClassifyAllBuckets(t *testing.T) {
	raws := []string{
		"8.8.8.8", "8.8.8.8", // dedup
		"1.1.1.0/24",
		"https://example.com",
		"example.com",
		"www.example.com",
		"阿里巴巴集团",
		"京ICP备10046444号",    // → ICPs 桶
		"10.0.0.5-10.0.0.7", // expands to 3 IPs
		"",
		"   ",
	}
	bk := classifyAll(raws)
	// 1 single IP + 3 expanded from range = 4
	if len(bk.IPs) != 4 {
		t.Errorf("IPs=%v want 4", bk.IPs)
	}
	if len(bk.CIDRs) != 1 {
		t.Errorf("CIDRs=%v want 1", bk.CIDRs)
	}
	if len(bk.URLs) != 1 {
		t.Errorf("URLs=%v want 1", bk.URLs)
	}
	if len(bk.Roots) != 1 {
		t.Errorf("Roots=%v want 1", bk.Roots)
	}
	if len(bk.Subs) != 1 {
		t.Errorf("Subs=%v want 1", bk.Subs)
	}
	if len(bk.Companies) != 1 {
		t.Errorf("Companies=%v want 1", bk.Companies)
	}
	if len(bk.ICPs) != 1 {
		t.Errorf("ICPs=%v want 1", bk.ICPs)
	}
	if bk.OrderTotal != 8 {
		t.Errorf("OrderTotal=%d want 8", bk.OrderTotal)
	}
}

type bootstrapStubSource struct {
	*source.BaseSource
	assets  []*models.Asset
	err     error
	accepts []string
}

func (s *bootstrapStubSource) Accepts() []string { return s.accepts }
func (s *bootstrapStubSource) Search(context.Context, string, ...source.SearchOption) ([]*models.Asset, error) {
	return s.assets, s.err
}

func TestICPBootstrapPartialSourceFailureIsRecoverable(t *testing.T) {
	ok := &bootstrapStubSource{
		BaseSource: source.NewBaseSource("ok"),
		accepts:    []string{"icp"},
		assets: []*models.Asset{
			models.NewAsset().WithDomain("dewu.com").WithHost("dewu.com").WithSource("ok"),
		},
	}
	bad := &bootstrapStubSource{
		BaseSource: source.NewBaseSource("bad"),
		accepts:    []string{"icp"},
		err:        errors.New("upstream unavailable"),
	}
	sources := map[string]source.Source{"ok": ok, "bad": bad}
	empty := runner.NewRunner(&runner.Config{}, sources)
	stage := runner.NewRunner(&runner.Config{EnabledSources: []string{"ok", "bad"}}, sources)
	var events []runner.SourceEvent

	assets, err := runTargetWithCompanyBootstrap(
		context.Background(), "沪ICP备16019780号", empty, empty, stage, true,
		func(ev runner.SourceEvent) { events = append(events, ev) },
	)
	if err != nil {
		t.Fatalf("partial source failure should be recoverable, got %v", err)
	}
	if len(assets) != 1 || assets[0].Domain != "dewu.com" {
		t.Fatalf("unexpected bootstrap assets: %#v", assets)
	}
	foundPartial := false
	for _, ev := range events {
		if ev.Source == "icp_bootstrap" && strings.Contains(ev.Err, "部分备案源不可用") {
			foundPartial = true
		}
	}
	if !foundPartial {
		t.Fatalf("missing recoverable partial-failure event: %#v", events)
	}
}
