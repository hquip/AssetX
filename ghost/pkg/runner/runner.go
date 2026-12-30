package runner

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/hquip/agent_ai/pkg/cache"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/source"
)

// Runner 运行器，负责调度多个数据源
type Runner struct {
	sources map[string]source.Source
	cfg     *Config
	limiter *Limiter
}

// defaultNoProxy 默认绕过代理的国内站点（域名后缀匹配）。
//
// 这些都是国产服务，从国内直连最快、不走代理：
//
//	0.zone / 0zone.ai / 0zone.cc / daydaymap.com / fofa / hunter / quake / zoomeye / chinaz / bdziyi / 各大云厂商。
//
// 注意：这要求**真实 DNS 解析能拿到真实 IP**。如果用户开了 Clash fake-ip 模式，
// 系统 DNS 被劫持，所有域名都返回 198.18.x.x 假 IP，直连必死。
// runner 启动时会安装一个自定义 net.Resolver（默认走 223.5.5.5 / 119.29.29.29 / 8.8.8.8）
// 绕过系统 DNS，确保拿到真 IP；用户也可在 config 里通过 dns_servers 自定义。
var defaultNoProxy = "localhost,127.0.0.1,.cn,.gov.cn,.edu.cn,beian.miit.gov.cn,beianx.cn,bdziyi.com,.so.com,chinaz.com,fofa.info,fofa.so,hunter.qianxin.com,quake.360.net,zoomeye.org,zoomeye.hk,0.zone,0zone.ai,0zone.cc,daydaymap.com,gitee.com,gitee.io,tencent.com,tencentcloud.com,qq.com,myqcloud.com,aliyun.com,aliyuncs.com,alipay.com,huaweicloud.com,myhuaweicloud.com,baidu.com,bdstatic.com,bytedance.com,volcengine.com,feishu.cn,tianyancha.com,qcc.com,qichacha.com"

// defaultDNSServers 默认使用的 DNS 服务器（顺序优先级，第一个失败 fallback 第二个…）
// 国内顺手 anycast：223.5.5.5 (阿里) / 119.29.29.29 (DNSPod) / 8.8.8.8 (Google) / 1.1.1.1 (Cloudflare)
var defaultDNSServers = []string{"223.5.5.5:53", "119.29.29.29:53", "8.8.8.8:53", "1.1.1.1:53"}

// Config 运行器配置
type Config struct {
	HistoricalRoots   []string       `yaml:"-"`
	HistoricalQueries *sync.Map      `yaml:"-"`
	EnabledSources    []string       `yaml:"enabled"`
	SourceConfigs     map[string]any `yaml:"sources"`
	Proxy             string         `yaml:"proxy"`
	NoProxy           string         `yaml:"no_proxy"` // 逗号分隔的不走代理的主机/后缀；空=用默认国内列表
	UserAgent         string         `yaml:"user_agent"`
	MaxConcurrency    int            `yaml:"max_concurrency"`
	// QPS 全局每秒启动的 source 数上限；<=0 关闭限速（仅按 MaxConcurrency 限并发）。
	// 与 MaxConcurrency 正交：MaxConcurrency 限"同时在跑"的数量，QPS 限"启动速率"。
	QPS     int            `yaml:"qps"`
	Timeout int            `yaml:"timeout"` // seconds
	Extra   map[string]any `yaml:"extra"`
	// Active 主动模式总开关。
	// 关：所有 source 强制零流量到目标（js_endpoints/source_map_leak 走 Wayback；asn_recon 不本地端口扫；…）
	// 开：放行各 source 的"直连/主动"路径（cfg.Extra.direct_fetch / enable_active 注入 true）
	Active bool `yaml:"active"`
	// PerSourceMax overrides result counts only when positive. Subdomain
	// discovery sources default to zero (no count cap); other source kinds can
	// still have provider-specific defaults and upstream quotas.
	PerSourceMax int `yaml:"per_source_max"`
	// PerSourceTimeout 单源最多跑多少秒；0 对 Wayback / 移动采集不附加单源超时，其他源用 45s。
	// 防止个别 source（path_pivot/wayback_params/ ze 之类）卡住整轮采集。
	// 超时只影响该 source，本身被 ctx 强制取消，并以 error 形式上报；
	// 其他 source 不受影响（OSINT 被动收集语义）。
	PerSourceTimeout int `yaml:"per_source_timeout"`
	// DNSServers 自定义 DNS 服务器列表（绕过系统 DNS，避免 Clash fake-ip 污染）。
	// 例：["223.5.5.5:53", "8.8.8.8:53"]。空 = 走系统 DNS（不安装自定义 resolver）。
	// 字符串形式接受 "1.2.3.4" 也接受 "1.2.3.4:53"，缺端口会自动补 :53。
	// 设为 ["off"] 显式关闭（即使默认行为是开）。
	DNSServers        []string `yaml:"dns_servers"`
	ConfigFingerprint string   `yaml:"-"`
	// OnEvent 进度回调（可选）。每个 source 开始/结束时各调一次。
	// 不持锁，调用者自行做线程安全。yaml 不序列化。
	OnEvent func(ev SourceEvent) `yaml:"-"`
	// Cache 被动源结果缓存（可选，运行时注入，不走 yaml）。
	// nil 或 CacheTTL<=0 时禁用；命中则跳过真实请求，省 API 配额、避免触发限速。
	// key 含 source/target/active/单源上限，跨请求复用建议注入 FileCache（持久化）。
	Cache cache.Cache `yaml:"-"`
	// CacheTTL 缓存有效期；<=0 关闭缓存。
	CacheTTL time.Duration `yaml:"-"`
	// OnSourceResult receives a detached source result for checkpoint storage.
	OnSourceResult func(name string, assets []*models.Asset, err error) `yaml:"-"`
}

// SourceEvent runner 在采集过程中向上游回调的事件
type SourceEvent struct {
	Source    string        `json:"source"`
	Phase     string        `json:"phase"`            // "start" | "done"
	Count     int           `json:"count"`            // done 时的资产数
	Dur       time.Duration `json:"dur"`              // done 时的耗时
	Err       string        `json:"err"`              // done 时的错误（空=成功）
	Cached    bool          `json:"cached,omitempty"` // true=结果来自缓存而非真实请求
	Status    string        `json:"status,omitempty"`
	Reason    string        `json:"reason,omitempty"`
	Attempt   int           `json:"attempt,omitempty"`
	Retryable bool          `json:"retryable,omitempty"`
}

// DefaultMaxConcurrency 是 MaxConcurrency 未设置时使用的并发上限。
// NewLimiter 对 <=0 的取值会退化成并发 1（即完全串行），对一次几万个
// source 任务的批量采集来说等于挂死，所以这里显式兜底而不是让它静默降级。
const DefaultMaxConcurrency = 10

// NewRunner 创建运行器
func NewRunner(cfg *Config, sources map[string]source.Source) *Runner {
	return newRunner(cfg, sources, nil)
}

// NewRunnerWithLimiter 创建与调用方共用同一个 Limiter 的运行器，其余行为同 NewRunner。
//
// 目标级并行必须用它。source 实例持有可变的请求配置（key / cookie / http client），
// 并行跑多个目标时每个 worker 得拿一份独立的 source 注册表，否则一个目标会覆盖
// 另一个目标的配置（见 server.freshRunSources 的注释）；但并发上限和启动 QPS
// 必须保持全局——每个 worker 各建一个 Limiter 会把实际并发悄悄放大成
// worker 数 × MaxConcurrency，等于绕过用户设的上限，把对方站点打崩或烧掉 API 配额。
func NewRunnerWithLimiter(cfg *Config, sources map[string]source.Source, lim *Limiter) *Runner {
	return newRunner(cfg, sources, lim)
}

// Limiter 返回运行器使用的 Limiter，供目标级并行时在多个 Runner 之间共用。
func (r *Runner) Limiter() *Limiter { return r.limiter }

func newRunner(cfg *Config, sources map[string]source.Source, lim *Limiter) *Runner {
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = DefaultMaxConcurrency
	}
	if lim == nil {
		lim = NewLimiter(cfg.MaxConcurrency, cfg.QPS)
	}
	r := &Runner{
		sources: sources,
		cfg:     cfg,
		limiter: lim,
	}
	// 安装自定义 DNS resolver（绕过 Clash fake-ip 污染）。
	// 默认开启（用 223.5.5.5 / 8.8.8.8 等公网 DNS）；用户可在 cfg.DNSServers
	// 显式覆盖或填 ["off"] 完全禁用走系统 DNS。
	NormalizeNetworkPolicy(cfg)
	if cfg.ConfigFingerprint == "" {
		cfg.ConfigFingerprint = configFingerprint(cfg)
	}
	// 全局 proxy：注入 HTTPS_PROXY/HTTP_PROXY 让所有 req.C()
	// 通过 http.ProxyFromEnvironment 自动拾取（与 Python requests 行为一致）。
	// 国内站点走 NO_PROXY 直连，国外站点走代理。
	if false && cfg.Proxy != "" {
		// Go 的 http.ProxyFromEnvironment + socks5 dialer 默认就是
		// 把主机名透传给 SOCKS 服务端解析（等同 socks5h），
		// 不要把 socks5:// 改成 socks5h://（Go 不识别 socks5h scheme，会把 socks5h 当 host）。
	}
	// 初始化各数据源配置。注意不把全局 cfg.Proxy 合并到 per-source，
	// 否则国内 source 调 SetProxyURL 会强制走代理、绕过 NO_PROXY。
	// proxy 完全靠 env + http.ProxyFromEnvironment + NO_PROXY 路由。
	// 仅合并 timeout 与用户显式的 per-source 配置（用户自己写 proxy 视为强制）。
	for name, src := range sources {
		merged := map[string]any{}
		if cfg.Timeout > 0 {
			merged["timeout"] = cfg.Timeout
		}
		if srcCfg, ok := cfg.SourceConfigs[name]; ok {
			if m, ok2 := srcCfg.(map[string]any); ok2 {
				for k, v := range m {
					merged[k] = v
				}
			}
		}
		if len(merged) > 0 {
			_ = src.SetConfig(merged)
		}
	}
	return r
}

// NormalizeNetworkPolicy applies the same network defaults used by Runner to
// callers that run an individual active probe outside the source scheduler.
func NormalizeNetworkPolicy(cfg *Config) {
	if cfg != nil && cfg.NoProxy == "" {
		cfg.NoProxy = defaultNoProxy
	}
}

// Run 运行指定目标的所有启用数据源。
// 各 source 互相独立：单源失败不取消其他源（OSINT 被动收集语义）。
// 全部完成后聚合返回 (assets, joined-err)。joined-err 仅作日志参考。
func (r *Runner) Run(ctx context.Context, target string) ([]*models.Asset, error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var allAssets []*models.Asset
	var errs []error

	for _, name := range r.cfg.EnabledSources {
		src, ok := r.sources[name]
		if !ok {
			continue
		}
		if !r.accepts(src, target) {
			continue
		}

		name, src := name, src
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					if r.cfg.OnEvent != nil {
						r.cfg.OnEvent(SourceEvent{Source: name, Phase: "done", Err: fmt.Sprintf("panic: %v", rec), Status: "panic", Reason: "source panic", Attempt: 1})
					}
					mu.Lock()
					errs = append(errs, fmt.Errorf("source %s panic: %v", name, rec))
					mu.Unlock()
				}
			}()
			emit := func(ev SourceEvent) {
				if r.cfg.OnEvent != nil {
					r.cfg.OnEvent(ev)
				}
			}
			emit(SourceEvent{Source: name, Phase: "start", Status: "running", Attempt: 1})
			t0 := time.Now()

			// 实际下发目标：URL 目标对非 url 源改用其主机名（缓存键也用它，保持一致）。
			effTarget := r.effectiveTarget(src, target)
			if r.cfg.HistoricalQueries != nil && historicalProvider(name) {
				if _, loaded := r.cfg.HistoricalQueries.LoadOrStore(name+"\x00"+effTarget, true); loaded {
					emit(SourceEvent{Source: name, Phase: "done", Status: "skipped", Reason: "archive root already scheduled", Attempt: 1})
					return
				}
			}

			// 缓存命中：直接复用结果，既不占并发槽也不发任何请求。
			// key 含 active / 单源上限，避免不同模式串味；被动 OSINT 源天然适合缓存。
			useCache := r.cfg.Cache != nil && r.cfg.CacheTTL > 0
			if (name == "wayback" || name == "wayback_params") && r.cfg.PerSourceMax == 0 {
				if options, ok := r.cfg.SourceConfigs[name].(map[string]any); ok {
					if pages, ok := options["continuation_pages"].(int); ok && pages > 0 {
						useCache = false
					}
				}
			}
			var ck string
			if useCache {
				fingerprint := r.cfg.ConfigFingerprint
				if name == "wayback" {
					// Old cache entries were high-value-only and capped at 5,000.
					fingerprint += ":business-paths-v1"
				}
				ck = buildCacheKey(name, effTarget, r.cfg.Active, r.cfg.PerSourceMax, fingerprint)
				if cached, cerr := r.cfg.Cache.Get(ctx, ck); cerr == nil {
					// Cached records come from older runs too, so apply the same
					// identity normalization as freshly returned source records.
					normalizeAssets(cached)
					status := "cache_hit"
					if len(cached) == 0 {
						status = "empty"
					}
					emit(SourceEvent{Source: name, Phase: "done", Count: len(cached), Dur: time.Since(t0), Cached: true, Status: status, Attempt: 1})
					if r.cfg.OnSourceResult != nil {
						r.cfg.OnSourceResult(name, cached, nil)
					}
					mu.Lock()
					allAssets = append(allAssets, cached...)
					mu.Unlock()
					return
				}
			}

			// 抢一个并发槽：真正限制"同时在跑"的 source 数（旧 Wait 不归还，限不住）。
			if err := r.limiter.Acquire(ctx); err != nil {
				classified := classifySourceError(err, ctx)
				classified.Source, classified.Phase, classified.Dur, classified.Attempt = name, "done", time.Since(t0), 1
				emit(classified)
				mu.Lock()
				errs = append(errs, fmt.Errorf("source %s: %w", name, err))
				mu.Unlock()
				return
			}
			defer r.limiter.Release()
			// 仅当 Active=true 时透传"主动模式"开关给 source。
			// 默认关：source 必须按零流量路径执行。
			var opts []source.SearchOption
			if r.cfg.Active {
				opts = append(opts,
					source.WithExtra("direct_fetch", true),  // js_endpoints / source_map_leak
					source.WithExtra("enable_active", true), // asn_recon 本地端口扫描
				)
			}
			// Zero retains each source's default; it does not guarantee unlimited results.
			if r.cfg.PerSourceMax > 0 {
				opts = append(opts, source.WithMaxAssets(r.cfg.PerSourceMax))
			}
			// 给每个 source 套一个独立的超时 ctx：单源卡死不再拖整轮采集。
			perTimeoutSec := r.cfg.PerSourceTimeout
			if perTimeoutSec <= 0 {
				perTimeoutSec = 45 // 默认 45s
			}
			srcCtx, srcCancel := context.WithCancel(ctx)
			paginatedHistory := name == "zerozone_mobile" || name == "zerozone_extra" || name == "zerozone_domain" || name == "zerozone_code" || name == "wayback" || name == "wayback_params" || name == "commoncrawl" || name == "urlscan" || name == "otx"
			if !paginatedHistory || r.cfg.PerSourceTimeout > 0 {
				srcCancel()
				srcCtx, srcCancel = context.WithTimeout(ctx, time.Duration(perTimeoutSec)*time.Second)
			}
			srcCtx = netx.WithConfig(srcCtx, netx.Config{Proxy: r.cfg.Proxy, NoProxy: r.cfg.NoProxy, DNSServers: r.cfg.DNSServers})
			assets, err := src.Search(srcCtx, effTarget, opts...)
			// Capture the deadline state before canceling the child context. Calling
			// srcCancel first changes DeadlineExceeded into Canceled and makes a
			// genuine per-source timeout indistinguishable from an ordinary error.
			sourceCtxErr := srcCtx.Err()
			srcCancel()
			// Sources historically populated URL/Host/Protocol/Port
			// inconsistently. Normalize at the aggregation boundary so every
			// source, including cached results, has the same identity fields.
			normalizeAssets(assets)
			// ctx 主动取消（顶层超时）跟单源超时区分开：
			//   - ctx.Err() != nil  → 顶层 ctx 已死，整轮结束，正常上报
			//   - srcCtx 超时但 ctx 还活着 → 单源超时，标错继续跑别的
			if ctx.Err() == nil && sourceCtxErr == context.DeadlineExceeded {
				err = fmt.Errorf("source %s timeout after %ds: %w", name, perTimeoutSec, sourceCtxErr)
			} else if err == nil && ctx.Err() != nil {
				err = ctx.Err()
			}
			// 仅缓存成功结果（含空结果，避免反复打同一个无数据的源）。
			if useCache && err == nil {
				_ = r.cfg.Cache.Set(ctx, ck, assets, r.cfg.CacheTTL)
			}
			dur := time.Since(t0)
			done := SourceEvent{Source: name, Phase: "done", Count: len(assets), Dur: dur}
			if err != nil {
				done.Err = err.Error()
			}
			// Use the parent context for cancellation classification. The child
			// context is always canceled after Search returns as part of cleanup.
			classified := classifySourceError(err, ctx)
			done.Status, done.Reason, done.Retryable = classified.Status, classified.Reason, classified.Retryable
			done.Attempt = 1
			emit(done)
			if r.cfg.OnSourceResult != nil {
				r.cfg.OnSourceResult(name, assets, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("source %s: %w", name, err))
			}
			allAssets = append(allAssets, assets...)
		}()
	}
	wg.Wait()

	if len(errs) > 0 {
		// 用 errors.Join 聚合，调用方可 errors.As/Is 检索
		return allAssets, joinErrs(errs)
	}
	return allAssets, nil
}

// normalizeAssets makes URL-backed records comparable across sources. It is
// deliberately performed after Search rather than inside individual sources:
// that keeps source implementations focused on parsing their own upstream
// format and also covers cache hits and future sources automatically.
func normalizeAssets(assets []*models.Asset) {
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		asset.PopulateURLIdentity()
		asset.Normalize()
	}
}

// buildCacheKey 生成缓存键：含 source/target/active/单源上限，
// 保证不同模式（被动 vs 主动）、不同上限的结果不会互相串味。
func buildCacheKey(source, target string, active bool, perSourceMax int, fingerprint string) string {
	return fmt.Sprintf("%s|%s|active=%t|max=%d|cfg=%s", source, strings.ToLower(target), active, perSourceMax, fingerprint)
}

// joinErrs 简易 errors.Join 兼容（避免要求 Go 1.20+ 没意义的 import 切换）
func joinErrs(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	if len(errs) == 1 {
		return errs[0]
	}
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Error())
	}
	return fmt.Errorf("%d source errors: %s", len(errs), strings.Join(msgs, "; "))
}

// accepts 检查数据源是否接受该目标类型
func (r *Runner) accepts(src source.Source, target string) bool {
	for _, typ := range src.Accepts() {
		switch typ {
		case "domain":
			if isDomain(target) {
				return true
			}
			// URL 目标：用其主机名让域名类源也能跑（否则给 URL 时所有子域采集源全被跳过）。
			if h := hostFromURL(target); h != "" && isDomain(h) {
				return true
			}
		case "company":
			if isCompany(target) {
				return true
			}
		case "ip":
			if isIP(target) {
				return true
			}
			if h := hostFromURL(target); h != "" && isIP(h) {
				return true
			}
		case "url":
			if isURL(target) {
				return true
			}
		case "email":
			if isEmail(target) {
				return true
			}
		case "asn":
			if isASN(target) {
				return true
			}
		case "cidr":
			if isCIDR(target) {
				return true
			}
		case "icp":
			if isICP(target) {
				return true
			}
		case "keyword":
			// keyword 兜底：任何非 IP/URL/CIDR 字符串都接受（域名/公司名/纯字符串都行）
			if !isIP(target) && !isURL(target) && !isCIDR(target) && target != "" {
				return true
			}
		}
	}
	return false
}

// hostFromURL 取 URL 的主机名(去端口/路径)；非 URL 返回空串。
func hostFromURL(target string) string {
	if !strings.Contains(target, "://") {
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// effectiveTarget 计算实际传给 source 的目标：
//   - 源原生支持 url → 给完整 URL（保留路径/参数，wayback/js_endpoints 等需要）；
//   - 否则源要 domain/ip/host 而目标是 URL → 用其主机名，避免源把整条 URL 当查询；
//   - 域名类源 + 域名目标 → 统一归一化（小写 + 去尾点），各源不必各自再处理一遍。
//
// 公司名/关键字/ICP 等目标不归一化（大小写可能有意义），原样返回（零回归）。
func (r *Runner) effectiveTarget(src source.Source, target string) string {
	if historicalProvider(src.Name()) && len(r.cfg.HistoricalRoots) > 0 {
		h := hostFromURL(target)
		if h == "" {
			h = normalizeDomain(target)
		}
		best := ""
		for _, root := range r.cfg.HistoricalRoots {
			root = normalizeDomain(root)
			if (h == root || strings.HasSuffix(h, "."+root)) && len(root) > len(best) {
				best = root
			}
		}
		if best != "" {
			return best
		}
	}
	accepts := src.Accepts()
	for _, typ := range accepts {
		if typ == "url" {
			return target // url 源要完整 URL
		}
	}
	if h := hostFromURL(target); h != "" {
		for _, typ := range accepts {
			switch typ {
			case "domain":
				if isDomain(h) {
					return normalizeDomain(h)
				}
			case "ip":
				if isIP(h) {
					return h
				}
			case "host":
				return normalizeDomain(h)
			}
		}
		return target
	}
	// 非 URL：域名类源 + 域名目标才归一化。
	if isDomain(target) {
		for _, typ := range accepts {
			if typ == "domain" || typ == "host" {
				return normalizeDomain(target)
			}
		}
	}
	return target
}

func historicalProvider(name string) bool {
	return name == "wayback" || name == "wayback_params" || name == "commoncrawl" || name == "urlscan" || name == "otx"
}
func (r *Runner) HistoricalScopeRoots() []string {
	return append([]string(nil), r.cfg.HistoricalRoots...)
}

// normalizeDomain 小写 + 去首尾空白与尾部点（DNS 根点）。
func normalizeDomain(d string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(d)), ".")
}

// 目标类型判断
func isURL(target string) bool {
	if !strings.Contains(target, "://") {
		return false
	}
	u, err := url.Parse(target)
	return err == nil && u.Scheme != "" && u.Host != ""
}

func isIP(target string) bool {
	return net.ParseIP(target) != nil
}

func isDomain(target string) bool {
	if target == "" || isIP(target) || isURL(target) || isEmail(target) || isCIDR(target) {
		return false
	}
	// 含点且不含中文与空格的 ASCII 串视为域名
	if !strings.Contains(target, ".") {
		return false
	}
	for _, r := range target {
		if r > unicode.MaxASCII || unicode.IsSpace(r) {
			return false
		}
		// 排除域名不该出现的字符（如 '/'，避免把 CIDR/路径误判为域名）
		if r == '/' {
			return false
		}
	}
	return true
}

// isCIDR 判断是否为 CIDR 网段（IPv4/IPv6），如 1.2.3.0/24 或 2001:db8::/32。
func isCIDR(target string) bool {
	_, _, err := net.ParseCIDR(strings.TrimSpace(target))
	return err == nil
}

// isEmail 判断 email 格式（粗略：含且仅含一个 @ + 后续合法域名）
func isEmail(target string) bool {
	if !strings.Contains(target, "@") {
		return false
	}
	parts := strings.Split(target, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	return strings.Contains(parts[1], ".")
}

// isASN 判断 ASN 格式："AS15169" 或 "15169"
func isASN(target string) bool {
	t := strings.TrimSpace(strings.ToUpper(target))
	t = strings.TrimPrefix(t, "AS")
	if t == "" {
		return false
	}
	for _, r := range t {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isICP 判断 ICP 备案号格式：含 "ICP" / "备案" / "京...号"
func isICP(target string) bool {
	upper := strings.ToUpper(target)
	return strings.Contains(upper, "ICP") ||
		strings.Contains(target, "备案") ||
		(strings.Contains(target, "京") && strings.Contains(target, "号"))
}

func isCompany(target string) bool {
	// 含中文，或包含公司后缀关键词，则视为公司名
	for _, r := range target {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	suffixes := []string{"公司", "集团", "股份", "有限", "Inc", "Corp", "Ltd", "LLC", "GmbH"}
	for _, s := range suffixes {
		if strings.Contains(target, s) {
			return true
		}
	}
	return false
}
