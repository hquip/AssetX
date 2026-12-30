// Package jscrawl is the `ghost jscrawl` subcommand: recursive HTML/JS crawler
// + endpoint + secret extraction.
package jscrawl

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/assetx"
	"github.com/hquip/agent_ai/pkg/hae"
)

type flags struct {
	urls             []string
	urlsFile         string
	useStdin         bool
	maxDepth         int
	maxPages         int
	concurrency      int
	timeoutSec       int
	maxBodyMB        int
	sameHostOnly     bool
	allowExternalJS  bool
	maxInlineScripts int
	useAST           bool
	followRedirects  bool
	userAgent        string
	outputPath       string
	format           string
	probe            bool
	proxy            string
}

// New constructs the cobra command.
func New() *cobra.Command {
	f := &flags{
		sameHostOnly:     true,
		allowExternalJS:  true,
		maxInlineScripts: 64,
		useAST:           true,
		followRedirects:  true,
		probe:            true,
	}
	cmd := &cobra.Command{
		Use:   "jscrawl",
		Short: "从域名/URL 递归采集全部 JS、结构化路由和敏感信息",
		Long: `ghost jscrawl 从域名或 URL 递归抓取 HTML 页面及其引用的 JavaScript，从中提炼：

  • JavaScript：页面明确引用的同源与跨域 JS、可执行内联脚本，并标记关键 JS
  • 结构化路由：方法、路径、参数、来源及 AST 证据
  • API 端点：/api/* /v1/* /graphql 等绝对路径，以及完整 URL
  • 暴露密钥：AWS / 阿里云 / Google API key、GitHub / GitLab / Slack token、
    JWT、Stripe live key、私钥块、Slack webhook、source map URL 等 20+ 规则

工作流：
  HTML 种子页 → 提取 <script src> + 同源 <a href> + modulepreload
            → 抓取每个 JS 文件 → 在正文里再找 ".js" 字符串递归
            → 命中规则去重聚合输出

输入：
  -u / --url       种子 URL（可重复）
  -U / --url-file  URL 文件（一行一个）
  --stdin          从 stdin 读 URL

AST 路由分析默认开启；可用 --ast=false 关闭。跨域 JS 仅跟随页面明确引用的脚本，
可用 --allow-external-js=false 关闭。`,
		RunE: f.run,
	}
	cmd.Flags().StringSliceVarP(&f.urls, "url", "u", nil, "种子 URL（可重复，或逗号分隔）")
	cmd.Flags().StringVarP(&f.urlsFile, "url-file", "U", "", "URL 文件，一行一个")
	cmd.Flags().BoolVar(&f.useStdin, "stdin", false, "从 stdin 读 URL")
	cmd.Flags().IntVar(&f.maxDepth, "depth", 0, "最大递归深度（0=不限，默认不限）")
	cmd.Flags().IntVar(&f.maxPages, "max-pages", 0, "总抓取上限（HTML+JS 合计，0=不限）")
	cmd.Flags().IntVar(&f.concurrency, "concurrency", 8, "并发数")
	cmd.Flags().IntVar(&f.timeoutSec, "timeout", 12, "单次 HTTP 超时（秒）")
	cmd.Flags().IntVar(&f.maxBodyMB, "max-body-mb", 0, "单文件最大扫描字节（MB，0=不限）")
	cmd.Flags().BoolVar(&f.sameHostOnly, "same-host-only", true, "只跟同源链接（默认 true）")
	cmd.Flags().BoolVar(&f.allowExternalJS, "allow-external-js", true, "抓取页面明确引用的跨域 .js（默认 true）")
	cmd.Flags().IntVar(&f.maxInlineScripts, "max-inline-scripts", 0, "每页内联 JavaScript 块上限（0=不限）")
	cmd.Flags().BoolVar(&f.useAST, "ast", true, "启用 JavaScript AST 路由分析（默认 true，可用 --ast=false 关闭）")
	cmd.Flags().BoolVar(&f.followRedirects, "follow-redirects", true, "跟随 3xx")
	cmd.Flags().StringVar(&f.userAgent, "user-agent", "", "自定义 User-Agent")
	cmd.Flags().StringVarP(&f.outputPath, "output", "o", "", "输出文件（默认 stdout）")
	cmd.Flags().StringVar(&f.format, "format", "json", "输出格式：json|jsonl|text")
	cmd.Flags().BoolVar(&f.probe, "probe", true, "抓取前先 httpx 探活补全 title/ip/cname/server/cert（默认 true，--probe=false 关闭）")
	cmd.Flags().StringVar(&f.proxy, "proxy", "", "HTTP/SOCKS5 代理 URL（例 http://127.0.0.1:7897；海外资产必需）")
	return cmd
}

func (f *flags) run(cmd *cobra.Command, args []string) error {
	seeds, err := f.collectURLs()
	if err != nil {
		return err
	}
	if len(seeds) == 0 {
		return fmt.Errorf("必须通过 -u / -U / --stdin 提供至少一个种子 URL")
	}

	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	haeEngine := hae.New()
	platform, err := hae.NewPlatformClientFromEnv(haeEngine)
	if err != nil {
		return fmt.Errorf("invalid AssetX HaE configuration: %w", err)
	}
	if err := platform.SyncIfDue(ctx); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARN HaE rule sync failed: %v; continuing with cached/bundled rules\n", err)
	}

	cfg := jscrawl.Config{
		Seeds:            seeds,
		MaxDepth:         f.maxDepth,
		MaxPages:         f.maxPages,
		Concurrency:      f.concurrency,
		Timeout:          time.Duration(f.timeoutSec) * time.Second,
		MaxBodyBytes:     int64(f.maxBodyMB) * 1024 * 1024,
		SameHostOnly:     f.sameHostOnly,
		AllowExternalJS:  f.allowExternalJS,
		MaxInlineScripts: f.maxInlineScripts,
		UseAST:           f.useAST,
		FollowRedirects:  f.followRedirects,
		UserAgent:        f.userAgent,
		Proxy:            f.proxy,
		HaE:              haeEngine,
	}

	// 前置 httpx 探活：FromJSCrawl 只产 url/status/body 与 JS 情报，不含 title/ip/cname/server；
	// 先对种子探活并按 host 收集这些字段，爬取后合并进对应 web 资产（--probe=false 关闭）。
	probeByHost := map[string]*httpx.Result{}
	if f.probe {
		prober := httpx.New(httpx.Config{
			Concurrency:     f.concurrency,
			Timeout:         time.Duration(f.timeoutSec) * time.Second,
			FollowRedirects: f.followRedirects,
			UserAgent:       f.userAgent,
			FetchFavicon:    true,
			ResolveDNS:      true,
			SkipTLSVerify:   true,
			Proxy:           f.proxy,
		})
		probeStart := time.Now()
		addKey := func(h string, r *httpx.Result) {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				return
			}
			if _, ok := probeByHost[h]; !ok {
				probeByHost[h] = r
			}
		}
		alive := 0
		for _, r := range prober.Run(ctx, seeds, nil) {
			if r == nil || r.Status == 0 {
				continue
			}
			alive++
			addKey(r.Host, r)
			if u, err := url.Parse(r.Input); err == nil {
				addKey(u.Hostname(), r)
			}
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "[jscrawl] 前置探活 %d/%d 存活，用时 %s\n", alive, len(seeds), time.Since(probeStart).Round(time.Millisecond))
	}

	res := jscrawl.Crawl(ctx, cfg)
	emitErr := f.emit(res)
	observedAt := time.Now().UTC()
	ingestAssets := assetx.FromJSCrawl(res, observedAt)
	if len(probeByHost) > 0 {
		enriched := 0
		for i := range ingestAssets {
			a := &ingestAssets[i]
			r := probeByHost[strings.ToLower(a.Host)]
			if r == nil {
				continue
			}
			if a.IP == "" && len(r.IPs) > 0 {
				a.IP = r.IPs[0]
			}
			if a.Server == "" {
				a.Server = r.Server
			}
			if a.CNAME == "" {
				a.CNAME = r.CNAME
			}
			if len(a.Frameworks) == 0 && len(r.Tech) > 0 {
				a.Frameworks = append([]string(nil), r.Tech...)
			}
			if a.Cert == nil && r.Cert != nil {
				a.Cert = map[string]any{"subject": r.Cert.Subject, "issuer": r.Cert.Issuer, "domains": r.Cert.SANs}
			}
			if isRootPage(a.URL) {
				if a.Title == "" {
					a.Title = r.Title
				}
				if a.StatusCode == 0 && r.Status > 0 {
					a.StatusCode = r.Status
				}
			}
			enriched++
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "[jscrawl] 探活字段已合并到 %d 条 web 资产\n", enriched)
	}
	progress, found := 100, len(ingestAssets)
	ingestStatus := "done"
	if ctx.Err() != nil {
		ingestStatus = "failed"
	}
	if ir, err := platform.Ingest(ctx, hae.IngestRequest{
		Task: &hae.IngestTask{
			ExtID: fmt.Sprintf("ghost-js-cli-%d", observedAt.UnixNano()), Name: "JavaScript intelligence",
			Targets: truncTargets(seeds), Node: "ghost-cli", Status: ingestStatus,
			Progress: &progress, Found: &found, Raw: map[string]any{"entrypoint": "ghost-jscrawl-cli"},
		},
		Assets: ingestAssets,
	}); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARN AssetX asset ingest failed: %v; local crawl output was preserved\n", err)
	} else {
		fmt.Fprintf(cmd.ErrOrStderr(), "[jscrawl] AssetX 资产入库: inserted=%d updated=%d skipped=%d total=%d task_id=%d\n", ir.Inserted, ir.Updated, ir.Skipped, ir.Total, ir.TaskID)
	}
	if rr, err := platform.Report(ctx, haeReportMatches(res, observedAt)); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARN HaE match report failed: %v; local crawl output was preserved\n", err)
	} else if rr.Total > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "[jscrawl] HaE 情报命中上报: inserted=%d updated=%d skipped=%d total=%d\n", rr.Inserted, rr.Updated, rr.Skipped, rr.Total)
	}
	return emitErr
}

func haeReportMatches(result *jscrawl.Result, observedAt time.Time) []hae.ReportMatch {
	if result == nil {
		return nil
	}
	reported := make([]hae.ReportMatch, 0)
	for _, page := range result.Pages {
		if page == nil || len(page.HaEMatches) == 0 {
			continue
		}
		host := ""
		if parsed, err := url.Parse(page.URL); err == nil {
			host = parsed.Hostname()
		}
		for _, match := range page.HaEMatches {
			reported = append(reported, hae.ReportMatch{
				RuleKey: match.RuleKey, Group: match.Group, Name: match.Name,
				Host: host, URL: page.URL, Scope: match.Scope,
				MatchedValue: truncMatched(match.RawValue()), ObservedAt: observedAt,
				Context: map[string]any{
					"source": "ghost_cli", "collector": "ghost_cli",
					"page_source": page.Source, "depth": page.Depth,
					"status": page.Status, "content_type": page.ContentType,
				},
				Metadata: map[string]any{
					"source": "ghost_cli", "collector": "ghost_cli",
					"color": match.Color, "engine": match.Engine,
					"case_sensitive": match.CaseSensitive, "protected": match.Protected,
					"body_len": page.BodyLen,
				},
			})
		}
	}
	return reported
}

// truncMatched 把 HaE 命中原文截断到 X 侧 matched_value 上限（16384 字符）以内。
// 按 rune 截到 8192，避免破坏 UTF-8 字符，也留足余量（8192 rune ≤ 16384 UTF-16 单元）；
// 超长命中值（大段 base64 / 内联 JSON）本无分析价值，截断不损情报，且避免整批 Report 因单条超长被 X 拒 400。
func truncMatched(s string) string {
	const max = 8192
	if len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) > max {
		r = r[:max]
	}
	return string(r)
}

// truncTargets 把种子列表拼成 task.targets 字符串，并确保不超过 X 侧 8192 字符硬限。
// task.targets 仅是任务元数据（记录本次扫了哪些目标），不参与 assets 入库；但它和 assets
// 同在一个 Ingest 请求里，一旦超限被 Zod 拒 400，整批（含全部 assets）一起丢。分块深采单块
// 可达数百种子，strings.Join 轻易破 8192。故按 rune 截到 8000（域名皆 BMP 字符，rune≈UTF-16
// 单元，留足余量），尾部标注真实种子总数，截断不损资产、只压缩元数据。
func truncTargets(seeds []string) string {
	s := strings.Join(seeds, ",")
	const max = 8000
	if len([]rune(s)) <= max {
		return s
	}
	r := []rune(s)[:max]
	return fmt.Sprintf("%s…(%d targets total)", string(r), len(seeds))
}

// isRootPage 判断 URL 是否为站点根路径，用于只把主页级字段（title/status）合并到主页资产。
func isRootPage(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Path == "" || u.Path == "/"
}

// collectURLs merges -u / -U / --stdin, deduplicating.
func (f *flags) collectURLs() ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			return
		}
		if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
			s = "https://" + s
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, raw := range f.urls {
		for _, p := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
			add(p)
		}
	}
	if f.urlsFile != "" {
		fh, err := os.Open(f.urlsFile)
		if err != nil {
			return nil, fmt.Errorf("open --url-file: %w", err)
		}
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			add(sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if f.useStdin {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			add(sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// emit serialises results in the requested format.
func (f *flags) emit(res *jscrawl.Result) error {
	w := os.Stdout
	if f.outputPath != "" && f.outputPath != "-" {
		fh, err := os.Create(f.outputPath)
		if err != nil {
			return err
		}
		defer fh.Close()
		w = fh
	}
	switch strings.ToLower(f.format) {
	case "json", "":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	case "jsonl":
		enc := json.NewEncoder(w)
		for _, p := range res.Pages {
			if err := enc.Encode(p); err != nil {
				return err
			}
		}
		return nil
	case "text":
		keyJS := 0
		for _, js := range res.JavaScript {
			if js != nil && js.IsKey {
				keyJS++
			}
		}
		fmt.Fprintf(w, "JS Crawl: %d seeds → %d pages / %d JS (%d key JS) + %d inline / %d routes / %d endpoints / %d secrets / %dms\n",
			len(res.Seeds), res.Stats.PagesFetched, len(res.JavaScript), keyJS, res.Stats.InlineScriptsFound, len(res.Routes),
			res.Stats.EndpointsFound, res.Stats.SecretsFound, res.DurationMS)
		if len(res.Endpoints) > 0 {
			fmt.Fprintln(w, "\n=== Endpoints ===")
			for _, e := range res.Endpoints {
				fmt.Fprintln(w, "  ", e)
			}
		}
		if len(res.Secrets) > 0 {
			fmt.Fprintln(w, "\n=== Secrets ===")
			for _, s := range res.Secrets {
				fmt.Fprintf(w, "  [%s] %s = %s\n", s.Severity, s.Rule, s.Value)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown --format %q", f.format)
	}
}
