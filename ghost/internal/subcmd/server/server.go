// Package server 提供 Ghost server 子命令：HTTP API + 仪表盘
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/hquip/agent_ai/pkg/active/pivot"
	"github.com/hquip/agent_ai/pkg/cache"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/importers"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/registry"
	"github.com/hquip/agent_ai/pkg/runner"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/hquip/agent_ai/pkg/source/wayback"
)

//go:embed templates/*.html
var templateFS embed.FS

// New 返回 cobra 子命令
func New() *cobra.Command {
	var cfgPath, addr, authToken string
	cmd := &cobra.Command{
		Use:   "server",
		Short: "启动 HTTP API + 仪表盘（GET /, /api/*）",
		RunE: func(_ *cobra.Command, _ []string) error {
			srv, err := newServer(cfgPath)
			if err != nil {
				return err
			}
			srv.collectionPaused = os.Getenv("GHOST_COLLECTION_PAUSED") == "1" || strings.EqualFold(os.Getenv("GHOST_COLLECTION_PAUSED"), "true")
			// ----- 鉴权 token 解析（CLI flag > env > 关闭） -----
			// --auth-token random  → 自动生成；--auth-token "" → 关闭；都没传 → 看 env
			if authToken == "" {
				authToken = os.Getenv("GHOST_AUTH_TOKEN")
			}
			if authToken == "random" {
				buf := make([]byte, 32)
				_, _ = rand.Read(buf)
				authToken = hex.EncodeToString(buf)
				log.Printf("[server] AUTH 自动生成 token = %s （请抄走并通过 ?token=... 或 Authorization: Bearer ... 访问）", authToken)
			}
			if authToken == "" && listenAddressRequiresAuth(addr) {
				buf := make([]byte, 32)
				_, _ = rand.Read(buf)
				authToken = hex.EncodeToString(buf)
				log.Printf("[server] 非本机监听自动启用 token = %s", authToken)
			}
			srv.authToken = authToken
			if authToken == "" {
				log.Printf("[server] ⚠ AUTH 未启用：任何人都能调用 /api/* —— 公网部署务必加 --auth-token random 或环境变量 GHOST_AUTH_TOKEN")
			} else {
				log.Printf("[server] AUTH 已启用（token 长度=%d）", len(authToken))
			}
			// 初始化 SQLite 历史会话存储（失败仅警告，不阻止 server 启动）
			if err := core.InitDB(); err != nil {
				log.Printf("[server] WARN init db: %v (history disabled)", err)
				srv.dbReady = false
			} else {
				srv.dbReady = true
				go srv.recoverTaskCheckpoints()
				go srv.recoverJSIntelJobs()
			}
			srv.startAssetXOutboxWorker()
			stopReconWatch := srv.startReconWatchWorker()
			defer stopReconWatch()
			defer srv.stopAssetXOutboxWorker()
			mux := http.NewServeMux()
			mux.HandleFunc("/api/health", srv.handleHealth)
			mux.HandleFunc("/api/runtime/memory", srv.handleRuntimeMemory)
			mux.HandleFunc("/api/runtime/heap", srv.handleRuntimeHeap)
			mux.HandleFunc("/api/sources", srv.handleSources)
			mux.HandleFunc("/api/veo/status", srv.handleVEOStatus)
			mux.HandleFunc("/api/discovery/status", srv.handleDiscoveryStatus)
			mux.HandleFunc("/api/config", srv.handleConfig)
			mux.HandleFunc("/api/search", srv.handleSearch)
			mux.HandleFunc("/api/run", srv.handleRun)
			mux.HandleFunc("/api/mobile/run", srv.handleMobileRun)
			mux.HandleFunc("/api/mobile/status", srv.handleMobileStatus)
			mux.HandleFunc("/api/cancel", srv.handleCancel)
			mux.HandleFunc("/api/progress", srv.handleProgress)
			mux.HandleFunc("/api/progress_sse", srv.handleProgressSSE)
			mux.HandleFunc("/api/stages", srv.handleStages)
			mux.HandleFunc("/api/result", srv.handleResult)
			mux.HandleFunc("/api/stats", srv.handleStats)
			mux.HandleFunc("/api/retry_failed", srv.handleRetryFailed)
			mux.HandleFunc("/api/import", srv.handleImport)
			mux.HandleFunc("/api/import_smart", srv.handleImportSmart) // POST 智能导入：xlsx/txt → 自动分类 → 主被动联动
			// 历史会话（SQLite 持久化）
			mux.HandleFunc("/api/sessions", srv.handleSessions)         // GET list / DELETE by id / PATCH notes
			mux.HandleFunc("/api/sessions/load", srv.handleSessionLoad) // POST 把 db 会话 hydrate 进 runStore
			mux.HandleFunc("/api/sessions/diff", srv.handleSessionDiff) // GET ?a=&b=  对比 2 个会话的资产差
			// 额外端点（见 endpoints_extra.go）
			mux.HandleFunc("/api/export", srv.handleExport)                        // GET ?id=&fmt=xlsx|csv|json
			mux.HandleFunc("/api/dedup_preview", srv.handleDedupPreview)           // POST ?id=
			mux.HandleFunc("/api/dedup_apply", srv.handleDedupApply)               // POST ?id=&strategy=
			mux.HandleFunc("/api/analyze", srv.handleAnalyze)                      // GET ?id=  根域/地理/ASN
			mux.HandleFunc("/api/relations", srv.handleRelations)                  // GET ?id=&root=  资产关系
			mux.HandleFunc("/api/retry_stage", srv.handleRetryStage)               // POST ?id=&stage=&target=
			mux.HandleFunc("/api/company/candidates", srv.handleCompanyCandidates) // POST 公司名候选预览（不采集）
			srv.registerProjectRoutes(mux)                                         // 项目、范围、会话与 JS 情报运行
			srv.registerHaERoutes(mux)                                             // HaE 规则状态与 AssetX 强制同步
			srv.registerAssetXOutboxRoutes(mux)                                    // AssetX 离线重传队列
			// 主动探测三件套（pkg/active/{subdomain,httpx,portscan}）
			mux.HandleFunc("/api/active/subbrute", srv.handleActiveSubbrute)              // POST 子域名爆破
			mux.HandleFunc("/api/active/httpx", srv.handleActiveHTTPX)                    // POST HTTP 主动探测 + 指纹
			mux.HandleFunc("/api/active/portscan", srv.handleActivePortscan)              // POST TCP connect 端口扫
			mux.HandleFunc("/api/active/portscan/status", srv.handleActivePortscanStatus) // GET async scan progress
			mux.HandleFunc("/api/active/portscan/cancel", srv.handleActivePortscanCancel) // POST async scan cancel
			mux.HandleFunc("/api/active/dnsadv", srv.handleActiveDNSAdv)                  // POST AXFR + 子域接管检测
			mux.HandleFunc("/api/active/jscrawl", srv.handleActiveJSCrawl)                // POST JS 递归爬取 + API/secret 暴露
			mux.HandleFunc("/api/active/katana/status", srv.handleKatanaStatus)           // GET 检测外置 katana 二进制是否可用
			mux.HandleFunc("/api/active/tlscert", srv.handleActiveTLSCert)                // POST TLS handshake + crt.sh + favicon hash
			mux.HandleFunc("/api/active/dnsrecord", srv.handleActiveDNSRecord)            // POST 全类型 DNS 枚举 + TXT token
			mux.HandleFunc("/api/active/sensifile", srv.handleActiveSensifile)            // POST 敏感文件存在性
			mux.HandleFunc("/api/active/cdninfo", srv.handleActiveCDNInfo)                // POST CDN/WAF 指纹 + 源站 hunt
			mux.HandleFunc("/api/active/asn", srv.handleActiveASN)                        // POST ASN/BGP 网段扩展
			mux.HandleFunc("/api/active/whoisrdap", srv.handleActiveWhoisRDAP)            // POST RDAP + WHOIS 实时查
			mux.HandleFunc("/api/active/webmeta", srv.handleActiveWebMeta)                // POST 网页元信息 + robots/sitemap
			mux.HandleFunc("/", srv.handleDashboard)

			log.Printf("[server] listening on %s （配置=%s, 数据源=%d, history=%v, auth=%v）", addr, cfgPath, len(srv.sources), srv.dbReady, srv.authToken != "")

			// 配置 HTTP Server：添加超时防 Slowloris + graceful shutdown
			httpSrv := &http.Server{
				Addr:              addr,
				Handler:           srv.withBasePath(withCORS(srv.withAuth(srv.withCollectionPause(mux)))),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				WriteTimeout:      120 * time.Second, // 长因为 SSE 流
				IdleTimeout:       60 * time.Second,
			}

			// Graceful shutdown: 监听 SIGINT/SIGTERM
			shutdownCh := make(chan os.Signal, 1)
			signal.Notify(shutdownCh, syscall.SIGINT, syscall.SIGTERM)
			go func() {
				sig := <-shutdownCh
				log.Printf("[server] 收到信号 %v，开始优雅关停...", sig)
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := httpSrv.Shutdown(ctx); err != nil {
					log.Printf("[server] shutdown error: %v", err)
				}
			}()

			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				return err
			}
			log.Printf("[server] 已关停")
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "config.yaml", "配置文件路径")
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "监听地址（默认仅本机）")
	cmd.Flags().StringVar(&authToken, "auth-token", "", "API 鉴权 token；'random' = 自动生成 32 字节 hex；空 = 关闭鉴权（也可用环境变量 GHOST_AUTH_TOKEN）")
	return cmd
}

// listenAddressRequiresAuth treats an empty host (for example :8080) as a
// non-local bind because net/http resolves it to all interfaces.
func listenAddressRequiresAuth(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return true
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

// ----------- 内部：runStore / server -----------

type runStore struct {
	mu   sync.RWMutex
	data map[string]*runEntry
	keys []string
	max  int
}

type runEntry struct {
	ID        string   `json:"id"`
	ProjectID int      `json:"project_id,omitempty"`
	Target    string   `json:"target"`
	Sources   []string `json:"sources"`
	// Strict records the filtering mode used by this run. Targets keeps the
	// normalized target list because Target is a display string for batches.
	Strict  bool     `json:"strict"`
	Targets []string `json:"-"`
	// Assets：当前视图（经默认 smart 去重 / 或 dedup_apply 后的结果）。
	// 所有展示/导出/统计都基于这份。
	Assets []*models.Asset `json:"assets"`
	// RawAssets：采集结束后的原始资产堆（未去重的全 union）。
	// 仅保留在内存里，专门服务于 dedup_preview / dedup_apply：
	// 切去重策略时无需重跑采集，直接基于这份重算 Assets。
	// 不入 db、不进 JSON 序列化给前端（前端只看 Assets，避免 payload 翻倍）。
	RawAssets []*models.Asset `json:"-"`
	When      time.Time       `json:"when"`
	// 异步采集状态（仅 /api/run 路径填）
	Status            string               `json:"status"` // "running" | "done" | "error"
	StartedAt         time.Time            `json:"started_at,omitempty"`
	FinishedAt        time.Time            `json:"finished_at,omitempty"`
	Total             int                  `json:"total"` // 计划跑的 source 数
	Events            []runner.SourceEvent `json:"-"`     // 详细事件流（progress 端点单独读）
	ErrMsg            string               `json:"err_msg,omitempty"`
	DBID              int                  `json:"db_id,omitempty"` // SQLite sessions.id；0 = 未入库
	AssetXIngest      *assetXIngestSummary `json:"assetx_ingest,omitempty"`
	AutoJSRunID       int                  `json:"auto_js_run_id,omitempty"`
	AutoJSSeeds       int                  `json:"auto_js_seeds,omitempty"`
	AutoJSError       string               `json:"auto_js_error,omitempty"`
	HistoricalJSRunID int                  `json:"historical_js_run_id,omitempty"`
	HistoricalJSSeeds int                  `json:"historical_js_seeds,omitempty"`
	HistoricalJSError string               `json:"historical_js_error,omitempty"`
	// 多目标批量进度（单目标场景：TargetTotal=1, TargetIdx=1, CurrentTarget=Target）
	TargetTotal   int        `json:"target_total"`             // 计划跑的目标数（>=1）
	TargetIdx     int        `json:"target_idx"`               // 当前跑到第几个（1-based；done 后 = TargetTotal）
	CurrentTarget string     `json:"current_target,omitempty"` // 当前正在跑的目标字符串
	mu            sync.Mutex `json:"-"`
	// cancel：handleRun 启动时填入；handleCancel 调用以中断采集协程
	cancel context.CancelFunc `json:"-"`
	// Canceled：true = 该会话被用户主动取消（区别于天然 done / error）
	Canceled bool `json:"canceled,omitempty"`
	// retrying prevents two stage retries from concurrently replacing the same
	// RawAssets/Assets snapshot.
	retrying bool      `json:"-"`
	Request  searchReq `json:"-"`
}

// appendEvent 线程安全追加事件
func (e *runEntry) appendEvent(ev runner.SourceEvent) {
	e.mu.Lock()
	e.Events = append(e.Events, ev)
	e.mu.Unlock()
}

// snapshotEvents 拷一份事件切片（避免读写竞争）
func (e *runEntry) snapshotEvents() []runner.SourceEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]runner.SourceEvent, len(e.Events))
	copy(out, e.Events)
	return out
}

func cloneAssetSlice(in []*models.Asset) []*models.Asset {
	if in == nil {
		return nil
	}
	out := make([]*models.Asset, len(in))
	copy(out, in)
	return out
}

func (e *runEntry) snapshotAssets() []*models.Asset {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneAssetSlice(e.Assets)
}

func (e *runEntry) snapshotRawAssets() []*models.Asset {
	e.mu.Lock()
	defer e.mu.Unlock()
	return cloneAssetSlice(e.RawAssets)
}

// snapshotJSON builds a detached response value. JSON encoding a live
// runEntry while the worker updates it would otherwise race on slices and
// status fields, especially for large jobs that are still running.
func (e *runEntry) snapshotJSON() runEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return runEntry{
		ID:                e.ID,
		ProjectID:         e.ProjectID,
		Target:            e.Target,
		Sources:           append([]string(nil), e.Sources...),
		Strict:            e.Strict,
		Targets:           append([]string(nil), e.Targets...),
		Assets:            cloneAssetSlice(e.Assets),
		When:              e.When,
		Status:            e.Status,
		StartedAt:         e.StartedAt,
		FinishedAt:        e.FinishedAt,
		Total:             e.Total,
		ErrMsg:            e.ErrMsg,
		DBID:              e.DBID,
		AssetXIngest:      e.AssetXIngest,
		AutoJSRunID:       e.AutoJSRunID,
		AutoJSSeeds:       e.AutoJSSeeds,
		AutoJSError:       e.AutoJSError,
		HistoricalJSRunID: e.HistoricalJSRunID,
		HistoricalJSSeeds: e.HistoricalJSSeeds,
		HistoricalJSError: e.HistoricalJSError,
		TargetTotal:       e.TargetTotal,
		TargetIdx:         e.TargetIdx,
		CurrentTarget:     e.CurrentTarget,
		Canceled:          e.Canceled,
	}
}

// installRunCancel closes the race where a user cancels immediately after
// /api/run returns, before the worker has installed its cancel function.
func installRunCancel(e *runEntry, cancel context.CancelFunc) {
	e.mu.Lock()
	e.cancel = cancel
	canceled := e.Canceled
	e.mu.Unlock()
	if canceled && cancel != nil {
		cancel()
	}
}

func newRunStore(max int) *runStore {
	return &runStore{data: make(map[string]*runEntry), max: max}
}

func (s *runStore) put(e *runEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.data[e.ID]; !exists {
		s.keys = append(s.keys, e.ID)
	}
	s.data[e.ID] = e
	for len(s.keys) > s.max {
		evict := s.keys[0]
		s.keys = s.keys[1:]
		delete(s.data, evict)
	}
}

func (s *runStore) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, id)
	for i, key := range s.keys {
		if key == id {
			s.keys = append(s.keys[:i], s.keys[i+1:]...)
			break
		}
	}
}

func (s *runStore) get(id string) (*runEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.data[id]
	return e, ok
}

type server struct {
	collectionPaused bool
	cfgPath          string
	cfg              *config.Config
	cfgMu            sync.RWMutex
	sources          map[string]source.Source
	store            *runStore
	dbReady          bool   // SQLite 是否可用；为 false 时 SaveSession 跳过、history endpoint 返回 503
	authToken        string // 鉴权 token；空串=不鉴权（兼容旧部署）
	// runCache 被动采集结果缓存（跨请求持久化）；nil = 禁用。
	runCache       cache.Cache
	runCacheTTL    time.Duration
	portscanMu     sync.RWMutex
	portscanJobs   map[string]*portscanJob
	ruleRuntime    *haeRuntime
	jsJobsMu       sync.Mutex
	jsJobs         map[string]*jsIntelJob
	jsScheduleMu   sync.Mutex
	jsGlobalSlot   chan struct{}
	jsProjectSlot  map[int]chan struct{}
	assetXOutbox   *assetXOutboxRuntime
	dnsBruteLookup dnsBruteExecutor
	pivotLookup    func(context.Context, pivot.Query) ([]*models.Asset, error)
}

func newServer(cfgPath string) (*server, error) {
	cfg, err := config.LoadFromFile(cfgPath)
	if err != nil {
		log.Printf("[warn] 加载配置 %s 失败：%v；继续以默认配置启动", cfgPath, err)
		cfg = &config.Config{}
		cfg.Runner.Timeout = 60
	}
	c, ttl := newRunCache()
	ruleRuntime, err := newHaERuntime(cfg.AssetX)
	if err != nil {
		return nil, fmt.Errorf("configure AssetX HaE integration: %w", err)
	}
	return &server{
		cfgPath:       cfgPath,
		cfg:           cfg,
		sources:       registry.AllSources(),
		store:         newRunStore(50),
		runCache:      c,
		runCacheTTL:   ttl,
		portscanJobs:  make(map[string]*portscanJob),
		jsJobs:        make(map[string]*jsIntelJob),
		jsGlobalSlot:  make(chan struct{}, maxConcurrentJSIntelWorkers),
		jsProjectSlot: make(map[int]chan struct{}),
		ruleRuntime:   ruleRuntime,
		assetXOutbox:  &assetXOutboxRuntime{wake: make(chan struct{}, 1)},
	}, nil
}

// recoverTaskCheckpoints resumes tasks that were still running when the
// previous process stopped. Completed sources are loaded from the checkpoint;
// only the unfinished source set is submitted to handleRun.
func (s *server) recoverTaskCheckpoints() {
	if s.collectionPaused {
		return
	}
	checkpoints, err := core.ListRunningTaskCheckpoints()
	if err != nil {
		log.Printf("[checkpoint] list: %v", err)
		return
	}
	for _, cp := range checkpoints {
		if strings.TrimSpace(cp.Request) == "" {
			_ = core.FinishTaskCheckpoint(cp.ID, "interrupted")
			continue
		}
		var kind struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal([]byte(cp.Request), &kind) == nil && kind.Kind == "active-portscan" {
			if err := s.startRecoveredPortscan(cp); err != nil {
				_ = core.FinishTaskCheckpoint(cp.ID, "error")
				log.Printf("[portscan checkpoint] resume %s failed: %v", cp.ID, err)
			} else {
				log.Printf("[portscan checkpoint] resumed task %s", cp.ID)
			}
			continue
		}
		_ = core.FinishTaskCheckpoint(cp.ID, "interrupted")
		u := "/api/run?resume=" + neturl.QueryEscape(cp.ID)
		req := httptest.NewRequest(http.MethodPost, u, bytes.NewBufferString(cp.Request))
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.handleRun(recorder, req)
		if recorder.Code >= 300 {
			// 关键：失败了必须把状态改成终态。ListRunningTaskCheckpoints 捞的是
			// status IN ('running','interrupted')，而这条在调用前刚被标成 interrupted。
			// 不改的话每次进程启动都会重新捞出来、重新失败一次，永远循环下去。
			// 409「没有未完成的目标」是正常的干完了，记 done；其余算 error。
			finalStatus := "error"
			if recorder.Code == http.StatusConflict {
				finalStatus = "done"
			}
			_ = core.FinishTaskCheckpoint(cp.ID, finalStatus)
			log.Printf("[checkpoint] resume %s failed: status=%d body=%s（已标记为 %s，不再重复恢复）",
				cp.ID, recorder.Code, strings.TrimSpace(recorder.Body.String()), finalStatus)
			continue
		}
		log.Printf("[checkpoint] resumed task %s", cp.ID)
		// 逐个恢复，跑完一个再起下一个。
		//
		// 以前是循环里一次性把所有中断的任务全 POST 出去，于是它们同时在跑。每个运行
		// 都有自己的 Limiter，N 个并行运行 = N × 用户设的并发数打到对方站点上，
		// 而且互相抢带宽/代理，谁都跑不快（实测两轮 723 目标同时恢复，单目标耗时
		// 从 33 秒劣化到 65~196 秒）。用户设并发 30 时期望的是 30，不是 60。
		s.waitRunFinished(cp.ID)
	}
}

// waitRunFinished 阻塞到指定运行离开 running 状态。只给 recoverTaskCheckpoints 用，
// 它本身跑在独立 goroutine 里（server.go 启动处的 go srv.recoverTaskCheckpoints()），
// 阻塞不影响 HTTP 服务。
func (s *server) waitRunFinished(id string) {
	for {
		entry, ok := s.store.get(id)
		if !ok {
			return
		}
		entry.mu.Lock()
		status := entry.Status
		entry.mu.Unlock()
		if status != "running" {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

// freshRunSources creates a private source registry for one task. Source
// instances hold mutable request configuration (keys, cookies, proxy and
// clients); sharing the dashboard registry across concurrent tasks lets one
// task overwrite another task's configuration.
func freshRunSources() map[string]source.Source {
	return registry.AllSources()
}

// newRunCache 初始化被动源结果缓存。默认开启（FileCache，TTL 1h），可用环境变量调整：
//   - GHOST_CACHE=off            完全禁用
//   - GHOST_CACHE_TTL=<秒>      覆盖 TTL（<=0 也禁用）
//   - GHOST_CACHE_DIR=<路径>   覆盖缓存目录
func newRunCache() (cache.Cache, time.Duration) {
	if strings.EqualFold(os.Getenv("GHOST_CACHE"), "off") {
		return nil, 0
	}
	ttl := time.Hour
	if v := os.Getenv("GHOST_CACHE_TTL"); v != "" {
		if secs, err := strconv.Atoi(v); err == nil {
			if secs <= 0 {
				return nil, 0
			}
			ttl = time.Duration(secs) * time.Second
		}
	}
	dir := os.Getenv("GHOST_CACHE_DIR")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil || base == "" {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "ghost", "recon-cache")
	}
	return cache.NewFileCache(dir), ttl
}

// ----------- 工具函数 -----------

func randomID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

const configSecretPlaceholder = "__GHOST_SECRET__"

// editableEngineNames lists every source that needs an API key, so the
// dashboard's "测绘引擎 Key" form can edit all of them.
// Keep alphabetical for stable UI order. Sources NOT listed here (e.g. ones
// that take no key, or that derive their key from fofa/quake like
// supply_pivots / supply_vendor / path_pivot) shouldn't appear in the form.
var editableEngineNames = []string{
	"abuseipdb",
	"aiqicha",
	"bdziyi",
	"binaryedge",
	"breachdirectory",
	"censys",
	"chaos",
	"daydaymap",
	"dnsdumpster",
	"driftnet",
	"fofa",
	"fullhunt",
	"github_code",
	"github_commits",
	"github_secrets",
	"gitlab_code",
	"greynoise",
	"hibp",
	"hunt_io",
	"hunter",
	"hunter_io",
	"hunter_verify",
	"intelx",
	"intelx_leaks",
	"leakix",
	"netlas",
	"onyphe",
	"pdns_circl",
	"publicwww",
	"qichacha",
	"quake",
	"securitytrails",
	"shodan",
	"shodan_enrich",
	"tianyancha",
	"validin",
	"viewdns",
	"virustotal",
	"zerozone",
	"zerozone_extra",
	"zerozone_domain",
	"zerozone_code",
	"zoomeye",
}

var editableCoreEngineNames = map[string]struct{}{
	"fofa":     {},
	"hunter":   {},
	"quake":    {},
	"shodan":   {},
	"zerozone": {},
	"zoomeye":  {},
}

func isEditableCoreEngine(name string) bool {
	_, ok := editableCoreEngineNames[name]
	return ok
}

type editableEngineDoc struct {
	API        string `json:"api,omitempty"`
	URL        string `json:"url,omitempty"`
	Credential string `json:"credential,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

var editableEngineDocs = map[string]editableEngineDoc{
	"abuseipdb":       {API: "AbuseIPDB IP reputation API", URL: "https://www.abuseipdb.com/account/api", Credential: "key", Scope: "source"},
	"aiqicha":         {API: "Aiqicha company assets", URL: "https://www.aiqicha.com/", Credential: "cookie", Scope: "source"},
	"bdziyi":          {API: "BDZiyi · FOFA / ZoomEye / ICP 共用登录态", URL: "https://bdziyi.com/", Credential: "cookie", Scope: "source"},
	"binaryedge":      {API: "BinaryEdge API", URL: "https://app.binaryedge.io/account/api", Credential: "key", Scope: "source"},
	"breachdirectory": {API: "BreachDirectory API via RapidAPI", URL: "https://rapidapi.com/rohan-patra/api/breachdirectory", Credential: "RapidAPI key", Scope: "source"},
	"censys":          {API: "Censys Search API", URL: "https://search.censys.io/account/api", Credential: "key", Scope: "source"},
	"chaos":           {API: "ProjectDiscovery Chaos API", URL: "https://chaos.projectdiscovery.io/", Credential: "key", Scope: "source"},
	"daydaymap":       {API: "DayDayMap API", URL: "https://www.daydaymap.com/", Credential: "key", Scope: "source"},
	"dnsdumpster":     {API: "DNSDumpster API", URL: "https://api.dnsdumpster.com/", Credential: "key", Scope: "source"},
	"driftnet":        {API: "Driftnet domain intelligence API", URL: "https://driftnet.io/", Credential: "key", Scope: "source"},
	"fofa":            {API: "FOFA asset search API", URL: "https://fofa.info/api", Credential: "key or keys", Scope: "engine"},
	"fullhunt":        {API: "FullHunt API", URL: "https://fullhunt.io/docs/", Credential: "key", Scope: "source"},
	"github_code":     {API: "GitHub REST/Search API", URL: "https://github.com/settings/tokens", Credential: "token/key", Scope: "source"},
	"github_commits":  {API: "GitHub Commit Search API", URL: "https://github.com/settings/tokens", Credential: "token/key", Scope: "source"},
	"github_secrets":  {API: "GitHub Code Search API", URL: "https://github.com/settings/tokens", Credential: "token/key", Scope: "source"},
	"gitlab_code":     {API: "GitLab Search API (scope=blobs)", URL: "https://gitlab.com/-/user_settings/personal_access_tokens", Credential: "token/key", Scope: "source"},
	"greynoise":       {API: "GreyNoise IP intelligence API", URL: "https://viz.greynoise.io/account/api-key", Credential: "key", Scope: "source"},
	"hibp":            {API: "Have I Been Pwned API", URL: "https://haveibeenpwned.com/API/Key", Credential: "key", Scope: "source"},
	"hunt_io":         {API: "Hunt.io intelligence API", URL: "https://hunt.io/developer", Credential: "key", Scope: "source"},
	"hunter":          {API: "Qianxin Hunter asset search API", URL: "https://hunter.qianxin.com/", Credential: "key or keys", Scope: "engine"},
	"hunter_io":       {API: "Hunter.io Domain Search API", URL: "https://hunter.io/api-keys", Credential: "key", Scope: "source"},
	"hunter_verify":   {API: "Hunter.io Email Verifier API", URL: "https://hunter.io/api-keys", Credential: "key", Scope: "source"},
	"intelx":          {API: "Intelligence X API", URL: "https://intelx.io/account?tab=developer", Credential: "key", Scope: "source"},
	"intelx_leaks":    {API: "Intelligence X API", URL: "https://intelx.io/account?tab=developer", Credential: "key", Scope: "source"},
	"leakix":          {API: "LeakIX API", URL: "https://leakix.net/", Credential: "key", Scope: "source"},
	"netlas":          {API: "Netlas Search API", URL: "https://app.netlas.io/profile/", Credential: "key", Scope: "source"},
	"onyphe":          {API: "ONYPHE API", URL: "https://www.onyphe.io/api/", Credential: "key", Scope: "source"},
	"pdns_circl":      {API: "CIRCL Passive DNS API", URL: "https://www.circl.lu/services/passive-dns/", Credential: "user:pass or Basic token", Scope: "source"},
	"publicwww":       {API: "PublicWWW API", URL: "https://publicwww.com/api/", Credential: "key", Scope: "source"},
	"qichacha":        {API: "Qichacha company assets", URL: "https://www.qcc.com/", Credential: "cookie", Scope: "source"},
	"quake":           {API: "360 Quake asset search API", URL: "https://quake.360.net/", Credential: "key or keys", Scope: "engine"},
	"securitytrails":  {API: "SecurityTrails API", URL: "https://securitytrails.com/corp/apidocs", Credential: "key", Scope: "source"},
	"shodan":          {API: "Shodan API", URL: "https://account.shodan.io/", Credential: "key or keys", Scope: "engine"},
	"shodan_enrich":   {API: "Shodan Host API", URL: "https://account.shodan.io/", Credential: "key; can reuse shodan", Scope: "source"},
	"tianyancha":      {API: "Tianyancha company assets", URL: "https://www.tianyancha.com/", Credential: "cookie + tycid/auth_token", Scope: "source"},
	"validin":         {API: "Validin API", URL: "https://app.validin.com/", Credential: "key", Scope: "source"},
	"viewdns":         {API: "ViewDNS.info API", URL: "https://viewdns.info/api/", Credential: "key", Scope: "source"},
	"virustotal":      {API: "VirusTotal API", URL: "https://www.virustotal.com/gui/my-apikey", Credential: "key", Scope: "source"},
	"zerozone":        {API: "0.zone API", URL: "https://0.zone/", Credential: "key or keys", Scope: "engine"},
	"zerozone_extra":  {API: "0.zone 域名 / 重要代码文档", URL: "https://0.zone/", Credential: "key; can reuse zerozone", Scope: "source"},
	"zerozone_domain": {API: "0.zone 域名", URL: "https://0.zone/", Credential: "reuse zerozone_extra / zerozone", Scope: "source"},
	"zerozone_code":   {API: "0.zone 代码凭据实值泄露", URL: "https://0.zone/", Credential: "reuse zerozone_extra / zerozone", Scope: "source"},
	"zoomeye":         {API: "ZoomEye API", URL: "https://www.zoomeye.org/", Credential: "key or keys", Scope: "engine"},
}

// engineCategories drives the dashboard's grouped 测绘引擎 Key panel. Order
// here is the order the dashboard renders the sections in. Engine names not
// referenced here automatically fall into the trailing "其它" bucket so a
// new editable engine that someone forgets to categorise still shows up.
type engineCategoryDef struct {
	Title string   `json:"title"`
	Hint  string   `json:"hint,omitempty"`
	Names []string `json:"names"`
}

var engineCategories = []engineCategoryDef{
	{
		Title: "BDZiyi 快速配置",
		Hint:  "只配置一个 Cookie，FOFA / ZoomEye / ICP 自动共用；留空保留，勾选清空才删除。",
		Names: []string{"bdziyi"},
	},
	{
		Title: "测绘引擎",
		Hint:  "全网测绘 / 资产搜索；多数支持 query DSL 与配额并发。",
		Names: []string{
			"fofa", "quake", "hunter", "zoomeye", "shodan", "censys",
			"binaryedge", "netlas", "fullhunt", "daydaymap", "onyphe",
			"leakix", "publicwww", "shodan_enrich",
			"zerozone", "zerozone_extra",
		},
	},
	{
		Title: "Passive DNS / 反查",
		Hint:  "历史 DNS / WHOIS 反查 / 子域接口。",
		Names: []string{
			"chaos", "securitytrails", "virustotal", "dnsdumpster",
			"viewdns", "pdns_circl", "validin", "hunt_io",
		},
	},
	{
		Title: "威胁情报",
		Hint:  "恶意 IP / 扫描器标签 / IOC 富化。",
		Names: []string{"greynoise", "abuseipdb", "driftnet"},
	},
	{
		Title: "邮件 / 数据泄露",
		Hint:  "邮箱发现、HIBP、撞库、Intelligence X 暗网索引。",
		Names: []string{
			"hibp", "breachdirectory", "intelx", "intelx_leaks",
			"hunter_io", "hunter_verify",
		},
	},
	{
		Title: "GitHub / 代码搜索",
		Hint:  "GitHub 代码、commits、密钥泄露扫描。",
		Names: []string{"github_code", "github_commits", "github_secrets"},
	},
	{
		Title: "企业信息源",
		Hint:  "企业结构、备案、APP、公众号等公开企业资产信息。",
		Names: []string{"aiqicha", "tianyancha", "qichacha"},
	},
}

type webConfigRunner struct {
	EnabledSources []string `json:"enabled_sources"`
	Proxy          string   `json:"proxy"`
	NoProxy        string   `json:"no_proxy"`
	DNSServers     []string `json:"dns_servers"`
	UserAgent      string   `json:"user_agent"`
	MaxConcurrency int      `json:"max_concurrency"`
	Timeout        int      `json:"timeout"`
}

type webConfigEngine struct {
	Enabled    bool   `json:"enabled"`
	HasKey     bool   `json:"has_key"`
	HasCookie  bool   `json:"has_cookie"`
	HasKeys    bool   `json:"has_keys"`
	KeysCount  int    `json:"keys_count"`
	Email      string `json:"email"`
	Proxy      string `json:"proxy"`
	Timeout    int    `json:"timeout"`
	Size       int    `json:"size"`
	API        string `json:"api,omitempty"`
	URL        string `json:"url,omitempty"`
	Credential string `json:"credential,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

type webConfigEngineUpdate struct {
	Enabled     bool     `json:"enabled"`
	Key         string   `json:"key"`
	ClearKey    bool     `json:"clear_key"`
	Cookie      string   `json:"cookie"`
	ClearCookie bool     `json:"clear_cookie"`
	Keys        []string `json:"keys"`
	ClearKeys   bool     `json:"clear_keys"`
	Email       string   `json:"email"`
	Proxy       string   `json:"proxy"`
	Timeout     int      `json:"timeout"`
	Size        int      `json:"size"`
}

// engineCategoryView is the response shape for a category section. The
// Engines list inside is the *resolved* set actually present in Engines map,
// preserving the order declared in engineCategories. A trailing "其它" view
// catches any engine the backend returned that isn't categorised yet.
type engineCategoryView struct {
	Title   string   `json:"title"`
	Hint    string   `json:"hint,omitempty"`
	Engines []string `json:"engines"`
}

type webConfigResponse struct {
	OK                    bool                       `json:"ok"`
	Path                  string                     `json:"path"`
	SecretPlaceholder     string                     `json:"secret_placeholder"`
	Runner                webConfigRunner            `json:"runner"`
	Engines               map[string]webConfigEngine `json:"engines"`
	EngineCategories      []engineCategoryView       `json:"engine_categories"`
	SourcesYAML           string                     `json:"sources_yaml"`
	ExtraYAML             string                     `json:"extra_yaml"`
	RegisteredSourceNames []string                   `json:"registered_source_names"`
}

type webConfigUpdate struct {
	Runner      webConfigRunner                  `json:"runner"`
	Engines     map[string]webConfigEngineUpdate `json:"engines"`
	SourcesYAML string                           `json:"sources_yaml"`
	ExtraYAML   string                           `json:"extra_yaml"`
}

func cloneConfig(c *config.Config) (*config.Config, error) {
	if c == nil {
		return &config.Config{
			Engines: make(map[string]config.EngineConfig),
			Sources: make(map[string]any),
			Extra:   make(map[string]any),
		}, nil
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	var out config.Config
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out.Engines == nil {
		out.Engines = make(map[string]config.EngineConfig)
	}
	if out.Sources == nil {
		out.Sources = make(map[string]any)
	}
	if out.Extra == nil {
		out.Extra = make(map[string]any)
	}
	return &out, nil
}

func (s *server) configSnapshot() *config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	cp, err := cloneConfig(s.cfg)
	if err != nil {
		log.Printf("[server] WARN clone config: %v", err)
		return &config.Config{
			Engines: make(map[string]config.EngineConfig),
			Sources: make(map[string]any),
			Extra:   make(map[string]any),
		}
	}
	return cp
}

func cleanStringList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func isSensitiveConfigKey(k string) bool {
	k = strings.ToLower(k)
	for _, part := range []string{"key", "token", "secret", "password", "passwd", "credential", "auth", "cookie"} {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

func isSecretPlaceholder(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) == configSecretPlaceholder
}

func hasNonEmptyConfigValue(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != "" && strings.TrimSpace(x) != configSecretPlaceholder
	case []string:
		for _, item := range x {
			if hasNonEmptyConfigValue(item) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if hasNonEmptyConfigValue(item) {
				return true
			}
		}
	case map[string]any:
		for _, item := range x {
			if hasNonEmptyConfigValue(item) {
				return true
			}
		}
	default:
		return x != nil
	}
	return false
}

func redactConfigValue(v any, sensitive bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = redactConfigValue(item, sensitive || isSensitiveConfigKey(k))
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			ks := fmt.Sprint(k)
			out[ks] = redactConfigValue(item, sensitive || isSensitiveConfigKey(ks))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactConfigValue(item, sensitive)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactConfigValue(item, sensitive)
		}
		return out
	case string:
		if sensitive && strings.TrimSpace(x) != "" {
			return configSecretPlaceholder
		}
		return x
	default:
		if sensitive && hasNonEmptyConfigValue(x) {
			return configSecretPlaceholder
		}
		return x
	}
}

func restoreConfigSecrets(next any, old any, sensitive bool) any {
	if sensitive && isSecretPlaceholder(next) {
		return old
	}
	switch n := next.(type) {
	case map[string]any:
		var oldMap map[string]any
		if om, ok := old.(map[string]any); ok {
			oldMap = om
		}
		for k, item := range n {
			n[k] = restoreConfigSecrets(item, oldMap[k], sensitive || isSensitiveConfigKey(k))
		}
		return n
	case []any:
		oldSlice := anySlice(old)
		for i, item := range n {
			var oldItem any
			if i < len(oldSlice) {
				oldItem = oldSlice[i]
			}
			n[i] = restoreConfigSecrets(item, oldItem, sensitive)
		}
		return n
	default:
		return n
	}
}

func anySlice(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = item
		}
		return out
	default:
		return nil
	}
}

func parseConfigYAMLMap(text string) (map[string]any, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return make(map[string]any), nil
	}
	var out map[string]any
	if err := yaml.Unmarshal([]byte(text), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = make(map[string]any)
	}
	return out, nil
}

func configYAMLString(v any) string {
	data, err := yaml.Marshal(redactConfigValue(v, false))
	if err != nil {
		return "{}\n"
	}
	return string(data)
}

func configHasCredential(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			if isSensitiveConfigKey(k) && hasNonEmptyConfigValue(item) {
				return true
			}
			if configHasCredential(item) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if configHasCredential(item) {
				return true
			}
		}
	}
	return false
}

func engineHasCredential(ec config.EngineConfig) bool {
	return strings.TrimSpace(ec.Key) != "" || len(cleanStringList(ec.Keys)) > 0
}

func sourceHasConfiguredCredential(cfg *config.Config, name string) bool {
	if cfg == nil {
		return false
	}
	if name == "zerozone_mobile" && sourceHasConfiguredCredential(cfg, "zerozone") {
		return true
	}
	if (name == "zerozone_domain" || name == "zerozone_code") && (sourceHasConfiguredCredential(cfg, "zerozone_extra") || sourceHasConfiguredCredential(cfg, "zerozone")) {
		return true
	}
	if ec, ok := cfg.Engines[name]; ok && engineHasCredential(ec) {
		return true
	}
	if configHasCredential(cfg.GetSourceConfig(name)) {
		return true
	}
	if name == "supply_pivots" || name == "supply_vendor" || name == "supply_auto" || name == "path_pivot" {
		if ec, ok := cfg.Engines["fofa"]; ok && engineHasCredential(ec) {
			return true
		}
		if ec, ok := cfg.Engines["quake"]; ok && engineHasCredential(ec) {
			return true
		}
	}
	return false
}

func configStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" && strings.TrimSpace(v) != configSecretPlaceholder {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func configStringListField(m map[string]any, key string) []string {
	if v, ok := m[key].([]string); ok {
		return cleanStringList(v)
	}
	if v, ok := m[key].([]any); ok {
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return cleanStringList(out)
	}
	return nil
}

func configIntField(m map[string]any, key string) int {
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case float32:
		return int(v)
	}
	return 0
}

func configMapForSource(cfg *config.Config, name string) map[string]any {
	if cfg == nil {
		return nil
	}
	if cfg.Sources != nil {
		if m, ok := cfg.Sources[name].(map[string]any); ok {
			return m
		}
	}
	return cfg.GetSourceConfig(name)
}

func sourceConfigMapForWrite(sources map[string]any, name string) map[string]any {
	if sources == nil {
		return nil
	}
	if m, ok := sources[name].(map[string]any); ok {
		return m
	}
	m := make(map[string]any)
	sources[name] = m
	return m
}

func fillWebEngineFromSource(e *webConfigEngine, m map[string]any) {
	if len(m) == 0 {
		return
	}
	if !e.HasKey && configHasCredential(m) {
		e.HasKey = true
	}
	if !e.HasKeys {
		keys := configStringListField(m, "keys")
		e.HasKeys = len(keys) > 0
		e.KeysCount = len(keys)
	}
	if e.Email == "" {
		e.Email = configStringField(m, "email", "fofa_email")
	}
	if e.Proxy == "" {
		e.Proxy = configStringField(m, "proxy")
	}
	if e.Timeout == 0 {
		e.Timeout = configIntField(m, "timeout")
	}
	if e.Size == 0 {
		e.Size = configIntField(m, "size")
	}
}

func applyWebConfigUpdateToSource(m map[string]any, upd webConfigEngineUpdate) {
	key := strings.TrimSpace(upd.Key)
	if upd.ClearKey {
		m["key"] = ""
	} else if key != "" && key != configSecretPlaceholder {
		m["key"] = key
	}
	keys := cleanStringList(upd.Keys)
	if upd.ClearKeys {
		delete(m, "keys")
	} else if len(keys) > 0 {
		m["keys"] = keys
	}
	if email := strings.TrimSpace(upd.Email); email != "" {
		m["email"] = email
	} else {
		delete(m, "email")
	}
	if proxy := strings.TrimSpace(upd.Proxy); proxy != "" {
		m["proxy"] = proxy
	} else {
		delete(m, "proxy")
	}
	if upd.Timeout > 0 {
		m["timeout"] = upd.Timeout
	} else {
		delete(m, "timeout")
	}
	if upd.Size > 0 {
		m["size"] = upd.Size
	} else {
		delete(m, "size")
	}
}

func (s *server) webConfigResponse(cfg *config.Config, ok bool) webConfigResponse {
	if cfg == nil {
		cfg = &config.Config{}
	}
	engines := make(map[string]webConfigEngine)
	names := append([]string{}, editableEngineNames...)
	seenNames := make(map[string]bool, len(names)+len(cfg.Engines))
	for _, name := range names {
		seenNames[name] = true
	}
	for name := range cfg.Engines {
		if isBDZiyiSource(name) {
			continue
		}
		if !seenNames[name] {
			names = append(names, name)
			seenNames[name] = true
		}
	}
	sort.Strings(names)
	for _, name := range names {
		ec := cfg.Engines[name]
		keys := cleanStringList(ec.Keys)
		item := webConfigEngine{
			Enabled:   ec.Enabled,
			HasKey:    strings.TrimSpace(ec.Key) != "",
			HasKeys:   len(keys) > 0,
			KeysCount: len(keys),
			Email:     ec.Email,
			Proxy:     ec.Proxy,
			Timeout:   ec.Timeout,
			Size:      ec.Size,
		}
		fillWebEngineFromSource(&item, configMapForSource(cfg, name))
		if name == "bdziyi" {
			item.HasKey = false
			item.HasCookie = configStringField(cfg.GetSourceConfig("bdziyi"), "cookie") != ""
			if !item.HasCookie {
				for _, mode := range bdziyiSources {
					m := cfg.GetSourceConfig(mode)
					item.HasCookie = item.HasCookie || configStringField(m, "cookie") != ""
					if cookies, ok := m["cookies"].(map[string]any); ok {
						item.HasCookie = item.HasCookie || configStringField(cookies, "bdziyi") != ""
					}
				}
			}
		}
		if isBDZiyiSource(name) {
			m := configMapForSource(cfg, name)
			item.HasCookie = configStringField(m, "cookie") != ""
			if cookies, ok := m["cookies"].(map[string]any); ok {
				item.HasCookie = item.HasCookie || configStringField(cookies, "bdziyi") != ""
			}
			item.HasKey = false
			item.Enabled = false
			for _, enabled := range cfg.Runner.EnabledSources {
				if enabled == name {
					item.Enabled = true
					break
				}
			}
			if name == "bdziyi_icp" {
				item.Enabled = item.Enabled && bdziyiICPEnabled(configMapForSource(cfg, name))
			}
		}
		if doc, ok := editableEngineDocs[name]; ok {
			item.API = doc.API
			item.URL = doc.URL
			item.Credential = doc.Credential
			item.Scope = doc.Scope
		}
		engines[name] = item
	}
	sourceNames := make([]string, 0, len(s.sources))
	for name := range s.sources {
		sourceNames = append(sourceNames, name)
	}
	sort.Strings(sourceNames)

	// Build the grouped category view. Only include category entries that
	// actually map to an engine in `engines` (defensive against typos in
	// engineCategories). Anything in `engines` but unreferenced by any
	// category falls into the trailing "其它" bucket.
	categorised := make(map[string]bool, len(names))
	cats := make([]engineCategoryView, 0, len(engineCategories)+1)
	for _, def := range engineCategories {
		view := engineCategoryView{Title: def.Title, Hint: def.Hint}
		for _, n := range def.Names {
			if _, present := engines[n]; present {
				view.Engines = append(view.Engines, n)
				categorised[n] = true
			}
		}
		if len(view.Engines) > 0 {
			cats = append(cats, view)
		}
	}
	var leftovers []string
	for _, n := range names {
		if !categorised[n] {
			leftovers = append(leftovers, n)
		}
	}
	if len(leftovers) > 0 {
		cats = append(cats, engineCategoryView{
			Title:   "其它",
			Hint:    "暂未分类的引擎（新加的源会先落在这里）。",
			Engines: leftovers,
		})
	}

	return webConfigResponse{
		OK:                    ok,
		Path:                  s.cfgPath,
		SecretPlaceholder:     configSecretPlaceholder,
		Runner:                webConfigRunner{EnabledSources: cleanStringList(cfg.Runner.EnabledSources), Proxy: cfg.Runner.Proxy, NoProxy: cfg.Runner.NoProxy, DNSServers: append([]string(nil), cfg.Runner.DNSServers...), UserAgent: cfg.Runner.UserAgent, MaxConcurrency: cfg.Runner.MaxConcurrency, Timeout: cfg.Runner.Timeout},
		Engines:               engines,
		EngineCategories:      cats,
		SourcesYAML:           configYAMLString(cfg.Sources),
		ExtraYAML:             configYAMLString(cfg.Extra),
		RegisteredSourceNames: sourceNames,
	}
}

// timeoutUnlimitedSec 当用户传 0/负数 表示"不限"时，使用的实际上限（24h）。
// Go 的 context 不支持真正的"无限"，给一个非常大的值即可。
const timeoutUnlimitedSec = 24 * 3600

// buildRunnerConfig 把空的 enabled 当成「用户没指定」，回落成配置里的全部启用源。
func (s *server) buildRunnerConfig(enabled []string, timeout int) *runner.Config {
	return s.buildRunnerConfigOpts(enabled, timeout, true)
}

// buildRunnerConfigOpts 的 fallbackWhenEmpty 决定空源列表怎么解释。
// 续跑时源被裁空是「已经全跑完了」，必须传 false——回落成全部启用源等于
// 拿用户没勾的源重打一遍对方站点、烧对方 API 配额。
func (s *server) buildRunnerConfigOpts(enabled []string, timeout int, fallbackWhenEmpty bool) *runner.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	cfg := s.cfg
	mergedConfigs := cfg.ResolvedSourceConfigs()
	if batchPages, parseErr := strconv.Atoi(os.Getenv("GHOST_WAYBACK_BATCH_PAGES")); parseErr == nil && batchPages > 0 {
		waybackConfig := map[string]any{}
		if existing, ok := mergedConfigs["wayback"].(map[string]any); ok {
			for key, value := range existing {
				waybackConfig[key] = value
			}
		}
		waybackConfig["continuation_pages"] = batchPages
		mergedConfigs["wayback"] = waybackConfig
		paramsConfig := map[string]any{}
		if existing, ok := mergedConfigs["wayback_params"].(map[string]any); ok {
			for key, value := range existing {
				paramsConfig[key] = value
			}
		}
		paramsConfig["continuation_pages"] = batchPages
		paramsConfig["continuation_dir"] = filepath.Join("data", "wayback-params-continuations")
		paramsConfig["continuation_kind"] = "wayback_params"
		mergedConfigs["wayback_params"] = paramsConfig
	}
	for name, ec := range cfg.Engines {
		// Start from any existing sources.<name> map so we DON'T wipe fields
		// the user set manually in YAML (e.g. sources.intelx.timeout). engines.*
		// only overrides the canonical fields it owns: key/keys/email/proxy/
		// timeout/size.
		m, _ := mergedConfigs[name].(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		if ec.Key != "" {
			m["key"] = ec.Key
		}
		if len(ec.Keys) > 0 {
			m["keys"] = ec.Keys
		}
		if ec.Email != "" {
			m["email"] = ec.Email
		}
		if ec.Proxy != "" {
			m["proxy"] = ec.Proxy
		}
		if ec.Timeout > 0 {
			m["timeout"] = ec.Timeout
		}
		if ec.Size > 0 {
			m["size"] = ec.Size
		}
		mergedConfigs[name] = m
	}
	// 把 engine key 透传给下游链式 source（supply_*/path_pivot）。
	// 这些 source 本身不属于 engines.* 配置段，但需要 fofa/quake 引擎的 key 才能跑；
	// 之前如果用户只在 engines.fofa.key 配了 key，这些 source 会报 "needs fofa_key"。
	getEngineKey := func(engineName string) string {
		if m, ok := mergedConfigs[engineName].(map[string]any); ok {
			if k, ok2 := m["key"].(string); ok2 && k != "" {
				return k
			}
			if ks, ok2 := m["keys"].([]string); ok2 && len(ks) > 0 {
				return ks[0]
			}
			if ks, ok2 := m["keys"].([]any); ok2 && len(ks) > 0 {
				if s, ok3 := ks[0].(string); ok3 {
					return s
				}
			}
		}
		return ""
	}
	// The independent mobile collector shares zerozone settings.
	mobileConfig := map[string]any{}
	if base, ok := mergedConfigs["zerozone"].(map[string]any); ok {
		for k, v := range base {
			mobileConfig[k] = v
		}
	}
	if own, ok := mergedConfigs["zerozone_mobile"].(map[string]any); ok {
		for k, v := range own {
			mobileConfig[k] = v
		}
	}
	mergedConfigs["zerozone_mobile"] = mobileConfig
	if extra, ok := mergedConfigs["zerozone_extra"].(map[string]any); ok {
		extra["credential_filter_version"] = "literal-v3"
		extra["code_important_only"] = true
	}
	for _, name := range []string{"zerozone_domain", "zerozone_code"} {
		m := map[string]any{}
		for _, parent := range []string{"zerozone", "zerozone_extra", name} {
			if base, ok := mergedConfigs[parent].(map[string]any); ok {
				for k, v := range base {
					m[k] = v
				}
			}
		}
		m["code_important_only"] = true
		m["credential_filter_version"] = "literal-v3"
		mergedConfigs[name] = m
	}
	fofaKey := getEngineKey("fofa")
	quakeKey := getEngineKey("quake")
	for _, dep := range []string{"supply_pivots", "supply_vendor", "supply_auto", "path_pivot"} {
		m, _ := mergedConfigs[dep].(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		// 仅当用户没在 sources.<dep> 里显式配 fofa_key/quake_key 时才注入
		if _, ok := m["fofa_key"]; !ok && fofaKey != "" {
			m["fofa_key"] = fofaKey
		}
		if _, ok := m["quake_key"]; !ok && quakeKey != "" {
			m["quake_key"] = quakeKey
		}
		mergedConfigs[dep] = m
	}
	if len(enabled) == 0 && fallbackWhenEmpty {
		enabled = cfg.Runner.EnabledSources
	}
	// Compatibility aliases refer to the same mutable source instance.
	// Selecting every checkbox must query each provider once.
	uniqueSources := make([]string, 0, len(enabled))
	seenSources := map[string]bool{}
	for _, name := range enabled {
		switch name {
		case "shodan_engine":
			name = "shodan"
		case "zoomeye_engine":
			name = "zoomeye"
		}
		if !seenSources[name] {
			seenSources[name] = true
			uniqueSources = append(uniqueSources, name)
		}
	}
	enabled = uniqueSources
	// 语义：timeout > 0 → 用该值；timeout == 0 → "不限"（24h 上限，避免 ctx 永不退出）
	var t int
	switch {
	case timeout > 0:
		t = timeout
	case timeout == 0:
		t = timeoutUnlimitedSec
	default: // 负数当作未指定，回落到配置默认
		t = cfg.Runner.Timeout
		if t <= 0 {
			t = 60
		}
	}
	return &runner.Config{
		EnabledSources: enabled,
		SourceConfigs:  mergedConfigs,
		Proxy:          cfg.Runner.Proxy,
		NoProxy:        cfg.Runner.NoProxy,
		DNSServers:     append([]string(nil), cfg.Runner.DNSServers...),
		UserAgent:      cfg.Runner.UserAgent,
		MaxConcurrency: cfg.Runner.MaxConcurrency,
		Timeout:        t,
		// 被动源结果缓存（跨请求持久化）；handleRun 在 Active=true 时会清掉它，
		// 保证主动模式始终拿实时数据。
		Cache:    s.runCache,
		CacheTTL: s.runCacheTTL,
	}
}

// ----------- API -----------

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "sources": len(s.sources), "time": time.Now().UTC(), "collection_paused": s.collectionPaused})
}

type sourceInfo struct {
	Name     string   `json:"name"`
	Accepts  []string `json:"accepts"`
	NeedsKey bool     `json:"needs_key"`
	HasKey   bool     `json:"has_key"`
}

func (s *server) handleSources(w http.ResponseWriter, r *http.Request) {
	cfg := s.configSnapshot()
	out := make([]sourceInfo, 0, len(s.sources))
	for name, src := range s.sources {
		out = append(out, sourceInfo{
			Name: name, Accepts: src.Accepts(), NeedsKey: src.NeedsKey(), HasKey: sourceHasConfiguredCredential(cfg, name),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, 200, out)
}

func (s *server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, s.webConfigResponse(s.configSnapshot(), true))
	case http.MethodPost:
		var req webConfigUpdate
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, 400, "invalid json: "+err.Error())
			return
		}
		old := s.configSnapshot()
		next, err := cloneConfig(old)
		if err != nil {
			writeError(w, 500, "clone config: "+err.Error())
			return
		}
		next.Runner.EnabledSources = cleanStringList(req.Runner.EnabledSources)
		next.Runner.Proxy = strings.TrimSpace(req.Runner.Proxy)
		next.Runner.NoProxy = strings.TrimSpace(req.Runner.NoProxy)
		next.Runner.DNSServers = cleanStringList(req.Runner.DNSServers)
		next.Runner.UserAgent = strings.TrimSpace(req.Runner.UserAgent)
		next.Runner.MaxConcurrency = req.Runner.MaxConcurrency
		next.Runner.Timeout = req.Runner.Timeout
		if next.Engines == nil {
			next.Engines = make(map[string]config.EngineConfig)
		}
		for name, upd := range req.Engines {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !isEditableCoreEngine(name) {
				continue
			}
			ec := next.Engines[name]
			ec.Enabled = upd.Enabled
			key := strings.TrimSpace(upd.Key)
			if upd.ClearKey {
				ec.Key = ""
			} else if key != "" && key != configSecretPlaceholder {
				ec.Key = key
			}
			keys := cleanStringList(upd.Keys)
			if upd.ClearKeys {
				ec.Keys = nil
			} else if len(keys) > 0 {
				ec.Keys = keys
			}
			ec.Email = strings.TrimSpace(upd.Email)
			ec.Proxy = strings.TrimSpace(upd.Proxy)
			ec.Timeout = upd.Timeout
			ec.Size = upd.Size
			next.Engines[name] = ec
		}
		sources, err := parseConfigYAMLMap(req.SourcesYAML)
		if err != nil {
			writeError(w, 400, "sources yaml: "+err.Error())
			return
		}
		extra, err := parseConfigYAMLMap(req.ExtraYAML)
		if err != nil {
			writeError(w, 400, "extra yaml: "+err.Error())
			return
		}
		if restored, ok := restoreConfigSecrets(sources, old.Sources, false).(map[string]any); ok {
			next.Sources = restored
		} else {
			next.Sources = sources
		}
		if next.Sources == nil {
			next.Sources = make(map[string]any)
		}
		for name, upd := range req.Engines {
			name = strings.TrimSpace(name)
			if name == "" || name == "bdziyi" || isEditableCoreEngine(name) {
				continue
			}
			m := sourceConfigMapForWrite(next.Sources, name)
			if ec, ok := next.Engines[name]; ok {
				if _, exists := m["key"]; !exists && strings.TrimSpace(ec.Key) != "" {
					m["key"] = ec.Key
				}
				if _, exists := m["keys"]; !exists && len(cleanStringList(ec.Keys)) > 0 {
					m["keys"] = cleanStringList(ec.Keys)
				}
				if _, exists := m["email"]; !exists && strings.TrimSpace(ec.Email) != "" {
					m["email"] = strings.TrimSpace(ec.Email)
				}
				if _, exists := m["proxy"]; !exists && strings.TrimSpace(ec.Proxy) != "" {
					m["proxy"] = strings.TrimSpace(ec.Proxy)
				}
				if _, exists := m["timeout"]; !exists && ec.Timeout > 0 {
					m["timeout"] = ec.Timeout
				}
				if _, exists := m["size"]; !exists && ec.Size > 0 {
					m["size"] = ec.Size
				}
				delete(next.Engines, name)
			}
			applyWebConfigUpdateToSource(m, upd)
			if isBDZiyiSource(name) {
				m["enabled"] = upd.Enabled
				var enabled []string
				for _, src := range next.Runner.EnabledSources {
					if src != name {
						enabled = append(enabled, src)
					}
				}
				if upd.Enabled {
					enabled = append(enabled, name)
				}
				next.Runner.EnabledSources = cleanStringList(enabled)
			}
		}
		if err := applyBDZiyiCookieUpdates(next.Sources, req.Engines); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if restored, ok := restoreConfigSecrets(extra, old.Extra, false).(map[string]any); ok {
			next.Extra = restored
		} else {
			next.Extra = extra
		}
		if err := next.SaveToFile(s.cfgPath); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		s.cfgMu.Lock()
		s.cfg = next
		s.cfgMu.Unlock()
		writeJSON(w, 200, s.webConfigResponse(next, true))
	default:
		writeError(w, 405, "method not allowed")
	}
}

type searchReq struct {
	MobileType          string   `json:"mobile_type,omitempty"`
	MobileMode          string   `json:"mobile_mode,omitempty"`
	MobileCompanies     []string `json:"mobile_companies,omitempty"`
	ProjectID           int      `json:"project_id,omitempty"` // 关联 SRC 项目；0 = 不关联（向后兼容）
	Target              string   `json:"target"`               // 单目标（向后兼容）
	Targets             []string `json:"targets,omitempty"`    // 多目标批量：结果合并到一个 entry
	Sources             []string `json:"sources"`
	MaxAssets           int      `json:"max_assets"`
	Timeout             int      `json:"timeout"`
	Concurrency         int      `json:"concurrency"`               // 同时在跑的 source 数上限；0 = 使用配置默认
	Proxy               string   `json:"proxy"`                     // 空 = 使用配置默认
	Active              bool     `json:"active"`                    // true = 允许向目标发流量（主动模式）
	Probe               bool     `json:"probe"`                     // true = 被动完成后只运行 HTTP/HTTPS 探活
	PortScan            bool     `json:"port_scan"`                 // true = 主动链执行 portscan 端口扫描；默认 false = 跳过（仪表盘"端口扫描"复选框，默认不勾选）
	DNSBrute            bool     `json:"dns_brute"`                 // independent DNS dictionary discovery
	DNSWordlist         string   `json:"dns_wordlist"`              // builtin:top5000 or builtin:top20000
	VEOFingerprint      *bool    `json:"veo_fingerprint,omitempty"` // defaults on for HTTP responses
	VEODir              bool     `json:"veo_dir"`                   // optional directory discovery after HTTP probing
	VEOActive           bool     `json:"veo_active"`                // path/header/icon/404 fingerprint probes
	VEORecursive        bool     `json:"veo_recursive"`
	VEODepth            int      `json:"veo_depth"`     // 0 = unlimited recursive depth
	VEOWordlist         string   `json:"veo_wordlist"`  // uploaded/pasted relative paths
	VEODictMode         string   `json:"veo_dict_mode"` // merge (default) or replace
	FingerprintPivot    bool     `json:"fingerprint_pivot"`
	PivotProviders      []string `json:"pivot_providers,omitempty"`
	ReconRounds         int      `json:"recon_rounds"` // zero = until no new records
	ReconLoop           bool     `json:"recon_loop"`
	DynamicJS           bool     `json:"dynamic_js"`
	AutoJS              bool     `json:"auto_js"`              // true = 项目采集在 httpx 后创建独立 JS 情报任务
	AutoHistory         bool     `json:"auto_history"`         // true = 对高价值 Wayback 快照创建独立历史 JS 任务
	HistoricalDiscovery bool     `json:"historical_discovery"` // URLFinder-style passive archive sources
	HistoryTimeoutSec   int      `json:"history_timeout_sec"`  // per historical-response request; 0 is unlimited
	Strict              *bool    `json:"strict"`               // true = 全局过滤掉与目标域无关的资产
	SrcTimeout          int      `json:"src_timeout"`          // 单源超时（秒），0/负数 = runner 默认 45s
	// TargetConcurrency 是同时开跑的**目标**数；0 = 自动（见 resolveTargetConcurrency）。
	// 单个目标最多只能喂满 len(sources) 个并发槽，源少于 Concurrency 时剩下的槽全空转，
	// 总耗时退化成「目标数 × 单目标耗时」，跟 Concurrency 无关。这个字段用来把空槽填上。
	TargetConcurrency int    `json:"target_concurrency"`
	CheckpointID      string `json:"-"`
}

func (r *searchReq) strictEnabled() bool {
	if r == nil || r.Strict == nil {
		return true
	}
	return *r.Strict
}

func directZerozoneModules(sources []string) bool {
	if len(sources) == 0 {
		return false
	}
	for _, name := range sources {
		if name != "zerozone_domain" && name != "zerozone_code" {
			return false
		}
	}
	return true
}

// maxTargetConcurrency 是显式指定时的上限。每个并行目标都要独占一份 source 注册表
// （各带自己的 http client 和连接池），内存和文件描述符都随并行度线性涨，
// 所以不接受无限放大。
const maxTargetConcurrency = 16

// autoTargetConcurrencyCap 是**自动挡**的上限，比 maxTargetConcurrency 保守得多。
//
// 卡在 4 的理由只有一条：4 路已经把 724 个目标从 6.7 小时压到约 1.7 小时，达标了。
// 再往上（8、16）没有实测数据支撑，主要变数是 8~16 份 source 注册表各带一套 http
// 连接池的内存开销。自动挡不该拿没量过的值去顶——想要更快就显式填「目标并行」，
// 那属于用户明确要求，而不是默认行为。
//
// 历史原因已消失：这里原本卡在 4 是因为 checkpoint 写入——以前每个 source 结果都要
// 把整个 assets 大对象读出来改完写回并持全局锁，并行度到 8 时那把锁会先饱和。
// 现在多目标改成每个目标跑完写一次（见 CompleteTaskCheckpointTarget），
// 写入次数少约 18 倍，持锁时间从小时量级降到分钟量级，不再是限制因素。
const autoTargetConcurrencyCap = 4

// sourceSlotDutyDivisor 用来估「一个目标平均占用几个 source 并发槽」。
//
// 一个目标虽然会同时发起 numSources 个请求，但它们的耗时差得极远：实测 1800 个源结果
// 里中位数只有 0.22s、p90 是 6.1s，只有个别源会一直挂到单源超时（30s）才被掐断。
// 结果是单目标的墙钟耗时 ≈ 最慢那个源 ≈ 单源超时，而这段时间里真正有请求在飞的
// 槽只有「源耗时总和 / 墙钟耗时」= 28s / 33.3s ≈ 0.84 个，也就是 numSources 的约 1/20。
// 换句话说 numSources 是**峰值**占用，不是平均占用，拿它当分母会把并行度估低 20 倍。
// 这里用 1/4 而不是实测的 1/20：仍然把空槽用起来，但留 5 倍余量，免得靠一个跟具体
// 源组合强相关的经验值去顶满并发。
const sourceSlotDutyDivisor = 4

// autoTargetConcurrencyBatchFloor 是自动挡的**下限**：多目标批量下不要退回串行。
//
// 上面那个公式把 numSources 当成「一个目标同时占用的槽数」，源一多就得出「一个目标
// 已经把并发占满了，所以串行跑」。峰值确实如此，但墙钟不由峰值决定：单目标耗时
// ≈ 最慢那个源 ≈ 单源超时，这段时间里真正在飞的槽只有「源耗时总和 / 墙钟」个。
//
// 拿实测校准过这个模型：18 源配 30 秒超时算出 0.94 个槽，实测 0.84 个，吻合。
// 同一模型下 124 源配 45 秒超时是 4.3 个槽——而公式估 31 个，悲观了 7 倍，
// 于是 124 源那轮被判成**完全串行**，723 个目标要跑 9~10 小时。这不是保守，是失灵。
//
// 为什么多开几路是安全的：共享 Limiter 仍把在飞的 source 总数死卡在 srcConcurrency，
// 多出来的请求只是排队等槽，**对外请求速率一点没变**。最坏情况是中性（槽本来就满），
// 典型情况是把 95% 的空转时间用起来。代价全在本机（内存、fd），由自动挡上限管着。
//
// 下限取 min(srcConcurrency, 4)：开出来的并行目标数永远不超过用户授权的槽数。
// 这样「并发设成 1 就是要串行」不需要特判就自然成立。
const autoTargetConcurrencyBatchFloor = 4

// resolveTargetConcurrency 决定同时开跑几个目标。
//
// 自动挡（explicit <= 0）只做一件事：把用户已经授权的 source 并发槽填满，而不是
// 去放大它。取值 = ceil(srcConcurrency / 单目标平均占用的槽数)，再按
// autoTargetConcurrencyCap 和目标数收口。
//
// 关键的安全性论证：在跑的 source 总数依旧由**共享 Limiter** 卡在 srcConcurrency，
// 所以调高目标并行**不会**让对外请求速率超过用户设的并发数——它只是把本来空转的槽
// 用起来。目标并行因此是个纯延迟开关，不是负载开关；它的代价全在本机（内存、锁竞争），
// 这也是上面两个上限要管的东西。
//
// 几个实际取值（自动挡）：18 个源配并发 30 → 4；124 个源配并发 30 → 4（下限兜住，
// 以前这里是 1，即完全串行）；并发 1 → 1（用户明确要求串行，不去偷偷并行）；
// 并发 2 → 2（下限跟着授权的槽数缩，不超发）。
func resolveTargetConcurrency(explicit, srcConcurrency, numSources, numTargets int) int {
	n := explicit
	if n <= 0 {
		if numSources <= 0 {
			n = 1
		} else {
			// 单目标平均占用的槽数，至少算 1 个。
			perTargetSlots := (numSources + sourceSlotDutyDivisor - 1) / sourceSlotDutyDivisor
			if perTargetSlots < 1 {
				perTargetSlots = 1
			}
			n = (srcConcurrency + perTargetSlots - 1) / perTargetSlots
		}
		if n > autoTargetConcurrencyCap {
			n = autoTargetConcurrencyCap
		}
		// 下限：源数再多也不该把并行度压成 1（见 autoTargetConcurrencyBatchFloor）。
		// 源数为 0 时这一轮本来就没活干，不用白建 worker。
		if numSources > 0 {
			floor := srcConcurrency
			if floor > autoTargetConcurrencyBatchFloor {
				floor = autoTargetConcurrencyBatchFloor
			}
			if n < floor {
				n = floor
			}
		}
	}
	if n > maxTargetConcurrency {
		n = maxTargetConcurrency
	}
	// 目标数是硬上限：worker 比目标还多只是白建 source 注册表（每份都带自己的 http client）。
	// numTargets == 0 理论上到不了这里（handler 已拦掉空目标），归到同一条也返回 1。
	if numTargets < 1 || n > numTargets {
		n = numTargets
	}
	if n < 1 {
		n = 1
	}
	return n
}

// normalizeTargets 整合 Targets[] 与 Target，去空白、去重、保序。
// 两个字段都会被合并；Target 也支持 "a.com,b.com,c.com" 这种逗号分隔。
func normalizeTargets(multi []string, single string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(multi)+1)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, t := range multi {
		// Array entries are atomic. Project company names and keywords may
		// legitimately contain spaces or commas.
		add(t)
	}
	// Target 字段同样支持逗号/换行/空格 分隔
	for _, p := range strings.FieldsFunc(single, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	}) {
		add(p)
	}
	return out
}

// normalizeRunTargets keeps project scope values atomic. A company or keyword
// may contain commas/spaces, while legacy non-project requests retain the
// historical delimiter behavior of normalizeTargets.
func normalizeRunTargets(req *searchReq) []string {
	if req == nil || req.ProjectID <= 0 {
		if req == nil {
			return nil
		}
		return normalizeTargets(req.Targets, req.Target)
	}
	seen := make(map[string]struct{}, len(req.Targets)+1)
	out := make([]string, 0, len(req.Targets)+1)
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" || isPublicSuffixTarget(value) {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	for _, value := range req.Targets {
		add(value)
	}
	add(req.Target)
	return out
}

// resumeTrim 是一次续跑裁剪的账目，用于日志、「没活可干」的判定，
// 以及告诉调用方空源列表到底是哪种空。
type resumeTrim struct {
	SavedTargets int // checkpoint 里原本要跑的目标数
	DoneTargets  int // 其中已经完整跑完、本次跳过的
	Remaining    int // 本次实际要跑的
	// NoSourcesLeft 表示源被裁空是「全跑完了」，不是「用户没指定」。
	// 两者在 buildRunnerConfig 里语义相反：后者回落成配置里的全部启用源，
	// 前者必须真的一个源都不跑，否则等于拿用户没勾的源去打对方站点、烧对方配额。
	NoSourcesLeft bool
}

// trimResumedRequest 把 checkpoint 里存的原始请求裁成「还没干完的活」。
//
// 抽成纯函数是因为这里曾经三处同时出错，导致多目标续跑完全失效：
//
//  1. 只裁源不裁目标——724 个目标一个都不跳；
//  2. cp.SourceStates 的 key 只有 source 名，多目标时被每个目标依次覆盖，
//     里面永远只剩最后那个目标的状态，拿它裁 saved.Sources 会把源剔到差不多空；
//  3. 空源列表在 buildRunnerConfig 里等于「用配置里的全部启用源」。
//
// 三者相乘的结果是：中断一次就从第 1 个目标重头跑，还可能跑比原来更多的源。
func trimResumedRequest(saved searchReq, cp core.TaskCheckpoint) (searchReq, resumeTrim) {
	all := normalizeRunTargets(&saved)
	done := make(map[string]bool, len(cp.DoneTargets))
	for _, t := range cp.DoneTargets {
		if t = strings.TrimSpace(t); t != "" {
			done[t] = true
		}
	}
	remaining := make([]string, 0, len(all))
	skipped := 0
	noSources := false
	for _, t := range all {
		if done[t] {
			skipped++
			continue
		}
		remaining = append(remaining, t)
	}
	// Target 字段清空，余量统一走 Targets（写回在函数末尾，源裁剪可能再砍一刀）。
	// 不能逐字段裁剪：非项目请求的 Target 可以是 "a.com,b.com,c.com" 这种逗号分隔的
	// 多目标，按整串比对永远命不中，已跑完的目标会被重跑。Targets 的每一项在两条
	// 归一化分支里都是原子的，所以这样写回不丢信息，再归一化一次结果不变。
	saved.Target = ""
	// 源裁剪**只在原本就是单目标**时才做——理由见上面第 2 条。
	// 单目标那条路上 SourceStates 没有被覆盖问题，是准确的。
	if len(all) <= 1 {
		completed := make(map[string]bool, len(cp.SourceStates))
		for name, state := range cp.SourceStates {
			completed[name] = state.Status == "success" || state.Status == "cache_hit" || state.Status == "empty"
		}
		keptSources := make([]string, 0, len(saved.Sources))
		for _, name := range saved.Sources {
			if !completed[name] {
				keptSources = append(keptSources, name)
			}
		}
		// 源被裁空 = 采集其实全干完了，崩在了后续链路上（存 session、历史 JS 抓取……）。
		// 这时**要**继续跑：目标不变、一个源都不采，直接拿 checkpoint 里的资产走完后半程。
		// 但空列表不能就这么交给 buildRunnerConfig——它会回落成「配置里的全部启用源」，
		// 等于拿用户没勾的源重打一遍。用 NoSourcesLeft 把这两种「空」区分开。
		noSources = len(saved.Sources) > 0 && len(keptSources) == 0
		saved.Sources = keptSources
	}
	saved.Targets = remaining
	return saved, resumeTrim{
		SavedTargets:  len(all),
		DoneTargets:   skipped,
		Remaining:     len(remaining),
		NoSourcesLeft: noSources,
	}
}

// normalizeStrictTarget 把 URL / host:port 目标归一化成裸主机名（保留 IP 原样）。
// 仅在单冒号且冒号后全数字时去端口，避免误切无方括号的 IPv6。
func normalizeStrictTarget(t string) string {
	if i := strings.Index(t, "://"); i != -1 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i != -1 {
		t = t[:i]
	}
	if strings.Count(t, ":") == 1 {
		if i := strings.LastIndex(t, ":"); i != -1 && i+1 < len(t) && isAllDigitsStr(t[i+1:]) {
			t = t[:i]
		}
	}
	return strings.Trim(t, ".")
}

func isAllDigitsStr(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// strictFilter 把跑回来的资产按"是否与目标相关"过滤。
// 命中规则（任一）：
//  1. host / domain / 从 url 解析的 hostname  等于 target 或者是 target 的子域
//  2. cert_domains 里有任何一项命中规则 1
//
// IP 形式 target 走单独逻辑：仅当 asset.IP == target 或 asset host 解析到该 IP 才保留。
// 非域非 IP 的关键字 target（如 "中国移动"）不过滤，原样返回。
func strictFilter(target string, assets []*models.Asset) []*models.Asset {
	target = strings.ToLower(strings.TrimSpace(target))
	// URL / host:port 目标先归一化成主机名，否则 label/suffix 会基于
	// "https://example.com/x" 这种串计算，导致严格模式把全部结果误删。
	target = normalizeStrictTarget(target)
	if target == "" || len(assets) == 0 {
		return assets
	}
	// IP target
	if isIPLiteral(target) {
		out := make([]*models.Asset, 0, len(assets))
		for _, a := range assets {
			if a == nil {
				continue
			}
			if a.IP == target {
				out = append(out, a)
			}
		}
		return out
	}
	// Domain target
	if !strings.Contains(target, ".") {
		return assets // 不是域名也不是 IP，不过滤
	}
	suffix := "." + target

	hostMatch := func(h string) bool {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return false
		}
		// 去端口
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
			h = h[:i]
		}
		if h == target || strings.HasSuffix(h, suffix) {
			return true
		}
		return false
	}

	out := make([]*models.Asset, 0, len(assets))
	for _, a := range assets {
		if a == nil {
			continue
		}
		if hostMatch(a.Host) || hostMatch(a.Domain) {
			out = append(out, a)
			continue
		}
		if a.URL != "" {
			if u, err := neturl.Parse(a.URL); err == nil && hostMatch(u.Hostname()) {
				out = append(out, a)
				continue
			}
		}
		matched := false
		for _, cd := range a.CertDomains {
			if hostMatch(cd) {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, a)
		}
	}
	return out
}

// strictFilterTargets applies strict filtering to a multi-target result while
// preserving the original order. A batch may contain assets matching any one
// of its targets, so filtering against only the display Target would be wrong.
func strictFilterTargets(targets []string, assets []*models.Asset) []*models.Asset {
	if len(targets) == 0 || len(assets) == 0 {
		return assets
	}
	allowed := make(map[*models.Asset]struct{}, len(assets))
	for _, target := range targets {
		for _, asset := range strictFilter(target, assets) {
			allowed[asset] = struct{}{}
		}
	}
	out := make([]*models.Asset, 0, len(assets))
	for _, asset := range assets {
		if _, ok := allowed[asset]; ok {
			out = append(out, asset)
		}
	}
	return out
}

// strictFilterEntryAssets is used at views that rebuild Assets from RawAssets
// (history loading and dedup strategy changes). It keeps the strict invariant
// even when the raw data came from an older session or an older binary.
func strictFilterEntryAssets(e *runEntry, assets []*models.Asset) []*models.Asset {
	if e == nil || !e.Strict {
		return assets
	}
	targets := e.Targets
	if len(targets) == 0 {
		targets = normalizeTargets(nil, e.Target)
	}
	return strictFilterTargets(targets, assets)
}

// sessionStrictEnabled reads the persisted run option. Sessions created before
// strict mode was persisted intentionally remain unfiltered for compatibility.
func sessionStrictEnabled(raw string) bool {
	var meta struct {
		Strict *bool `json:"strict"`
	}
	if raw == "" || json.Unmarshal([]byte(raw), &meta) != nil || meta.Strict == nil {
		return false
	}
	return *meta.Strict
}

// hydrateLegacyWaybackAssets repairs sessions written by older binaries where
// Wayback kept host only in Raw. The URL key hint preserves one row per archived
// URL after host/protocol become visible standard fields.
func hydrateLegacyWaybackAssets(assets []*models.Asset) {
	for _, asset := range assets {
		if asset == nil || asset.URL == "" {
			continue
		}
		isWayback := false
		for _, name := range strings.Split(asset.Source, "+") {
			if strings.EqualFold(strings.TrimSpace(name), "wayback") {
				isWayback = true
				break
			}
		}
		if !isWayback {
			continue
		}
		asset.PopulateURLIdentity()
		asset.WithRaw("dedup_key", "url")
		if asset.Host != "" {
			asset.WithRaw("host", asset.Host)
		}
	}
}

// isIPLiteral 判断字符串是不是 IPv4/IPv6 字面量。
// 直接用 net.ParseIP，避免旧实现把 1.2.3.999 / a:b 这类误判为 IP。
func isIPLiteral(s string) bool {
	return net.ParseIP(strings.TrimSpace(s)) != nil
}

func (s *server) doSearch(ctx context.Context, req *searchReq) ([]*models.Asset, error) {
	rcfg := s.buildRunnerConfig(req.Sources, req.Timeout)
	if err := configureMobileCollection(rcfg, req); err != nil {
		return nil, err
	}
	// 本次请求覆盖：并发 / 代理
	if req.Concurrency > 0 {
		rcfg.MaxConcurrency = req.Concurrency
	}
	if req.Proxy != "" {
		rcfg.Proxy = req.Proxy
	}
	// 主动模式总开关：默认严格被动；显式开启才允许 source 直连目标
	rcfg.Active = req.Active
	// 主动模式不走缓存：始终拿实时结果（被动模式由 FileCache 跨请求复用）。
	if rcfg.Active {
		rcfg.Cache = nil
	}
	// 单源上限：透传到 runner，让 source/engine 自己提前停止分页（fofa 不再卡 200 上限）
	rcfg.PerSourceMax = req.MaxAssets
	// 单源超时：避免 path_pivot/wayback_params 这种个别源卡死拖整轮
	rcfg.PerSourceTimeout = req.SrcTimeout
	runSources := freshRunSources()
	r := runner.NewRunner(rcfg, runSources)
	companyR := runner.NewRunner(companyStageRunnerConfig(rcfg), runSources)
	icpR := runner.NewRunner(icpStageRunnerConfig(rcfg), runSources)
	timeout := time.Duration(rcfg.Timeout) * time.Second
	cctx, cancel := collectionContext(ctx, timeout)
	defer cancel()
	var assets []*models.Asset
	var err error
	if req.MobileType != "" || directZerozoneModules(req.Sources) {
		assets, err = r.Run(cctx, req.Target)
	} else {
		assets, err = runTargetWithCompanyBootstrap(cctx, req.Target, r, companyR, icpR, req.strictEnabled(), rcfg.OnEvent)
	}
	// 严格模式：全局过滤与 target 无关的资产
	if req.strictEnabled() {
		before := len(assets)
		assets = strictFilter(req.Target, assets)
		log.Printf("[strict] %s: %d → %d", req.Target, before, len(assets))
	}
	// per-source 截断：MaxAssets > 0 时每个源最多保留 N 条；0/负数 表示不限
	if req.MaxAssets > 0 && len(assets) > 0 {
		counter := make(map[string]int, 32)
		out := make([]*models.Asset, 0, len(assets))
		for _, a := range assets {
			if counter[a.Source] >= req.MaxAssets {
				continue
			}
			counter[a.Source]++
			out = append(out, a)
		}
		assets = out
	}
	return assets, err
}

func (s *server) handleSearch(w http.ResponseWriter, r *http.Request) {
	var req searchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "invalid json: "+err.Error())
		return
	}
	if req.Target == "" {
		writeError(w, 400, "target required")
		return
	}
	assets, err := s.doSearch(r.Context(), &req)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	// 全局跨源去重：runner 只是把各源结果 union，80+ 源会回吐大量重复资产。
	// 用与批量/run_chain 落库一致的保序 smart 去重收口同步响应（doSearch 不改，
	// 保证批量路径的 RawAssets 仍是未去重的原始 union）。
	assets = dedupPreserveAssets(assets)
	writeJSON(w, 200, assets)
}

// handleRun 异步采集：立刻返回 run_id，后台跑 runner，
// 前端通过 /api/progress?id=... 轮询进度，跑完后取 /api/result?id=...
func (s *server) handleRun(w http.ResponseWriter, r *http.Request) {
	var req searchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "invalid json: "+err.Error())
		return
	}
	var resumeCP *core.TaskCheckpoint
	var resumeAssets []*models.Asset
	// Completed collection still needs persistence, active-stage continuation,
	// JS submission and delivery. Keep its original scope/config for those
	// stages, but never dispatch a completed target to collection workers.
	var resumeFinalizationOnly bool
	if resumeID := strings.TrimSpace(r.URL.Query().Get("resume")); resumeID != "" {
		cp, err := core.LoadTaskCheckpoint(resumeID)
		if err != nil {
			writeError(w, http.StatusConflict, "load checkpoint: "+err.Error())
			return
		}
		var saved searchReq
		if err := json.Unmarshal([]byte(cp.Request), &saved); err != nil {
			writeError(w, http.StatusConflict, "invalid checkpoint request: "+err.Error())
			return
		}
		original := saved
		saved, trim := trimResumedRequest(saved, cp)
		if trim.Remaining == 0 || trim.NoSourcesLeft {
			// Empty remaining targets means the collection phase is complete,
			// not that the overall task was saved and delivered. Preserve the
			// original config fingerprint so completed active stages can resume
			// from their cached results; the worker feed below stays empty.
			saved = original
			resumeFinalizationOnly = true
			log.Printf("[checkpoint] resume %s：恢复收尾链路，跳过已完成的全部采集目标", resumeID)
		}
		log.Printf("[checkpoint] resume %s：原 %d 个目标，已完成 %d 个，本次跑 %d 个",
			resumeID, trim.SavedTargets, trim.DoneTargets, trim.Remaining)
		saved.CheckpointID = resumeID
		req = saved
		resumeCP = &cp
		resumeAssets = append([]*models.Asset(nil), cp.Assets...)
	}
	// 归一化目标：Targets[] 优先；空则退回单 Target；首个非空作为展示主目标。
	targets := normalizeRunTargets(&req)
	if len(targets) == 0 {
		writeError(w, 400, "target required")
		return
	}
	if req.ProjectID < 0 {
		writeError(w, http.StatusBadRequest, "invalid project_id")
		return
	}
	if err := req.validateVEO(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if (req.AutoJS || req.AutoHistory) && req.ProjectID == 0 {
		writeError(w, http.StatusBadRequest, "auto_js and auto_history require project_id")
		return
	}
	if req.HistoricalDiscovery && len(req.Sources) == 0 {
		req.Sources = s.buildRunnerConfigOpts(nil, req.Timeout, true).EnabledSources
	}
	expandHistoricalSources(&req)
	// Automatic project JS intelligence depends on an HTTP response matrix.
	// When full active mode is off, enable the lightweight httpx-only plan.
	if (req.AutoJS || req.VEODir || req.VEOActive || req.FingerprintPivot || req.ReconLoop) && !req.Active {
		req.Probe = true
	}
	projectName := ""
	if req.ProjectID > 0 {
		if !s.dbReady {
			writeError(w, http.StatusServiceUnavailable, "project db not initialized")
			return
		}
		project, err := core.GetProject(req.ProjectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		projectName = project.Name
	}
	var dnsRoots []string
	var dnsExcluded []string
	if req.DNSBrute {
		if req.DNSWordlist == "" {
			req.DNSWordlist = "builtin:top20000"
		}
		if req.DNSWordlist != "builtin:top5000" && req.DNSWordlist != "builtin:top20000" {
			writeError(w, http.StatusBadRequest, "dns_wordlist must be builtin:top5000 or builtin:top20000")
			return
		}
		var scopes []core.ProjectScope
		if req.ProjectID > 0 {
			var err error
			scopes, err = core.ListProjectScopes(req.ProjectID)
			if err != nil {
				writeProjectStorageError(w, err)
				return
			}
		}
		var err error
		dnsRoots, dnsExcluded, err = scopedDNSRoots(targets, scopes, req.ProjectID > 0)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	displayTarget := targets[0]
	if len(targets) > 1 {
		displayTarget = fmt.Sprintf("%s (+%d)", targets[0], len(targets)-1)
	}

	// Preserve the saved source set for config fingerprints. Finalization-only
	// resumes do not feed any collection workers, regardless of this set.
	rcfg := s.buildRunnerConfigOpts(req.Sources, req.Timeout, true)
	if err := configureMobileCollection(rcfg, &req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if req.Concurrency > 0 {
		rcfg.MaxConcurrency = req.Concurrency
	}
	if req.Proxy != "" {
		rcfg.Proxy = req.Proxy
	}
	rcfg.Active = req.Active
	if rcfg.Active {
		rcfg.Cache = nil
	}
	// 单源上限 / 单源超时：同 doSearch
	rcfg.PerSourceMax = req.MaxAssets
	rcfg.PerSourceTimeout = req.SrcTimeout
	// Store the effective request so failed sources can be replayed without
	var historyPolicy projectAutoJSPolicy
	if req.HistoricalDiscovery && req.ProjectID > 0 {
		_, policy, err := loadProjectAutoJSPolicy(req.ProjectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		historyPolicy = policy
		rcfg.HistoricalRoots = append([]string(nil), policy.roots...)
		rcfg.HistoricalQueries = &sync.Map{}
	}
	// silently falling back to a different source set or proxy.
	req.Sources = append([]string(nil), rcfg.EnabledSources...)
	req.Proxy = rcfg.Proxy

	// 多目标场景：Total = 每目标计划源数之和（进度条 0~Total 累加）
	plannedTotal := 0
	for _, t := range targets {
		if !resumeFinalizationOnly {
			plannedTotal += countPlannedSources(rcfg.EnabledSources, s.sources, t)
		}
	}

	entry := &runEntry{
		ID:          randomID(),
		ProjectID:   req.ProjectID,
		Target:      displayTarget,
		Sources:     rcfg.EnabledSources,
		Strict:      req.strictEnabled(),
		Targets:     append([]string(nil), targets...),
		When:        time.Now().UTC(),
		Status:      "running",
		StartedAt:   time.Now().UTC(),
		Total:       plannedTotal,
		TargetTotal: len(targets),
		TargetIdx:   0,
		Request:     req,
		Assets:      append([]*models.Asset(nil), resumeAssets...),
		RawAssets:   append([]*models.Asset(nil), resumeAssets...),
	}
	if resumeCP != nil {
		entry.ID = resumeCP.ID
	}
	s.store.put(entry)

	// 把 OnEvent 钩到 entry.Events（线程安全）
	rcfg.OnEvent = func(ev runner.SourceEvent) {
		entry.appendEvent(ev)
	}
	// 单目标运行才逐个 source 持久化资产：那种情况下整轮就一个目标，不这么写
	// 崩溃时已跑完的源就全丢了，而且最多只写 len(sources) 次，代价可以忽略。
	//
	// 多目标批量必须关掉：assets 那一列随进度线性变大（实测 105 个目标 4MB），
	// 而每次写都是「整个读出来 + 反序列化 + 追加 + 序列化写回」并持全局锁，
	// 13032 次下来是 O(n²)，采集后半段这把锁比网络先饱和。多目标改成每个目标
	// 跑完时写一次（见下面的 CompleteTaskCheckpointTarget），写入次数少 18 倍，
	// 崩溃最多损失「正在跑的那几个目标」的资产 —— 大约几十秒的工作量。
	singleTarget := len(targets) == 1
	if s.dbReady {
		if req.CheckpointID == "" {
			if err := core.SaveTaskCheckpoint(entry.ID, req); err != nil {
				log.Printf("[checkpoint] create %s: %v", entry.ID, err)
			}
		} else if err := core.MarkTaskCheckpointRunning(entry.ID); err != nil {
			// 续跑时不重存 request（会把原始目标列表覆盖成裁剪后的余量），
			// 但状态必须从 interrupted 改回 running，否则这一列在整轮运行期间
			// 一直是假的：仪表盘和 ListRunningTaskCheckpoints 都会误判。
			log.Printf("[checkpoint] mark running %s: %v", entry.ID, err)
		}
	}
	// source_states 只有**单目标**续跑会读（见 trimResumedRequest）。多目标批量下
	// 每个源结果写一次纯属白写：一轮 723 目标 × 18 源 = 13000 次写入，每次都要抢
	// 全局的 checkpointMu，跟真正有用的「每目标写一次」抢锁，而写进去的值没有任何
	// 代码会读。所以多目标干脆不挂这个回调。
	if s.dbReady && singleTarget {
		rcfg.OnSourceResult = func(name string, assets []*models.Asset, sourceErr error) {
			state := core.CheckpointSourceState{Count: len(assets), UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
			if sourceErr == nil {
				if len(assets) == 0 {
					state.Status = "empty"
				} else {
					state.Status = "success"
				}
			} else {
				state.Status = "error"
				state.Error = sourceErr.Error()
				state.Retryable = true
			}
			if err := core.UpdateTaskCheckpointSource(entry.ID, name, state, assets); err != nil {
				log.Printf("[checkpoint] update %s/%s: %v", entry.ID, name, err)
			} else if err := wayback.CommitContinuationAssets(assets); err != nil {
				log.Printf("[checkpoint] commit Wayback continuation %s: %v", entry.ID, err)
			}
		}
	}

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				entry.mu.Lock()
				entry.Status = "error"
				entry.ErrMsg = fmt.Sprintf("panic: %v", rec)
				entry.FinishedAt = time.Now().UTC()
				entry.mu.Unlock()
			}
			if s.dbReady {
				entry.mu.Lock()
				status := entry.Status
				entry.mu.Unlock()
				if err := core.FinishTaskCheckpoint(entry.ID, status); err != nil {
					log.Printf("[checkpoint] finish %s: %v", entry.ID, err)
				}
			}
		}()
		runSources := freshRunSources()
		rr := runner.NewRunner(rcfg, runSources)
		companyRR := runner.NewRunner(companyStageRunnerConfig(rcfg), runSources)
		icpRR := runner.NewRunner(icpStageRunnerConfig(rcfg), runSources)
		// 多目标：总超时 = 配置的 timeout × 目标数，避免单目标超时把后面的全部 cancel。
		// 单目标时退化为原 timeout。
		baseTimeout := time.Duration(rcfg.Timeout) * time.Second
		totalTimeout := baseTimeout * time.Duration(len(targets))
		ctx, cancel := collectionContext(context.Background(), totalTimeout)
		ctx = netx.WithConfig(ctx, netx.Config{Proxy: rcfg.Proxy, NoProxy: rcfg.NoProxy, DNSServers: rcfg.DNSServers})
		defer cancel()
		// 暴露 cancel 给 /api/cancel；defer 里清掉避免泄漏
		installRunCancel(entry, cancel)
		defer func() {
			entry.mu.Lock()
			entry.cancel = nil
			entry.mu.Unlock()
		}()

		// 多目标：每目标独立 sub-ctx 用 baseTimeout，保证一个慢目标不拖死其它。
		//
		// targetPar == 1 时就是原来的顺序执行；> 1 时按目标并行。之所以需要并行：
		// 单个目标同时最多只能跑 len(sources) 个 source，源数少于并发上限时剩下的
		// 并发槽全在空转，总耗时退化成「目标数 × 单目标耗时」，再怎么调并发都没用
		// （实测 18 个源 + 并发 30：只有 18 个槽在动，724 个目标要 6.7 小时）。
		var rawAll []*models.Asset
		if len(resumeAssets) > 0 {
			rawAll = append(rawAll, resumeAssets...)
		}
		targetPar := resolveTargetConcurrency(req.TargetConcurrency, rcfg.MaxConcurrency, len(rcfg.EnabledSources), len(targets))
		if targetPar > 1 {
			log.Printf("[run] 目标级并行：%d 个目标 / %d 路并行；source 并发上限 %d 由共享 Limiter 全局卡住",
				len(targets), targetPar, rcfg.MaxConcurrency)
		}
		// 每路 worker 独占一份 source 注册表：source 实例持有可变的请求配置
		// （key / cookie / http client），并行目标共用会互相覆盖（见 freshRunSources 的注释）。
		// 三个 Runner 共用 rr 的 Limiter，所以在跑的 source 总数仍被 MaxConcurrency 卡住，
		// 不会随 worker 数翻倍——否则等于悄悄绕过用户设的并发上限。
		//
		// 必须在主 goroutine 里提前建好：newRunner 会写入 cfg（补 MaxConcurrency、
		// 归一化网络策略、算 ConfigFingerprint），并行构造同一个 *rcfg 是数据竞争。
		// 建好之后 Run 只读 cfg，多个 Runner 共用一个 *Config 是安全的。
		type targetWorker struct{ rr, companyRR, icpRR *runner.Runner }
		workers := make([]targetWorker, targetPar)
		workers[0] = targetWorker{rr, companyRR, icpRR} // 第 0 路复用外层实例，targetPar==1 时零额外开销
		for w := 1; w < targetPar; w++ {
			ws := freshRunSources()
			lim := rr.Limiter()
			workers[w] = targetWorker{
				rr:        runner.NewRunnerWithLimiter(rcfg, ws, lim),
				companyRR: runner.NewRunnerWithLimiter(companyStageRunnerConfig(rcfg), ws, lim),
				icpRR:     runner.NewRunnerWithLimiter(icpStageRunnerConfig(rcfg), ws, lim),
			}
		}
		// 按下标收集，最后按顺序拼接：结果与顺序执行完全一致，不受 worker 完成顺序影响。
		// 不同下标是各自独立的内存位置，多 goroutine 分别写互不冲突。
		batches := make([][]*models.Asset, len(targets))
		errsByIdx := make([]error, len(targets))
		var progressMu sync.Mutex
		startedCount := 0
		// 派发下标；ctx 取消后停止派发，已在跑的目标由各自 sub-ctx 收尾。
		feed := make(chan int)
		go func() {
			defer close(feed)
			if resumeFinalizationOnly {
				return
			}
			for i := range targets {
				select {
				case feed <- i:
				case <-ctx.Done():
					return
				}
			}
		}()
		var targetWG sync.WaitGroup
		for w := range workers {
			targetWG.Add(1)
			go func(wk targetWorker) {
				defer targetWG.Done()
				for i := range feed {
					if ctx.Err() != nil {
						return
					}
					t := targets[i]
					// TargetIdx 取「已开跑的目标数」：targetPar == 1 时等同原来的 i+1。
					progressMu.Lock()
					startedCount++
					started := startedCount
					progressMu.Unlock()
					entry.mu.Lock()
					entry.TargetIdx = started
					entry.CurrentTarget = t
					entry.mu.Unlock()
					subCtx, subCancel := collectionContext(ctx, baseTimeout)
					var batch []*models.Asset
					var err error
					if req.MobileType != "" || directZerozoneModules(req.Sources) {
						batch, err = wk.rr.Run(subCtx, t)
					} else {
						batch, err = runTargetWithCompanyBootstrap(subCtx, t, wk.rr, wk.companyRR, wk.icpRR, req.strictEnabled(), rcfg.OnEvent)
					}
					targetInterrupted := subCtx.Err() != nil
					subCancel()
					errsByIdx[i] = err
					unfilteredBatch := batch
					if req.strictEnabled() {
						before := len(batch)
						if len(historyPolicy.roots) > 0 {
							batch = filterHistoricalProjectAssets(t, batch, historyPolicy)
						} else {
							batch = strictFilter(t, batch)
						}
						log.Printf("[strict] target[%d]=%s (run_id=%s): %d → %d", i, t, entry.ID, before, len(batch))
					}
					batches[i] = batch
					// 登记「这个目标整个跑完了」，断点续跑时直接跳过它。
					// 只有这里才算完成——中途被 ctx 取消的目标不会走到这行，
					// 于是恢复时会重跑，不会静默漏掉。
					//
					// 单目标路径的资产已经由 OnSourceResult 逐源写过了，这里传 nil
					// 只登记目标名，否则会把同一批资产记两遍。
					if s.dbReady && ctx.Err() == nil && !targetInterrupted {
						var cpAssets []*models.Asset
						if !singleTarget {
							cpAssets = batch
						}
						warning := ""
						if err != nil {
							warning = err.Error()
						}
						if err := core.CompleteTaskCheckpointTargetWithWarning(entry.ID, t, cpAssets, warning); err != nil {
							log.Printf("[checkpoint] complete target %s/%s: %v", entry.ID, t, err)
						} else if err := wayback.CommitContinuationAssets(unfilteredBatch); err != nil {
							log.Printf("[checkpoint] commit Wayback continuation %s/%s: %v", entry.ID, t, err)
						}
					}
					log.Printf("[run] target[%d/%d]=%s 拉到 %d 条", i+1, len(targets), t, len(batch))
				}
			}(workers[w])
		}
		targetWG.Wait()
		// firstErr 取下标最小的那个错误，与顺序执行时「第一个出错的目标」一致。
		var firstErr error
		if resumeCP != nil {
			for name, state := range resumeCP.SourceStates {
				if strings.HasPrefix(name, "target-warning:") && state.Error != "" {
					firstErr = fmt.Errorf("previous source attempts incomplete: %s", state.Error)
					break
				}
			}
		}
		for _, err := range errsByIdx {
			if err != nil {
				firstErr = err
				break
			}
		}
		for _, batch := range batches {
			rawAll = append(rawAll, batch...)
		}
		if ctx.Err() != nil {
			log.Printf("[run] 全局超时或已取消，剩余目标跳过；累计 raw=%d", len(rawAll))
		} else {
			log.Printf("[run] %d 个目标跑完，累计 raw=%d", len(targets), len(rawAll))
		}
		// 被动跑完后的可选后处理：主动模式运行完整链；探活模式只运行 httpx。
		// DNS discovery contributes records before optional web probes and
		// delivery, without requiring a measurement engine to know the host.
		if req.DNSBrute && ctx.Err() == nil {
			entry.mu.Lock()
			entry.Total += len(dnsRoots)
			entry.mu.Unlock()
			dnsCtx := netx.WithConfig(ctx, netx.Config{Proxy: rcfg.Proxy, NoProxy: rcfg.NoProxy, DNSServers: rcfg.DNSServers})
			more, dnsErr := s.runScopedDNSBrute(dnsCtx, entry, dnsRoots, dnsExcluded, req.DNSWordlist, rcfg.MaxConcurrency, rcfg.ConfigFingerprint)
			rawAll = append(rawAll, more...)
			if dnsErr != nil && firstErr == nil {
				firstErr = dnsErr
			}
		}
		// 两者都使用同一个任务 ctx，事件流写进 entry.Events，前端进度条复用。
		if (req.Active || req.Probe) && ctx.Err() == nil {
			pv := extractChainPivots(targets, rawAll)
			// 把后处理计划步数加进 Total，避免进度条卡到 99%。
			onlyStage, extraSteps, _ := postCollectionPlan(&req, pv)
			if extraSteps > 0 {
				entry.mu.Lock()
				entry.Total += extraSteps
				entry.mu.Unlock()
			}
			more := s.runAutoActiveChain(ctx, entry, pv, rcfg.MaxConcurrency, rcfg.Timeout, rcfg.ConfigFingerprint, onlyStage, "")
			if len(more) > 0 {
				rawAll = append(rawAll, more...)
			}
		}

		if (req.FingerprintPivot || req.ReconLoop) && ctx.Err() == nil {
			expanded, reconErr := s.runReconExpansion(ctx, entry, targets, rawAll, rcfg)
			rawAll = expanded
			if reconErr != nil && firstErr == nil {
				firstErr = reconErr
			}
		}
		if req.VEOActive && ctx.Err() == nil {
			entry.mu.Lock()
			entry.Total++
			entry.mu.Unlock()
			more, veoErr := s.runScopedVEOStage(ctx, entry, targets, rawAll, rcfg.MaxConcurrency, rcfg.ConfigFingerprint, true)
			rawAll = mergeVEOAssets(rawAll, more)
			if veoErr != nil && firstErr == nil {
				firstErr = veoErr
			}
		}
		if req.VEODir && ctx.Err() == nil {
			entry.mu.Lock()
			entry.Total++
			entry.mu.Unlock()
			more, veoErr := s.runScopedVEODirectories(ctx, entry, targets, rawAll, rcfg.MaxConcurrency, rcfg.ConfigFingerprint)
			rawAll = append(rawAll, more...)
			if veoErr != nil && firstErr == nil {
				firstErr = veoErr
			}
		}

		// The active chain can append assets after the per-target passive filter.
		// Apply one final union filter before truncation/dedup so every pipeline
		// boundary obeys the same strict-mode contract.
		if req.strictEnabled() {
			before := len(rawAll)
			if len(historyPolicy.roots) > 0 {
				rawAll = filterHistoricalProjectAssets("", rawAll, historyPolicy)
			} else {
				rawAll = strictFilterTargets(targets, rawAll)
			}
			log.Printf("[strict] run_id=%s final union: %d -> %d", entry.ID, before, len(rawAll))
		}
		// Automatic JS seeds are derived from the complete, scope-filtered
		// httpx result set before display/storage truncation is applied.
		autoJSAssets := append([]*models.Asset(nil), rawAll...)
		assets := rawAll
		err := firstErr
		// per-source 截断：跨所有 target 的累计 source 上限
		if req.MaxAssets > 0 && len(assets) > 0 {
			counter := make(map[string]int, 32)
			out := make([]*models.Asset, 0, len(assets))
			for _, a := range assets {
				if counter[a.Source] >= req.MaxAssets {
					continue
				}
				counter[a.Source]++
				out = append(out, a)
			}
			assets = out
		}
		// 保留原始资产堆（dedup_preview/apply 用），同时默认跑 smart 去重作为展示视图。
		rawAssets := assets
		dedupAssets := dedupPreserveAssets(rawAssets)
		entry.mu.Lock()
		entry.RawAssets = rawAssets
		entry.Assets = dedupAssets
		entry.FinishedAt = time.Now().UTC()
		parentCanceled := entry.Canceled
		entry.mu.Unlock()
		// 区分 3 种结束态：用户主动取消 / 真错 / 正常完成
		finalStatus, finalError := "done", ""
		if parentCanceled {
			finalStatus = "canceled"
			finalError = "用户取消"
		} else if err != nil {
			finalStatus = "error"
			finalError = err.Error()
		}
		var autoSubmission projectAutoJSSubmission
		if req.AutoJS && !req.ReconLoop && !parentCanceled {
			submission, seedCount, autoErr := s.prepareProjectAutoJSIntel(entry, req, autoJSAssets)
			autoSubmission = submission
			entry.mu.Lock()
			entry.AutoJSSeeds = seedCount
			if autoErr != nil {
				entry.AutoJSError = autoErr.Error()
				log.Printf("[auto-js] project=%d parent=%s: %v", req.ProjectID, entry.ID, autoErr)
			} else if submission.run.ID > 0 {
				entry.AutoJSRunID = submission.run.ID
				log.Printf("[auto-js] project=%d parent=%s js_run=%d seeds=%d", req.ProjectID, entry.ID, submission.run.ID, seedCount)
			}
			entry.mu.Unlock()
		}
		var historicalSubmission projectAutoJSSubmission
		if req.AutoHistory && !parentCanceled {
			submission, seedCount, historyErr := s.prepareProjectHistoricalJSIntel(entry, req, autoJSAssets)
			historicalSubmission = submission
			entry.mu.Lock()
			entry.HistoricalJSSeeds = seedCount
			if historyErr != nil {
				entry.HistoricalJSError = historyErr.Error()
				log.Printf("[history-js] project=%d parent=%s: %v", req.ProjectID, entry.ID, historyErr)
			} else if submission.run.ID > 0 {
				entry.HistoricalJSRunID = submission.run.ID
				log.Printf("[history-js] project=%d parent=%s js_run=%d seeds=%d", req.ProjectID, entry.ID, submission.run.ID, seedCount)
			}
			entry.mu.Unlock()
		}
		joinedTargets := strings.Join(targets, ",")
		name := sessionDisplayName(projectName, displayTarget, finalStatus)
		// 持久化到 SQLite（dbReady=false 时跳过；空资产也保留一条空 session，方便排错）
		if s.dbReady {
			meta := map[string]any{
				"run_id":          entry.ID,
				"sources":         entry.Sources,
				"status":          finalStatus,
				"err":             finalError,
				"started_at":      entry.StartedAt,
				"finished_at":     entry.FinishedAt,
				"per_src_max":     req.MaxAssets,
				"mobile_type":     req.MobileType,
				"timeout":         req.Timeout,
				"concurrency":     req.Concurrency,
				"proxy":           req.Proxy,
				"active":          req.Active,
				"probe":           req.Probe,
				"dns_brute":       req.DNSBrute,
				"dns_wordlist":    req.DNSWordlist,
				"veo_fingerprint": req.veoFingerprintEnabled(),
				"veo_dir":         req.VEODir,
				"veo_active":      req.VEOActive,
				"veo_recursive":   req.VEORecursive,
				"veo_depth":       req.VEODepth,
				"veo_dict_mode":   req.VEODictMode,
				"strict":          req.strictEnabled(),
				"src_timeout":     req.SrcTimeout,
				"target_total":    len(targets),
				"event_count":     len(entry.snapshotEvents()),
				"auto_js": map[string]any{
					"enabled": req.AutoJS, "run_id": entry.AutoJSRunID,
					"seeds": entry.AutoJSSeeds, "error": entry.AutoJSError,
				},
				"historical_js": map[string]any{
					"enabled": req.AutoHistory, "run_id": entry.HistoricalJSRunID,
					"seeds": entry.HistoricalJSSeeds, "error": entry.HistoricalJSError,
				},
			}
			// db 同时存 deduped 视图（is_raw=0）和原始堆（is_raw=1）；后者重启后能继续切 dedup 策略。
			// 为避免会话存档膨胀过大：raw 比 dedup 多出超过 5 万条时只存 dedup（仍可用，只是 raw 切策略回退到 deduped 视图）。
			rawForSave := rawAssets
			if len(rawAssets)-len(dedupAssets) > 50000 {
				log.Printf("[server] INFO run=%s raw too large (%d) → only save deduped view", entry.ID, len(rawAssets))
				rawForSave = nil
			}
			var dbID int
			var saveErr error
			if req.ProjectID > 0 {
				dbID, saveErr = core.SaveSessionWithRawForProject(req.ProjectID, name, joinedTargets, joinedTargets, dedupAssets, rawForSave, meta)
			} else {
				dbID, saveErr = core.SaveSessionWithRaw(name, joinedTargets, joinedTargets, dedupAssets, rawForSave, meta)
			}
			if saveErr != nil {
				log.Printf("[server] WARN SaveSession run_id=%s: %v", entry.ID, saveErr)
			} else {
				entry.mu.Lock()
				entry.DBID = dbID
				entry.mu.Unlock()
			}
		}
		// The queued row is durable before parent persistence. Start its worker
		// only after SaveSession releases SQLite's writer lock.
		s.startPreparedProjectAutoJS(autoSubmission)
		s.startPreparedProjectAutoJS(historicalSubmission)
		// Publish the terminal parent state only after automatic JS metadata is
		// attached and the child worker is ready.
		entry.mu.Lock()
		entry.Status = finalStatus
		entry.ErrMsg = finalError
		entry.mu.Unlock()
		taskStatus := "done"
		if finalStatus != "done" {
			taskStatus = "failed"
		}
		ingestSummary := s.ingestAssetX(hae.IngestRequest{
			Vendor: projectName,
			Task: assetXTask(entry.ID, name, joinedTargets, taskStatus, len(dedupAssets), map[string]any{
				"ghost_project_id": req.ProjectID,
				"active":           req.Active,
				"probe":            req.Probe,
				"dns_brute":        req.DNSBrute,
				"veo_fingerprint":  req.veoFingerprintEnabled(),
				"veo_dir":          req.VEODir,
				"veo_active":       req.VEOActive,
				"veo_recursive":    req.VEORecursive,
				"veo_depth":        req.VEODepth,
				"execution_status": finalStatus,
				"mobile_type":      req.MobileType,
				"execution_error":  finalError,
				"partial_results":  finalStatus != "done" && len(dedupAssets) > 0,
			}),
			Assets: ghostAssetsForAssetX(dedupAssets, entry.FinishedAt),
		}, entry.DBID)
		entry.mu.Lock()
		entry.AssetXIngest = &ingestSummary
		entry.mu.Unlock()
	}()

	writeJSON(w, 202, map[string]any{
		"id":              entry.ID,
		"target":          entry.Target,
		"total":           entry.Total,
		"status":          entry.Status,
		"active":          req.Active,
		"probe":           req.Probe,
		"dns_brute":       req.DNSBrute,
		"dns_wordlist":    req.DNSWordlist,
		"veo_fingerprint": req.veoFingerprintEnabled(),
		"veo_dir":         req.VEODir,
		"veo_active":      req.VEOActive,
		"veo_recursive":   req.VEORecursive,
		"veo_depth":       req.VEODepth,
		"veo_dict_mode":   req.VEODictMode,
		"auto_js":         req.AutoJS,
		"auto_history":    req.AutoHistory,
		"project_id":      req.ProjectID,
	})
}

// sessionDisplayName keeps project runs identifiable in the task/session list.
// The target column still contains the actual domains; the name should be the
// project name when a project is attached, rather than the first target.
func sessionDisplayName(projectName, displayTarget, finalStatus string) string {
	name := strings.TrimSpace(projectName)
	if name == "" {
		name = displayTarget
	}
	if finalStatus == "error" {
		name += " [error]"
	}
	return name
}

// countPlannedSources 估算本次会真正运行的 source 数（与 runner.accepts 同语义需保守估）。
// 这里只过滤"name 不在 registry"，不做 accepts 判定（因为那需要 target 类型分类）。
// 实际运行中跳过的 source 表现为该 source 永远不会发 start 事件，
// 前端按 done/start 比例展示进度即可，不依赖 total 准确。
func countPlannedSources(enabled []string, all map[string]source.Source, _ string) int {
	n := 0
	for _, name := range enabled {
		if _, ok := all[name]; ok {
			n++
		}
	}
	return n
}

// handleProgress 轮询进度。?id=...&since=N 返回 events[N:]
func (s *server) handleProgress(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	since := 0
	if v := r.URL.Query().Get("since"); v != "" {
		fmt.Sscanf(v, "%d", &since)
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	all := e.snapshotEvents()
	if since < 0 {
		since = 0
	}
	if since > len(all) {
		since = len(all)
	}
	new := all[since:]

	e.mu.Lock()
	status := e.Status
	errMsg := e.ErrMsg
	total := e.Total
	finished := e.FinishedAt
	count := len(e.Assets)
	tgtTotal := e.TargetTotal
	tgtIdx := e.TargetIdx
	curTarget := e.CurrentTarget
	e.mu.Unlock()

	// 统计 start / done / err
	started, done, errs := 0, 0, 0
	for _, ev := range all {
		switch ev.Phase {
		case "start":
			started++
		case "done":
			done++
			if ev.Err != "" {
				errs++
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"id":             id,
		"status":         status,
		"total":          total,
		"started":        started,
		"done":           done,
		"errors":         errs,
		"count":          count,
		"finished":       finished,
		"err_msg":        errMsg,
		"events":         new,
		"next":           len(all),
		"target_total":   tgtTotal,
		"target_idx":     tgtIdx,
		"current_target": curTarget,
	})
}

// handleCancel POST /api/cancel?id=<run_id>
// 用户点取消按钮时调用：触发该会话的 context.cancel，runner 内的网络请求会立即返回错误，
// 协程随后走到 finishing 块、标 Canceled=true / Status=canceled。
func (s *server) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	e.mu.Lock()
	if e.Status != "running" {
		status := e.Status
		e.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": false, "id": id, "reason": "not running", "status": status})
		return
	}
	cancel := e.cancel
	e.Canceled = true
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": "canceling"})
}

// handleProgressSSE 通过 Server-Sent Events 推送进度，避免 700ms 轮询的开销和延迟。
// 协议（每条 event）：
//
//	event: progress
//	data: {<同 /api/progress 返回体>}
//
// 完成（status != running）后发送一条 event: done 并关闭。
// 客户端连接断开（CloseNotifier / ctx.Done()）时退出循环。
func (s *server) handleProgressSSE(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // 兼容 nginx 反代
	w.WriteHeader(200)
	flusher.Flush()

	since := 0
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	ctx := r.Context()
	for {
		all := e.snapshotEvents()
		if since > len(all) {
			since = len(all)
		}
		newEvents := all[since:]
		since = len(all)

		e.mu.Lock()
		status := e.Status
		errMsg := e.ErrMsg
		total := e.Total
		finished := e.FinishedAt
		count := len(e.Assets)
		tgtTotal := e.TargetTotal
		tgtIdx := e.TargetIdx
		curTarget := e.CurrentTarget
		e.mu.Unlock()

		started, done, errs := 0, 0, 0
		for _, ev := range all {
			switch ev.Phase {
			case "start":
				started++
			case "done":
				done++
				if ev.Err != "" {
					errs++
				}
			}
		}
		payload := map[string]any{
			"id":             id,
			"status":         status,
			"total":          total,
			"started":        started,
			"done":           done,
			"errors":         errs,
			"count":          count,
			"finished":       finished,
			"err_msg":        errMsg,
			"events":         newEvents,
			"next":           len(all),
			"target_total":   tgtTotal,
			"target_idx":     tgtIdx,
			"current_target": curTarget,
		}
		buf, _ := json.Marshal(payload)
		if _, err := fmt.Fprintf(w, "event: progress\ndata: %s\n\n", string(buf)); err != nil {
			return
		}
		flusher.Flush()
		if status != "running" {
			fmt.Fprintf(w, "event: done\ndata: {}\n\n")
			flusher.Flush()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *server) handleResult(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	view := e.snapshotJSON()
	e.mu.Lock()
	activeMode := e.Request.Active
	probeMode := e.Request.Probe
	autoJSMode := e.Request.AutoJS
	autoHistoryMode := e.Request.AutoHistory
	e.mu.Unlock()
	total := len(view.Assets)
	offset := 0
	limit := 500
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
	}
	if limit > 2000 {
		limit = 2000
	}
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	view.Assets = cloneAssetSlice(view.Assets[offset:end])
	view.Total = total
	writeJSON(w, 200, map[string]any{
		"id": view.ID, "target": view.Target, "sources": view.Sources,
		"status": view.Status, "started_at": view.StartedAt, "finished_at": view.FinishedAt,
		"err_msg": view.ErrMsg, "total": total, "offset": offset, "limit": limit,
		"has_more": end < total, "assets": view.Assets,
		"active": activeMode, "probe": probeMode, "project_id": view.ProjectID,
		"auto_js": autoJSMode, "auto_js_run_id": view.AutoJSRunID,
		"auto_js_seeds": view.AutoJSSeeds, "auto_js_error": view.AutoJSError,
		"auto_history": autoHistoryMode, "historical_js_run_id": view.HistoricalJSRunID,
		"historical_js_seeds": view.HistoricalJSSeeds, "historical_js_error": view.HistoricalJSError,
		"assetx_ingest": view.AssetXIngest,
	})
}

// handleRetryFailed starts a new run containing only sources that failed in a
// previous asynchronous run. Successful and empty sources are never replayed.
func (s *server) handleRetryFailed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := r.URL.Query().Get("id")
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	failed := make(map[string]struct{})
	for _, ev := range e.snapshotEvents() {
		if ev.Phase != "done" || ev.Source == "" {
			continue
		}
		if ev.Err != "" || ev.Status == "timeout" || ev.Status == "rate_limited" || ev.Status == "proxy_error" || ev.Status == "dns_error" || ev.Status == "upstream_error" || ev.Status == "panic" {
			failed[ev.Source] = struct{}{}
		}
	}
	if len(failed) == 0 {
		writeError(w, http.StatusConflict, "no failed source to retry")
		return
	}
	e.mu.Lock()
	req := e.Request
	e.mu.Unlock()
	if len(req.Sources) == 0 || (req.Target == "" && len(req.Targets) == 0) {
		writeError(w, http.StatusConflict, "run request is not replayable")
		return
	}
	req.Sources = make([]string, 0, len(failed))
	for name := range failed {
		req.Sources = append(req.Sources, name)
	}
	sort.Strings(req.Sources)
	body, _ := json.Marshal(req)
	reqIn := httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(body))
	reqIn.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	s.handleRun(recorder, reqIn)
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	if recorder.Code < 200 || recorder.Code >= 300 {
		writeJSON(w, recorder.Code, payload)
		return
	}
	payload["retry_sources"] = req.Sources
	payload["retry_of"] = id
	writeJSON(w, recorder.Code, payload)
}

type statsResp struct {
	ID         string    `json:"id"`
	Total      int       `json:"total"`
	Target     string    `json:"target"`
	BySource   []kvCount `json:"by_source"`
	ByCountry  []kvCount `json:"by_country"`
	ByPort     []kvCount `json:"by_port"`
	ByASN      []kvCount `json:"by_asn"`
	ByProtocol []kvCount `json:"by_protocol"`
	ByTag      []kvCount `json:"by_tag"`
	ByService  []kvCount `json:"by_service"`
}

type kvCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func topN(m map[string]int, n int) []kvCount {
	out := make([]kvCount, 0, len(m))
	for k, v := range m {
		if k == "" {
			continue
		}
		out = append(out, kvCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	view := e.snapshotJSON()
	bySrc := map[string]int{}
	byCountry := map[string]int{}
	byPort := map[string]int{}
	byASN := map[string]int{}
	byProto := map[string]int{}
	byTag := map[string]int{}
	bySvc := map[string]int{}
	for _, a := range view.Assets {
		if a == nil {
			continue
		}
		bySrc[a.Source]++
		byCountry[a.Country]++
		if a.Port > 0 {
			byPort[fmt.Sprintf("%d", a.Port)]++
		}
		byASN[a.ASN]++
		byProto[a.Protocol]++
		bySvc[a.Service]++
		for _, t := range a.Tags {
			byTag[t]++
		}
	}
	writeJSON(w, 200, statsResp{
		ID: view.ID, Total: len(view.Assets), Target: view.Target,
		BySource: topN(bySrc, 20), ByCountry: topN(byCountry, 20),
		ByPort: topN(byPort, 20), ByASN: topN(byASN, 20),
		ByProtocol: topN(byProto, 10), ByTag: topN(byTag, 30), ByService: topN(bySvc, 20),
	})
}

func (s *server) handleImport(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeError(w, 400, "parse multipart: "+err.Error())
		return
	}
	kind := strings.ToLower(r.FormValue("kind"))
	if kind == "" {
		kind = "auto"
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "missing file: "+err.Error())
		return
	}
	defer file.Close()

	tmp, err := os.CreateTemp("", "import-*"+filepath.Ext(header.Filename))
	if err != nil {
		writeError(w, 500, "tempfile: "+err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		writeError(w, 500, "save: "+err.Error())
		return
	}
	tmp.Close()

	var assets []*models.Asset
	switch kind {
	case "fofa":
		assets, err = importers.ImportFOFAXLSX(tmp.Name())
	case "quake":
		assets, err = importers.ImportQuakeXLSX(tmp.Name())
	case "recon":
		assets, err = importers.ImportReconXLSX(tmp.Name())
	default: // auto
		rows, e := importers.ReadXLSXRows(tmp.Name())
		if e != nil {
			writeError(w, 400, e.Error())
			return
		}
		if len(rows) == 0 {
			writeJSON(w, 200, []any{})
			return
		}
		headers := rows[0]
		switch {
		case headers["ICP备案号"] != "":
			assets, err = importers.ImportFOFAXLSX(tmp.Name())
			kind = "fofa"
		case headers["传输协议"] != "":
			assets, err = importers.ImportQuakeXLSX(tmp.Name())
			kind = "quake"
		default:
			assets, err = importers.ImportReconXLSX(tmp.Name())
			kind = "recon"
		}
	}
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	// 导入文件不知道是否去过重，统一把同一份既挂 RawAssets 也挂 Assets。
	// 用户进 dedup tab 可以再切策略；切换走的是同一份原始堆，不会丢数据。
	entry := &runEntry{
		ID: randomID(), Target: "imported:" + header.Filename,
		Sources: []string{"import_" + kind}, Assets: assets, RawAssets: assets, When: time.Now().UTC(),
	}
	s.store.put(entry)
	writeJSON(w, 200, map[string]any{
		"id": entry.ID, "count": len(assets), "kind": kind, "file": header.Filename,
	})
}

func (s *server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	html, err := templateFS.ReadFile("templates/dashboard.html")
	if err != nil {
		writeError(w, 500, "template not found: "+err.Error())
		return
	}
	if base := basePath(); base != "" {
		html = injectBasePath(html, base)
	}
	if s.collectionPaused {
		html = bytes.Replace(html, []byte("</header>"), []byte("</header>"+collectionPausedBanner), 1)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(html)
}

// basePath 读取 GHOST_BASE_PATH（如 "/ghostpanel"）并规整为 "/xxx"（无尾斜杠）；
// 未设或为 "/" 时返回 ""，即关闭前缀模式，行为与改造前完全一致。
func basePath() string {
	p := strings.TrimSpace(os.Getenv("GHOST_BASE_PATH"))
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

// injectBasePath 在主文档 <head> 之后注入一段脚本：设置 window.GHOST_BASE，并给 fetch/EventSource
// 打补丁，把所有以 "/" 开头（排除 "//" 协议相对，如 echarts CDN）的站内请求自动加上前缀。
// 这样前端 dashboard.html 源码无需任何改动即可整体挂到 base 前缀下。
func injectBasePath(html []byte, base string) []byte {
	inject := "<head>\n<script>\nwindow.GHOST_BASE=" + strconv.Quote(base) + ";\n" +
		"(function(){var B=window.GHOST_BASE;if(!B)return;" +
		"function fix(u){return (typeof u==='string'&&u.charAt(0)==='/'&&u.charAt(1)!=='/')?B+u:u;}" +
		"var of=window.fetch;window.fetch=function(u,o){return of.call(this,fix(u),o);};" +
		"if(window.EventSource){var OE=window.EventSource;var NE=function(u,o){return new OE(fix(u),o);};NE.prototype=OE.prototype;try{window.EventSource=NE;}catch(e){}}" +
		"})();\n</script>"
	return bytes.Replace(html, []byte("<head>"), []byte(inject), 1)
}

// withBasePath 支持把整个服务挂在 GHOST_BASE_PATH 前缀下（如反代 /ghostpanel/*）。
// 带前缀的请求剥掉前缀后交给内层 handler；不带前缀的请求（本机直连、健康检查）原样放行。
// base 为空时是 no-op。剥前缀发生在 withCORS/withAuth 之前，故 authExempt 判断的仍是原始路径。
func (s *server) withBasePath(h http.Handler) http.Handler {
	base := basePath()
	if base == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := strings.TrimPrefix(r.URL.Path, base); len(p) < len(r.URL.Path) && (p == "" || p[0] == '/') {
			r2 := new(http.Request)
			*r2 = *r
			r2.URL = new(neturl.URL)
			*r2.URL = *r.URL
			if p == "" {
				p = "/"
			}
			r2.URL.Path = p
			r2.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, base)
			h.ServeHTTP(w, r2)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// withCORS CORS 中间件。
// 允许来源通过环境变量 GHOST_CORS_ORIGIN 配置（默认仅允许同源请求，不设 header）。
// 设为 "*" 恢复旧行为（全放开）。
func withCORS(h http.Handler) http.Handler {
	origin := os.Getenv("GHOST_CORS_ORIGIN")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			if r.Method == http.MethodOptions {
				w.WriteHeader(204)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// authExempt 这些路径不需要鉴权（健康检查 + 仪表盘 HTML 本体；HTML 由前端再去 prompt token）
var authExempt = map[string]bool{
	"/api/health": true,
	"/":           true,
}

// withAuth 鉴权中间件：当 server.authToken 非空时，所有非豁免路径必须带匹配 token。
// 接受位置：
//  1. HTTP Header `Authorization: Bearer <tok>`
//  2. Query string `?token=<tok>`（兼容 EventSource —— 它不支持自定义 header）
func (s *server) withAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" || authExempt[r.URL.Path] {
			h.ServeHTTP(w, r)
			return
		}
		got := ""
		if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
			got = strings.TrimPrefix(v, "Bearer ")
		}
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		// constant-time 比较，避免计时侧信道（token 不长，性能可忽略）
		if got == "" || subtleConstEq(got, s.authToken) == false {
			writeError(w, 401, "unauthorized: missing or invalid token (Authorization: Bearer <tok> 或 ?token=<tok>)")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// subtleConstEq constant-time 字符串相等比较（使用标准库，避免侧信道泄漏）
func subtleConstEq(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ----------------- 历史会话 (SQLite) -----------------

// handleSessions
//
//	GET    /api/sessions               → 列出全部历史会话
//	DELETE /api/sessions?id=<dbID>     → 删除单条（级联删 assets）
func (s *server) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !s.dbReady {
		writeError(w, 503, "history db not initialized")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("page") == "" && r.URL.Query().Get("page_size") == "" {
			list, err := core.ListSessions()
			if err != nil {
				writeError(w, 500, err.Error())
				return
			}
			writeJSON(w, 200, list)
			return
		}
		page := 1
		pageSize := 30
		if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
			page = v
		}
		if v, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && v > 0 {
			pageSize = v
		}
		result, err := core.ListSessionsPage(page, pageSize)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, result)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeError(w, 400, "id required")
			return
		}
		var sid int
		if _, err := fmt.Sscanf(id, "%d", &sid); err != nil || sid <= 0 {
			writeError(w, 400, "invalid id")
			return
		}
		if err := core.DeleteSession(sid); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		// 顺手把 runStore 里 db-<sid> 的影子条目也删了，避免下次 load 拿到陈旧缓存
		s.store.remove(fmt.Sprintf("db-%d", sid))
		writeJSON(w, 200, map[string]any{"ok": true, "deleted": sid})
	case http.MethodPatch:
		// PATCH /api/sessions?id=<dbID>   body: {"notes": "..."}  → 更新备注
		id := r.URL.Query().Get("id")
		var sid int
		if _, err := fmt.Sscanf(id, "%d", &sid); err != nil || sid <= 0 {
			writeError(w, 400, "invalid id")
			return
		}
		var body struct {
			Notes string `json:"notes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, 400, "invalid body: "+err.Error())
			return
		}
		if err := core.UpdateSessionNotes(sid, body.Notes); err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "id": sid, "notes": body.Notes})
	default:
		writeError(w, 405, "method not allowed")
	}
}

// handleSessionLoad: POST /api/sessions/load?id=<dbID>
// 把 SQLite 里的会话 hydrate 进 runStore（id="db-<dbID>"），返回新 id；
// 前端拿到 id 后用 /api/result?id=... 和 /api/stats?id=... 渲染（复用现有逻辑）。
func (s *server) handleSessionLoad(w http.ResponseWriter, r *http.Request) {
	if !s.dbReady {
		writeError(w, 503, "history db not initialized")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		writeError(w, 400, "id required")
		return
	}
	var sid int
	if _, err := fmt.Sscanf(idStr, "%d", &sid); err != nil || sid <= 0 {
		writeError(w, 400, "invalid id")
		return
	}
	// 查一次 ListSessions 拿元信息（target / when / name）
	all, err := core.ListSessions()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	var meta *core.Session
	for i := range all {
		if all[i].ID == sid {
			meta = &all[i]
			break
		}
	}
	if meta == nil {
		writeError(w, 404, "session not found")
		return
	}
	assets, err := core.LoadSession(sid)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	// 优先取 raw 视图（is_raw=1），不存在则回退到 deduped（老库兼容）
	raw, rawErr := core.LoadSessionRaw(sid)
	if rawErr != nil || len(raw) == 0 {
		raw = assets
	}
	hydrateLegacyWaybackAssets(assets)
	hydrateLegacyWaybackAssets(raw)
	strict := sessionStrictEnabled(meta.Meta)
	targets := normalizeTargets(nil, meta.Targets)
	if len(targets) == 0 {
		targets = normalizeTargets(nil, meta.Query)
	}
	if strict {
		assets = strictFilterTargets(targets, assets)
		raw = strictFilterTargets(targets, raw)
	}
	runID := fmt.Sprintf("db-%d", sid)
	entry := &runEntry{
		ID:        runID,
		Target:    meta.Targets,
		Sources:   []string{"history:" + meta.Name},
		Strict:    strict,
		Targets:   targets,
		Assets:    assets,
		RawAssets: raw, // 优先用 db 里真正的 raw 堆；老会话回退到 Assets 也能切策略

		When:       meta.CreatedAt,
		Status:     "done",
		StartedAt:  meta.CreatedAt,
		FinishedAt: meta.CreatedAt,
		Total:      len(assets),
		DBID:       sid,
	}
	s.store.put(entry)
	writeJSON(w, 200, map[string]any{
		"id":     runID,
		"target": meta.Targets,
		"count":  len(assets),
		"db_id":  sid,
	})
}

// handleSessionDiff GET /api/sessions/diff?a=<id_a>&b=<id_b>
// 比较 2 个会话的资产差（按 a.Key() 做主键 = smart 策略）：
//   - added：在 B 中但不在 A 中（新增）
//   - removed：在 A 中但不在 B 中（消失）
//   - common：两边都有的条数（不返回明细，仅计数）
//
// 大资产集（>5k 条）也仅返回前 500 条明细 + 完整计数，避免响应体过大。
func (s *server) handleSessionDiff(w http.ResponseWriter, r *http.Request) {
	if !s.dbReady {
		writeError(w, 503, "history db not initialized")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	parseID := func(name string) (int, error) {
		v := r.URL.Query().Get(name)
		if v == "" {
			return 0, fmt.Errorf("%s required", name)
		}
		var id int
		if _, err := fmt.Sscanf(v, "%d", &id); err != nil || id <= 0 {
			return 0, fmt.Errorf("invalid %s", name)
		}
		return id, nil
	}
	aID, err := parseID("a")
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	bID, err := parseID("b")
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if aID == bID {
		writeError(w, 400, "a and b must differ")
		return
	}
	aAssets, err := core.LoadSession(aID)
	if err != nil {
		writeError(w, 500, "load A: "+err.Error())
		return
	}
	bAssets, err := core.LoadSession(bID)
	if err != nil {
		writeError(w, 500, "load B: "+err.Error())
		return
	}
	// 以 a.Key() (smart) 作为身份键；空 key 单独归入 noKey 桶不参与 diff
	indexBy := func(arr []*models.Asset) map[string]*models.Asset {
		m := make(map[string]*models.Asset, len(arr))
		for _, a := range arr {
			k := a.Key()
			if k == "" {
				continue
			}
			if _, exists := m[k]; !exists {
				m[k] = a
			}
		}
		return m
	}
	aIdx := indexBy(aAssets)
	bIdx := indexBy(bAssets)
	var addedAll, removedAll []*models.Asset
	common := 0
	for k, asset := range bIdx {
		if _, in := aIdx[k]; in {
			common++
		} else {
			addedAll = append(addedAll, asset)
		}
	}
	for k, asset := range aIdx {
		if _, in := bIdx[k]; !in {
			removedAll = append(removedAll, asset)
		}
	}
	const sampleLimit = 500
	truncate := func(arr []*models.Asset) ([]*models.Asset, bool) {
		if len(arr) <= sampleLimit {
			return arr, false
		}
		return arr[:sampleLimit], true
	}
	addedSample, addedTrunc := truncate(addedAll)
	removedSample, removedTrunc := truncate(removedAll)
	writeJSON(w, 200, map[string]any{
		"a":                 aID,
		"b":                 bID,
		"a_total":           len(aAssets),
		"b_total":           len(bAssets),
		"a_keyed":           len(aIdx),
		"b_keyed":           len(bIdx),
		"common":            common,
		"added_count":       len(addedAll),
		"removed_count":     len(removedAll),
		"added":             addedSample,
		"removed":           removedSample,
		"added_truncated":   addedTrunc,
		"removed_truncated": removedTrunc,
		"sample_limit":      sampleLimit,
	})
}
