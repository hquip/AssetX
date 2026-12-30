package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/portscan"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestExtractChainPivotsKeepsIPRootRelationship(t *testing.T) {
	assets := []*models.Asset{
		{Domain: "example.com", Host: "api.example.com", IP: "203.0.113.10"},
		{Domain: "example.com", Host: "mail.example.com", IP: "203.0.113.10"},
	}

	pv := extractChainPivots([]string{"example.com"}, assets)
	if _, ok := pv.Roots["example.com"]; !ok {
		t.Fatalf("root missing: %v", pv.Roots)
	}
	if _, ok := pv.IPs["203.0.113.10"]; !ok {
		t.Fatalf("IP missing: %v", pv.IPs)
	}
	if _, ok := pv.IPRoots["203.0.113.10"]["example.com"]; !ok {
		t.Fatalf("IP/root relationship missing: %v", pv.IPRoots)
	}
}

func TestExtractChainPivotsSeparatesCertificateSANs(t *testing.T) {
	assets := []*models.Asset{{
		Host:        "www.example.com",
		CertDomains: []string{"*.admin.example.com", "api.example.com"},
	}}
	pv := extractChainPivots([]string{"example.com"}, assets)
	if _, ok := pv.SANs["admin.example.com"]; !ok {
		t.Fatalf("wildcard SAN missing: %v", pv.SANs)
	}
	if _, ok := pv.SANs["api.example.com"]; !ok {
		t.Fatalf("SAN missing: %v", pv.SANs)
	}
}

func TestExtractChainPivotsDropsEmailHosts(t *testing.T) {
	// 复现线上 bug：部分被动源（泄露/情报聚合，如 zerozone/intelx）把注册/
	// 泄露邮箱直接写进 Asset.Host（如 qzhang@ctrip.com）。若不剔除，RootDomain
	// 会把整个 user@domain 当成一个 root，导致 subbrute/dnsrecord/portscan 对它
	// 空跑（线上日志 dnsrecord[qzhang@ctrip.com] (0ms) -> 0）。
	assets := []*models.Asset{
		{Domain: "ctrip.com", Host: "qzhang@ctrip.com"},
		{Domain: "trip.com", Host: "zhang@trip.com"},
		{Domain: "ctrip.com", Host: "www.ctrip.com", IP: "203.0.113.20"},
	}
	pv := extractChainPivots([]string{"ctrip.com"}, assets)

	for h := range pv.Hosts {
		if strings.Contains(h, "@") {
			t.Fatalf("email leaked into Hosts: %q (all=%v)", h, pv.Hosts)
		}
	}
	for r := range pv.Roots {
		if strings.Contains(r, "@") {
			t.Fatalf("email leaked into Roots: %q (all=%v)", r, pv.Roots)
		}
	}
	// 过滤不能误伤正常子域及其 root。
	if _, ok := pv.Hosts["www.ctrip.com"]; !ok {
		t.Fatalf("legit host dropped: %v", pv.Hosts)
	}
	if _, ok := pv.Roots["ctrip.com"]; !ok {
		t.Fatalf("legit root dropped: %v", pv.Roots)
	}
}

func TestActiveStageFingerprintBindsInputs(t *testing.T) {
	a := activeStageFingerprint("runner", "httpx", []string{"b.example.com", "a.example.com"})
	b := activeStageFingerprint("runner", "httpx", []string{"a.example.com", "b.example.com"})
	c := activeStageFingerprint("runner", "httpx", []string{"a.example.com", "c.example.com"})
	d := activeStageFingerprint("runner-2", "httpx", []string{"a.example.com", "b.example.com"})
	if a != b {
		t.Fatalf("input ordering changed fingerprint: %q != %q", a, b)
	}
	if a == c || a == d {
		t.Fatalf("fingerprint did not change for different stage inputs/config")
	}
}

func TestActiveStageCanSkipRequiresMatchingFingerprint(t *testing.T) {
	states := map[string]core.CheckpointSourceState{
		activeStageKey("httpx", "batch"): {
			Status: "success", Target: "batch", Fingerprint: "fp-1", Count: 2,
		},
	}
	if !activeStageCanSkip(states, "", "", "httpx", "batch", "fp-1") {
		t.Fatal("matching active stage was not reusable")
	}
	if activeStageCanSkip(states, "", "", "httpx", "batch", "fp-2") {
		t.Fatal("stage with changed fingerprint was reusable")
	}
	if activeStageCanSkip(states, "httpx", "batch", "httpx", "batch", "fp-1") {
		t.Fatal("explicit retry was incorrectly skipped")
	}
}

func TestHiddenMetadataKeysPreventRecordCollapse(t *testing.T) {
	assets := []*models.Asset{
		{Domain: "example.com", Host: "example.com", Source: "dnsrecord", Raw: map[string]string{
			"dedup_key": hiddenAssetKey("dnsrecord", "example.com", "A", "203.0.113.10"),
		}},
		{Domain: "example.com", Host: "example.com", Source: "dnsrecord", Raw: map[string]string{
			"dedup_key": hiddenAssetKey("dnsrecord", "example.com", "MX", "mail.example.net"),
		}},
		{Domain: "example.com", Source: "dnsrecord_token", Raw: map[string]string{
			"dedup_key": hiddenAssetKey("dnsrecord_token", "example.com", "google", "verification", "one"),
		}},
		{Domain: "example.com", Source: "dnsrecord_token", Raw: map[string]string{
			"dedup_key": hiddenAssetKey("dnsrecord_token", "example.com", "github", "verification", "two"),
		}},
	}

	got := dedupPreserveAssets(assets)
	if len(got) != len(assets) {
		t.Fatalf("metadata records collapsed: got %d, want %d", len(got), len(assets))
	}
}

func TestStrictFilterKeepsScopedASNMetadata(t *testing.T) {
	asset := &models.Asset{
		Domain: "example.com",
		Host:   "203.0.113.10",
		IP:     "203.0.113.10",
		Source: "asn",
	}
	if got := strictFilter("example.com", []*models.Asset{asset}); len(got) != 1 {
		t.Fatalf("scoped ASN metadata was filtered: got %d", len(got))
	}
}

func TestPortscanCheckpointResumesOnlyDeterministicStates(t *testing.T) {
	raw, err := json.Marshal(portscanCheckpointProgress{CompletedKeys: []string{"tcp|192.0.2.1|80"}})
	if err != nil {
		t.Fatal(err)
	}
	keys := loadPortscanResumeKeys(core.CheckpointSourceState{Progress: raw})
	if len(keys) != 1 || keys[0] != "tcp|192.0.2.1|80" {
		t.Fatalf("resume keys lost: %v", keys)
	}
	if !portscanResultCanResume(&portscan.Result{State: portscan.StateOpen}) || !portscanResultCanResume(&portscan.Result{State: portscan.StateClosed}) {
		t.Fatal("deterministic states should be resumable")
	}
	for _, state := range []string{portscan.StateTimeout, portscan.StateFiltered, portscan.StateReset, portscan.StateOpenFiltered, portscan.StateError} {
		if portscanResultCanResume(&portscan.Result{State: state}) {
			t.Fatalf("transient state %q must be retried", state)
		}
	}
}

func TestHTTPResultAliveURLAcceptsEveryResponseClass(t *testing.T) {
	for _, status := range []int{101, 200, 204, 301, 304, 400, 401, 403, 404, 429, 500, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			got := httpResultAliveURL(&httpx.Result{
				Status: status, URL: "http://origin.example.com/", FinalURL: "https://final.example.com/app#fragment",
			})
			if got != "https://final.example.com/app" {
				t.Fatalf("status %d was not treated as alive: %q", status, got)
			}
		})
	}
	for _, result := range []*httpx.Result{
		nil,
		{Status: 0, URL: "https://dead.example.com/"},
		{Status: 700, URL: "https://invalid.example.com/"},
		{Status: 200, URL: "ftp://invalid.example.com/file"},
	} {
		if got := httpResultAliveURL(result); got != "" {
			t.Fatalf("non-responsive or non-HTTP result produced URL %q", got)
		}
	}
}

func TestHTTPCheckpointAliveURLRequiresStandardStatus(t *testing.T) {
	for _, status := range []int{101, 200, 204, 301, 304, 400, 401, 403, 404, 429, 500, 503} {
		result := &httpx.Result{
			Status: status, URL: "http://origin.example.com/", FinalURL: "https://alive.example.com/app",
		}
		asset := result.ToAsset()
		if got := httpCheckpointAliveURL(asset); got != asset.URL {
			t.Fatalf("checkpoint status %d was not restored: %q", status, got)
		}
	}
	for _, asset := range []*models.Asset{
		nil,
		{URL: "https://dead.example.com/"},
		{URL: "https://dead.example.com/", Raw: map[string]string{"status": "0"}},
		{URL: "https://dead.example.com/", Raw: map[string]string{"status": "700"}},
		{URL: "https://dead.example.com/", Raw: map[string]string{"status": "invalid"}},
	} {
		if got := httpCheckpointAliveURL(asset); got != "" {
			t.Fatalf("dead checkpoint asset produced URL %q", got)
		}
	}
}

func TestAppendUniqueHTTPURLDeduplicatesRecoveredSeeds(t *testing.T) {
	seen := make(map[string]struct{})
	var urls []string
	for _, raw := range []string{
		" https://example.com/app#one ",
		"https://example.com/app#two",
		"https://example.com/app",
		"https://example.com/other",
		"javascript:alert(1)",
	} {
		urls = appendUniqueHTTPURL(urls, seen, raw)
	}
	want := []string{"https://example.com/app", "https://example.com/other"}
	if len(urls) != len(want) {
		t.Fatalf("dedupe result = %v, want %v", urls, want)
	}
	for i := range want {
		if urls[i] != want[i] {
			t.Fatalf("dedupe result = %v, want %v", urls, want)
		}
	}
}

// TestAliveIPsFromReportKeepsRespondingHostsOnly 校验探活筛选：任一端口
// open/closed/reset 视为存活并保留；全程 timeout/filtered/error 的主机剔除；
// 输出保持输入顺序并去重。
func TestAliveIPsFromReportKeepsRespondingHostsOnly(t *testing.T) {
	order := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"}
	report := &portscan.ScanReport{Results: []*portscan.Result{
		{Target: "203.0.113.1", IP: "203.0.113.1", Port: 80, State: portscan.StateOpen},
		{Target: "203.0.113.1", IP: "203.0.113.1", Port: 22, State: portscan.StateTimeout},
		{Target: "203.0.113.2", IP: "203.0.113.2", Port: 443, State: portscan.StateClosed}, // RST=在线
		{Target: "203.0.113.3", IP: "203.0.113.3", Port: 80, State: portscan.StateTimeout},
		{Target: "203.0.113.3", IP: "203.0.113.3", Port: 443, State: portscan.StateFiltered}, // 全静默=死
		// 203.0.113.4 完全没有记录（未探到）→ 剔除
		nil, // 容错：nil 记录不应 panic
	}}
	got := aliveIPsFromReport(report, order)
	want := []string{"203.0.113.1", "203.0.113.2"}
	if len(got) != len(want) {
		t.Fatalf("alive = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("alive = %v, want %v (order preserved)", got, want)
		}
	}
}

// TestAliveIPsFromReportNilReportReturnsInput 校验报告为空时原样返回输入，
// 保证探活失败不会误杀目标（保守全扫）。
func TestAliveIPsFromReportNilReportReturnsInput(t *testing.T) {
	order := []string{"a", "b"}
	got := aliveIPsFromReport(nil, order)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("nil report should return input unchanged, got %v", got)
	}
}
