package server

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSearchReqProbeJSONRoundTrip(t *testing.T) {
	var req searchReq
	if err := json.Unmarshal([]byte(`{"target":"example.com","active":false,"probe":true}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.Active || !req.Probe {
		t.Fatalf("decoded request = active=%v probe=%v, want active=false probe=true", req.Active, req.Probe)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) == "" || !containsJSONField(payload, "probe") {
		t.Fatalf("probe field was not preserved in JSON: %s", payload)
	}
}

func TestSearchReqAutoJSJSONRoundTrip(t *testing.T) {
	var req searchReq
	if err := json.Unmarshal([]byte(`{"project_id":7,"target":"example.com","auto_js":true}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.ProjectID != 7 || !req.AutoJS {
		t.Fatalf("decoded automatic JS request=%+v", req)
	}
	payload, err := json.Marshal(req)
	if err != nil || !containsJSONField(payload, "auto_js") {
		t.Fatalf("auto_js field was not preserved: payload=%s err=%v", payload, err)
	}
}

func TestSearchReqAutoHistoryJSONRoundTrip(t *testing.T) {
	var req searchReq
	if err := json.Unmarshal([]byte(`{"project_id":7,"target":"example.com","auto_history":true}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.ProjectID != 7 || !req.AutoHistory {
		t.Fatalf("decoded automatic history request=%+v", req)
	}
	payload, err := json.Marshal(req)
	if err != nil || !containsJSONField(payload, "auto_history") {
		t.Fatalf("auto_history field was not preserved: payload=%s err=%v", payload, err)
	}
}

func TestNormalizeTargetsPreservesProjectScopeValues(t *testing.T) {
	got := normalizeTargets([]string{"example.com", "Baidu, Inc.", "cloud security research"}, "ignored.example")
	want := []string{"example.com", "Baidu, Inc.", "cloud security research", "ignored.example"}
	if len(got) != len(want) {
		t.Fatalf("targets=%q want=%q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("targets[%d]=%q want=%q", i, got[i], want[i])
		}
	}
}

func TestNormalizeRunTargetsMergesProjectTargetAndMultiValues(t *testing.T) {
	req := &searchReq{ProjectID: 7, Target: "Acme, Inc.", Targets: []string{"example.com", "cloud security"}}
	got := normalizeRunTargets(req)
	want := []string{"example.com", "cloud security", "Acme, Inc."}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("project targets=%q want=%q", got, want)
	}
}

func containsJSONField(payload []byte, field string) bool {
	var obj map[string]any
	if err := json.Unmarshal(payload, &obj); err != nil {
		return false
	}
	_, ok := obj[field]
	return ok
}

func TestPostCollectionPlanSeparatesProbeFromActiveChain(t *testing.T) {
	pv := chainPivots{
		Roots: map[string]struct{}{"example.com": {}},
		IPs:   map[string]struct{}{"203.0.113.10": {}},
	}

	probeOnly, probeSteps, probeEnabled := postCollectionPlan(&searchReq{Probe: true}, pv)
	if !probeEnabled || probeOnly != "httpx" || probeSteps != 1 {
		t.Fatalf("probe plan = (%q, %d, %v), want (httpx, 1, true)", probeOnly, probeSteps, probeEnabled)
	}

	// 主动模式默认不勾"端口扫描"（PortScan=false）：主动链跳过 portscan 阶段，
	// 步数比 planChainSteps 少 1。
	activeOnly, activeSteps, activeEnabled := postCollectionPlan(&searchReq{Active: true}, pv)
	if !activeEnabled || activeOnly != "" || activeSteps != planChainSteps(pv)-1 {
		t.Fatalf("active plan = (%q, %d, %v), want full chain minus portscan", activeOnly, activeSteps, activeEnabled)
	}
	// 1 root + 1 IP：subbrute/dnsrecord/cdninfo/httpx/tlscert/httpx_san/webmeta/
	// dnsadv = 8（portscan 默认关闭不计）。whoisrdap 与 asn 已砍（chainEnableWhoisRDAP
	// / chainEnableASN=false），JS 采集也不在自动链内。
	if activeSteps != 8 {
		t.Fatalf("active plan has %d steps, want 8 (portscan off by default; whoisrdap/asn/JS all off)", activeSteps)
	}
	// 勾选"端口扫描"（PortScan=true）：portscan 阶段计入，步数恢复到完整 9。
	scanOnly, scanSteps, scanEnabled := postCollectionPlan(&searchReq{Active: true, PortScan: true}, pv)
	if !scanEnabled || scanOnly != "" || scanSteps != planChainSteps(pv) {
		t.Fatalf("active+portscan plan = (%q, %d, %v), want full chain", scanOnly, scanSteps, scanEnabled)
	}
	if scanSteps != 9 {
		t.Fatalf("active+portscan plan has %d steps, want 9 (portscan on)", scanSteps)
	}

	noPost, noPostSteps, noPostEnabled := postCollectionPlan(&searchReq{}, pv)
	if noPostEnabled || noPost != "" || noPostSteps != 0 {
		t.Fatalf("passive plan = (%q, %d, %v), want disabled", noPost, noPostSteps, noPostEnabled)
	}
}
