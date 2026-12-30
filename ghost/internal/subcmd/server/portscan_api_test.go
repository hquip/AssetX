package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/portscan"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
)

func startPortscanTestListener(t *testing.T) (net.Listener, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind loopback: %v", err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return listener, listener.Addr().(*net.TCPAddr).Port
}

func TestActivePortscanReturnsDetailedReport(t *testing.T) {
	listener, port := startPortscanTestListener(t)
	defer listener.Close()
	s := &server{cfg: &config.Config{}, portscanJobs: make(map[string]*portscanJob)}
	body, _ := json.Marshal(map[string]any{
		"targets": []string{"127.0.0.1"}, "ports": []int{port},
		"protocol": "tcp", "include_non_open": true, "skip_resolve": true,
		"timeout_ms": 300, "retry_per_port": 0,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/active/portscan", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleActivePortscan(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Results []*portscan.Result `json:"results"`
		Stats   portscan.ScanStats `json:"stats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 1 || got.Results[0].State != portscan.StateOpen || got.Results[0].Transport != "tcp" || got.Stats.Open != 1 {
		t.Fatalf("unexpected response: %+v", got)
	}
}

func TestActivePortscanAsyncProgress(t *testing.T) {
	listener, port := startPortscanTestListener(t)
	defer listener.Close()
	s := &server{cfg: &config.Config{}, portscanJobs: make(map[string]*portscanJob)}
	body, _ := json.Marshal(map[string]any{
		"targets": []string{"127.0.0.1"}, "ports": []int{port},
		"protocol": "tcp", "skip_resolve": true, "timeout_ms": 300, "async": true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/active/portscan", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleActivePortscan(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil || started.ScanID == "" {
		t.Fatalf("bad async response: %v %s", err, rec.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		statusReq := httptest.NewRequest(http.MethodGet, "/api/active/portscan/status?id="+started.ScanID, nil)
		statusRec := httptest.NewRecorder()
		s.handleActivePortscanStatus(statusRec, statusReq)
		var status struct {
			Status  string             `json:"status"`
			Results []*portscan.Result `json:"results"`
		}
		if err := json.Unmarshal(statusRec.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if status.Status == "done" {
			if len(status.Results) != 1 || status.Results[0].State != portscan.StateOpen {
				t.Fatalf("unexpected async results: %+v", status)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("async portscan did not finish")
}

func TestActivePortscanCheckpointCanResume(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	listener, port := startPortscanTestListener(t)
	defer listener.Close()

	body, _ := json.Marshal(map[string]any{
		"targets": []string{"127.0.0.1"}, "ports": []int{port},
		"protocol": "tcp", "include_non_open": true, "skip_resolve": true,
		"timeout_ms": 300, "retry_per_port": 0, "async": true,
	})
	s := &server{cfg: &config.Config{}, dbReady: true, portscanJobs: make(map[string]*portscanJob)}
	req := httptest.NewRequest(http.MethodPost, "/api/active/portscan", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleActivePortscan(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil || started.ScanID == "" {
		t.Fatalf("bad async response: %v %s", err, rec.Body.String())
	}
	waitPortscanDone(t, s, started.ScanID)
	cp, err := core.LoadTaskCheckpoint(started.ScanID)
	if err != nil || cp.Status != "done" {
		t.Fatalf("checkpoint not completed: err=%v status=%q", err, cp.Status)
	}

	// Re-open the same checkpoint as an interrupted task and recover it into a
	// fresh server instance. SaveTaskCheckpoint intentionally preserves the
	// stage snapshot while changing the task status back to running.
	var envelope standalonePortscanRequest
	if err := json.Unmarshal([]byte(cp.Request), &envelope); err != nil {
		t.Fatal(err)
	}
	if err := core.SaveTaskCheckpoint(started.ScanID, envelope); err != nil {
		t.Fatal(err)
	}
	resumed := &server{cfg: &config.Config{}, dbReady: true, portscanJobs: make(map[string]*portscanJob)}
	cp, err = core.LoadTaskCheckpoint(started.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if err := resumed.startRecoveredPortscan(cp); err != nil {
		t.Fatal(err)
	}
	waitPortscanDone(t, resumed, started.ScanID)
	statusRec := httptest.NewRecorder()
	resumed.handleActivePortscanStatus(statusRec, httptest.NewRequest(http.MethodGet, "/api/active/portscan/status?id="+started.ScanID, nil))
	var status struct {
		Status  string             `json:"status"`
		Results []*portscan.Result `json:"results"`
		Stats   portscan.ScanStats `json:"stats"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "done" || len(status.Results) != 1 || status.Stats.Skipped != 1 || status.Stats.Canceled != 0 {
		t.Fatalf("unexpected resumed status: %+v", status)
	}
}

func waitPortscanDone(t *testing.T, s *server, id string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rec := httptest.NewRecorder()
		s.handleActivePortscanStatus(rec, httptest.NewRequest(http.MethodGet, "/api/active/portscan/status?id="+id, nil))
		var status struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if status.Status == "done" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("portscan %s did not finish", id)
}
