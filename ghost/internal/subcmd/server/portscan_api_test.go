package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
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

func TestPortscanRequestProbeDefaults(t *testing.T) {
	s := &server{}
	zero, two := 0, 2
	for _, tc := range []struct {
		name string
		req  portscanReq
		want portscan.Config
	}{
		{"omitted", portscanReq{}, portscan.Config{Concurrency: 500, PerHostConcurrency: 100, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond, RetryPerPort: 1}},
		{"overridden", portscanReq{Concurrency: 80, PerHostConcurrency: 30, TimeoutMs: 2000, RetryTimeoutMs: 3000, RetryPerPort: &two},
			portscan.Config{Concurrency: 80, PerHostConcurrency: 30, Timeout: 2 * time.Second, RetryTimeout: 3 * time.Second, RetryPerPort: 2}},
		{"zero retries", portscanReq{RetryPerPort: &zero},
			portscan.Config{Concurrency: 500, PerHostConcurrency: 100, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
		{"positive timeout below minimum", portscanReq{TimeoutMs: 1, RetryTimeoutMs: 99},
			portscan.Config{Concurrency: 500, PerHostConcurrency: 100, Timeout: 100 * time.Millisecond, RetryTimeout: 100 * time.Millisecond, RetryPerPort: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.Targets = []string{"127.0.0.1"}
			_, got, err := s.validatePortscanRequest(&tc.req)
			if err != nil {
				t.Fatal(err)
			}
			got.Normalize()
			want := tc.want
			if got.Concurrency != want.Concurrency || got.PerHostConcurrency != want.PerHostConcurrency ||
				got.Timeout != want.Timeout || got.RetryTimeout != want.RetryTimeout || got.RetryPerPort != want.RetryPerPort {
				t.Fatalf("unexpected request config: %+v; want %+v", got, want)
			}
		})
	}
}

func TestPortscanAsyncDeadline(t *testing.T) {
	s := &server{}
	for _, tc := range []struct {
		name    string
		seconds int
		want    time.Duration
	}{
		{"omitted", 0, time.Hour},
		{"negative", -1, time.Hour},
		{"short explicit", 30, 30 * time.Second},
		{"long explicit", 5400, 90 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now()
			ctx, cancel := s.asyncPortscanContext(tc.seconds)
			defer cancel()
			deadline, ok := ctx.Deadline()
			if !ok || deadline.Before(before.Add(tc.want)) || deadline.After(time.Now().Add(tc.want)) {
				t.Fatalf("deadline = %v, want %v from now", deadline, tc.want)
			}
			cancel()
			if ctx.Err() != context.Canceled {
				t.Fatalf("after cancellation: %v", ctx.Err())
			}
		})
	}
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

type slowPortscanStatusWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	release chan struct{}
}

func (w *slowPortscanStatusWriter) Write(p []byte) (int, error) {
	close(w.writing)
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func TestPortscanStatusWriteDoesNotBlockProgress(t *testing.T) {
	job := &portscanJob{ID: "scan", Status: "running", IncludeNonOpen: true}
	s := &server{portscanJobs: map[string]*portscanJob{job.ID: job}}
	job.update(portscan.ProgressEvent{Done: 1, Total: 2, Result: &portscan.Result{Port: 80}})
	writer := &slowPortscanStatusWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(writer.release) })
	defer release()
	poll := func(w http.ResponseWriter) {
		s.handleActivePortscanStatus(w, httptest.NewRequest(http.MethodGet, "/api/active/portscan/status?id=scan", nil))
	}
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		poll(writer)
	}()
	select {
	case <-writer.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("first status poll did not reach the response writer")
	}

	updated := make(chan struct{})
	go func() {
		job.update(portscan.ProgressEvent{Done: 2, Total: 2, Result: &portscan.Result{Port: 443}})
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(3 * time.Second):
		t.Fatal("a slow status response held the job lock")
	}
	second := httptest.NewRecorder()
	poll(second)
	release()
	select {
	case <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("first status poll did not finish")
	}
	check := func(rec *httptest.ResponseRecorder, done int) {
		t.Helper()
		var response struct {
			Progress portscan.ProgressEvent
			Results  []*portscan.Result
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Progress.Done != done || len(response.Results) != done {
			t.Fatalf("expected progress and result count %d; got %s (err %v)", done, rec.Body.String(), err)
		}
	}
	check(writer.ResponseRecorder, 1)
	check(second, 2)
}

func TestPortscanPaginationOrderSurvivesCompletion(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	targets := []string{"http://127.0.0.1/z", "http://127.0.0.1/a"}
	scanner := portscan.New(portscan.Config{
		Ports: []int{listener.Addr().(*net.TCPAddr).Port}, SkipResolve: true,
		Concurrency: 1, GrabBanner: true, BannerTimeout: 5 * time.Second,
	})
	job := &portscanJob{ID: "scan", Status: "running"}
	s := &server{portscanJobs: map[string]*portscanJob{job.ID: job}}
	go job.run(ctx, scanner, targets, nil)
	first, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	poll := func(offset int) (string, []*portscan.Result) {
		t.Helper()
		rec := httptest.NewRecorder()
		path := fmt.Sprintf("/api/active/portscan/status?id=scan&offset=%d&limit=1", offset)
		s.handleActivePortscanStatus(rec, httptest.NewRequest(http.MethodGet, path, nil))
		var response struct {
			Status  string
			Results []*portscan.Result
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response.Status, response.Results
	}
	for {
		status, results := poll(0)
		if len(results) != 0 {
			if status != "running" || results[0].Target != targets[0] {
				t.Fatalf("unexpected running page: %s %+v", status, results[0])
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("first result never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = second.Close()
	waitPortscanDone(t, s, job.ID)
	if status, results := poll(1); status != "done" || len(results) != 1 || results[0].Target != targets[1] {
		t.Fatalf("completion changed the live result order: %s %+v", status, results)
	}
}

func TestPortscanSlowCheckpointDoesNotBlockProgress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	writing, releaseWrite := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseWrite) })
	defer release()
	go func() {
		for n := 0; ; n++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if n == 64 {
				select {
				case <-writing:
				case <-ctx.Done():
				}
			}
			_ = conn.Close()
		}
	}()

	targets := make([]string, 193)
	for i := range targets {
		targets[i] = fmt.Sprintf("http://127.0.0.1/%d", i)
	}
	scanner := portscan.New(portscan.Config{
		Ports: []int{listener.Addr().(*net.TCPAddr).Port}, SkipResolve: true,
		Concurrency: 1, GrabBanner: true, BannerTimeout: 4 * time.Second,
	})
	job := &portscanJob{ID: "scan", Status: "running"}
	s := &server{portscanJobs: map[string]*portscanJob{job.ID: job}}
	var statuses []string
	var final standalonePortscanCheckpoint
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		job.run(ctx, scanner, targets, func(snapshot standalonePortscanCheckpoint, status, _ string) {
			statuses = append(statuses, status)
			if len(statuses) == 1 {
				close(writing)
				<-releaseWrite
			}
			final = snapshot
		})
	}()
	select {
	case <-writing:
	case <-ctx.Done():
		t.Fatal("checkpoint writer did not start")
	}

	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		rec := httptest.NewRecorder()
		s.handleActivePortscanStatus(rec, httptest.NewRequest(http.MethodGet, "/api/active/portscan/status?id=scan", nil))
		var response struct {
			Status   string
			Progress portscan.ProgressEvent
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Status != "running" {
			t.Fatalf("published terminal status before checkpoint flush: %q", response.Status)
		}
		if response.Progress.Done == len(targets) {
			break
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("progress stalled while checkpoint persistence was blocked")
		}
	}
	release()
	select {
	case <-runDone:
	case <-time.After(3 * time.Second):
		t.Fatal("checkpoint writer did not flush")
	}
	if fmt.Sprint(statuses) != "[running running done]" || len(final.Results) != len(targets) {
		t.Fatalf("expected coalesced progress followed by complete checkpoint: statuses=%v results=%d", statuses, len(final.Results))
	}
	waitPortscanDone(t, s, job.ID)
}
