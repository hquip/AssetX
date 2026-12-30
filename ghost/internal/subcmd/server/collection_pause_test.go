package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPausedCollectionBlocksJobEntryPointsButKeepsBrowsing(t *testing.T) {
	s := &server{collectionPaused: true}
	blocked := []struct{ method, path string }{
		{"GET", "/api/search?target=example.test"}, {"POST", "/api/run"}, {"POST", "/api/mobile/run"},
		{"POST", "/api/js-intel/run"}, {"POST", "/api/js-intel/retry"}, {"POST", "/api/active/httpx"},
		{"GET", "/api/active/subbrute"}, {"POST", "/api/import_smart"}, {"POST", "/api/retry_stage"},
	}
	calls := 0
	handler := s.withCollectionPause(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	for _, r := range blocked {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(r.method, r.path, nil))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "collection_paused") {
			t.Fatalf("collection entry allowed: %s %s", r.method, r.path)
		}
	}
	if calls != 0 {
		t.Fatal("collector handler executed")
	}
	for _, r := range []struct{ method, path string }{{"GET", "/"}, {"GET", "/api/projects"}, {"GET", "/api/sessions"}, {"GET", "/api/config"}, {"POST", "/api/config"}, {"POST", "/api/sessions/load"}, {"GET", "/api/active/portscan/status"}} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(r.method, r.path, nil))
		if w.Code != 204 {
			t.Fatalf("local operation blocked: %s", r.path)
		}
	}
	s.collectionPaused = false
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/api/run", nil))
	if w.Code != 204 {
		t.Fatal("normal collection changed")
	}
}

func TestPausedDashboardHealthAndBackgroundWorkers(t *testing.T) {
	s := &server{collectionPaused: true, dbReady: true}
	s.recoverTaskCheckpoints()
	s.recoverJSIntelJobs()
	s.startAssetXOutboxWorker()
	cancel := s.startReconWatchWorker()
	cancel()
	s.dispatchDueReconWatches(time.Now())
	if s.assetXOutbox != nil || len(s.jsJobs) != 0 {
		t.Fatal("paused startup created a worker")
	}
	w := httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest("GET", "/api/health", nil))
	var health map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["collection_paused"] != true {
		t.Fatal("pause state missing")
	}
	w = httptest.NewRecorder()
	s.handleDashboard(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `id="collectionPausedBanner"`) || !strings.Contains(w.Body.String(), "资产侦察中心") {
		t.Fatal("paused dashboard unavailable")
	}
}
