package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// Explicit opt-in operational check. It only SELECTs existing checkpoints;
// it does not initialize schemas, enqueue work, contact targets or persist data.
func TestRuntimeResumeAuditFromEnv(t *testing.T) {
	database := os.Getenv("GHOST_AUDIT_DB")
	if database == "" {
		t.Skip("production checkpoint audit not requested")
	}
	project, err := strconv.Atoi(os.Getenv("GHOST_AUDIT_PROJECT"))
	if err != nil {
		t.Fatal(err)
	}
	run, err := strconv.Atoi(os.Getenv("GHOST_AUDIT_RUN"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(database) != "sessions.db" || filepath.Base(filepath.Dir(database)) != "data" {
		t.Fatal("unexpected audit database path")
	}
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(filepath.Dir(filepath.Dir(database))); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(previous)
	start := time.Now()
	var navigation *bool
	if os.Getenv("GHOST_AUDIT_RESOURCE_ONLY") == "1" {
		follow := false
		navigation = &follow
	}
	resume, err := loadJSIntelResumeWithNavigation(project, run, navigation)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	stopped := 0
	references := 0
	for _, p := range resume.Pages {
		if p.CrawlStopReason != "" {
			stopped++
		}
		references += len(p.References)
	}
	t.Logf("pages=%d expansion_stopped=%d references=%d heap_mib=%d seconds=%.2f", len(resume.Pages), stopped, references, memory.HeapAlloc>>20, time.Since(start).Seconds())
	if navigation != nil && !*navigation {
		payload, err := json.Marshal(resume)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("serialized_resume_mib=%d", len(payload)>>20)
		runtime.KeepAlive(payload)
	}
	if memory.HeapAlloc > 2*1024*1024*1024 {
		t.Fatal("resume still retains more than 2GiB")
	}
	runtime.KeepAlive(resume)
}
