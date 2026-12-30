package server

import (
	"net/http"
	"runtime"
	"runtime/pprof"
)

func (s *server) handleRuntimeMemory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	writeJSON(w, 200, map[string]any{"heap_alloc": memory.HeapAlloc, "heap_inuse": memory.HeapInuse, "heap_objects": memory.HeapObjects, "heap_sys": memory.HeapSys, "sys": memory.Sys, "next_gc": memory.NextGC, "num_gc": memory.NumGC, "goroutines": runtime.NumGoroutine()})
}

func (s *server) handleRuntimeHeap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	runtime.GC()
	w.Header().Set("Content-Type", "application/octet-stream")
	if err := pprof.WriteHeapProfile(w); err != nil {
		return
	}
}
