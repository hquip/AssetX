package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

func TestCompletedPagesReleaseLargeResponseBuffers(t *testing.T) {
	filler := strings.Repeat(" ", 2<<20)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "/*", filler, "*/\nfetch('/api/actual');")
	}))
	defer site.Close()
	var seeds []string
	for i := 0; i < 16; i++ {
		seeds = append(seeds, fmt.Sprintf("%s/app%d.js", site.URL, i))
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result := Crawl(context.Background(), Config{Seeds: seeds, Concurrency: 2, SameHostOnly: true})
	runtime.GC()
	runtime.ReadMemStats(&after)
	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("retained_heap_mib=%d pages=%d endpoints=%d", delta>>20, len(result.Pages), len(result.Endpoints))
	if len(result.Pages) != 16 || len(result.Endpoints) == 0 {
		t.Fatal("fixture did not retain page findings")
	}
	if delta > 16<<20 {
		t.Fatal("small findings retain entire response buffers")
	}
	runtime.KeepAlive(result)
}
