package netx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProxyFuncIsTaskScopedAndHonorsNoProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer proxy.Close()

	ctx := WithConfig(context.Background(), Config{
		Proxy:   proxy.URL,
		NoProxy: "internal.example",
	})

	directReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://internal.example/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ProxyFunc(directReq); err != nil || got != nil {
		t.Fatalf("no_proxy request routed through proxy: url=%v err=%v", got, err)
	}

	proxiedReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://external.example/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ProxyFunc(proxiedReq)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.String() != proxy.URL {
		t.Fatalf("task proxy not selected: got=%v want=%s", got, proxy.URL)
	}
}

func TestProxyFuncDoesNotReadEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	req := httptest.NewRequest(http.MethodGet, "http://external.example/path", nil)
	got, err := ProxyFunc(req)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("process environment unexpectedly selected proxy %v", got)
	}
}
