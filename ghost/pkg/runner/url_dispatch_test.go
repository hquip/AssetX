package runner

import (
	"context"
	"sync"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// recSource 记录最后一次 Search 收到的 target，并按 accepts 声明类型。
type recSource struct {
	name    string
	accepts []string
	results []*models.Asset
	mu      sync.Mutex
	gotTgt  string
	called  bool
}

func (s *recSource) Name() string                   { return s.name }
func (s *recSource) Accepts() []string              { return s.accepts }
func (s *recSource) NeedsKey() bool                 { return false }
func (s *recSource) SetKey(string)                  {}
func (s *recSource) SetConfig(map[string]any) error { return nil }
func (s *recSource) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	s.mu.Lock()
	s.gotTgt = target
	s.called = true
	s.mu.Unlock()
	return s.results, nil
}

func (s *recSource) snapshot() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.called, s.gotTgt
}

func TestURLDispatch(t *testing.T) {
	dom := &recSource{name: "dom", accepts: []string{"domain"}}
	urlS := &recSource{name: "urls", accepts: []string{"url"}}
	both := &recSource{name: "both", accepts: []string{"url", "domain"}}
	ipS := &recSource{name: "ips", accepts: []string{"ip"}}

	srcs := map[string]source.Source{"dom": dom, "urls": urlS, "both": both, "ips": ipS}
	r := NewRunner(&Config{
		EnabledSources: []string{"dom", "urls", "both", "ips"},
		MaxConcurrency: 4,
	}, srcs)

	if _, err := r.Run(context.Background(), "https://app.example.com:8443/login?x=1"); err != nil {
		t.Fatalf("run: %v", err)
	}

	// 域名源：URL 目标也应被调用，且收到的是主机名(去端口/路径)。
	if called, got := dom.snapshot(); !called || got != "app.example.com" {
		t.Errorf("domain source: called=%v got=%q want app.example.com", called, got)
	}
	// url 源：收到完整 URL。
	if called, got := urlS.snapshot(); !called || got != "https://app.example.com:8443/login?x=1" {
		t.Errorf("url source: called=%v got=%q want full URL", called, got)
	}
	// 同时支持 url+domain 的源：优先给完整 URL。
	if called, got := both.snapshot(); !called || got != "https://app.example.com:8443/login?x=1" {
		t.Errorf("both source: called=%v got=%q want full URL", called, got)
	}
	// host 不是 IP，ip 源不应被调用。
	if called, _ := ipS.snapshot(); called {
		t.Errorf("ip source should not run for domain-host URL")
	}
}

func TestURLDispatchIPHost(t *testing.T) {
	dom := &recSource{name: "dom", accepts: []string{"domain"}}
	ipS := &recSource{name: "ips", accepts: []string{"ip"}}
	srcs := map[string]source.Source{"dom": dom, "ips": ipS}
	r := NewRunner(&Config{EnabledSources: []string{"dom", "ips"}, MaxConcurrency: 2}, srcs)

	if _, err := r.Run(context.Background(), "http://1.2.3.4:8080/x"); err != nil {
		t.Fatalf("run: %v", err)
	}
	// ip 源收到裸 IP。
	if called, got := ipS.snapshot(); !called || got != "1.2.3.4" {
		t.Errorf("ip source: called=%v got=%q want 1.2.3.4", called, got)
	}
	// 域名源不应跑(host 是 IP 不是域名)。
	if called, _ := dom.snapshot(); called {
		t.Errorf("domain source should not run for IP-host URL")
	}
}

func TestNonURLTargetUnchanged(t *testing.T) {
	dom := &recSource{name: "dom", accepts: []string{"domain"}}
	r := NewRunner(&Config{EnabledSources: []string{"dom"}, MaxConcurrency: 1}, map[string]source.Source{"dom": dom})
	if _, err := r.Run(context.Background(), "example.com"); err != nil {
		t.Fatalf("run: %v", err)
	}
	if called, got := dom.snapshot(); !called || got != "example.com" {
		t.Errorf("domain source: called=%v got=%q want example.com (unchanged)", called, got)
	}
}

// 域名类源：大小写与尾部根点统一归一化，各源不必各自处理。
func TestDomainTargetNormalized(t *testing.T) {
	dom := &recSource{name: "dom", accepts: []string{"domain"}}
	r := NewRunner(&Config{EnabledSources: []string{"dom"}, MaxConcurrency: 1}, map[string]source.Source{"dom": dom})
	if _, err := r.Run(context.Background(), "WWW.Example.COM."); err != nil {
		t.Fatalf("run: %v", err)
	}
	if called, got := dom.snapshot(); !called || got != "www.example.com" {
		t.Errorf("domain source: got=%q want www.example.com (lowercased, trailing dot stripped)", got)
	}
}

// 公司名/关键字目标不归一化（大小写可能有意义）。
func TestKeywordTargetNotLowercased(t *testing.T) {
	kw := &recSource{name: "kw", accepts: []string{"keyword"}}
	r := NewRunner(&Config{EnabledSources: []string{"kw"}, MaxConcurrency: 1}, map[string]source.Source{"kw": kw})
	if _, err := r.Run(context.Background(), "Acme Inc"); err != nil {
		t.Fatalf("run: %v", err)
	}
	if called, got := kw.snapshot(); !called || got != "Acme Inc" {
		t.Errorf("keyword source: got=%q want unchanged 'Acme Inc'", got)
	}
}

func TestRunNormalizesURLAssetIdentity(t *testing.T) {
	src := &recSource{
		name:    "url_records",
		accepts: []string{"domain"},
		results: []*models.Asset{{
			URL:    "https://API.Example.COM:8443/login?next=1",
			Source: "url_records",
		}},
	}
	r := NewRunner(&Config{EnabledSources: []string{"url_records"}, MaxConcurrency: 1}, map[string]source.Source{
		"url_records": src,
	})
	assets, err := r.Run(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(assets))
	}
	a := assets[0]
	if a.Host != "api.example.com" || a.Protocol != "https" || a.Port != 8443 {
		t.Fatalf("URL identity not normalized: host=%q protocol=%q port=%d", a.Host, a.Protocol, a.Port)
	}
}
