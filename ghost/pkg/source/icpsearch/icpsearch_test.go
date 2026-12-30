package icpsearch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const searchFixture = `
<html><body><ul>
  <li class="res-list">
    <h3><a data-mdurl="https://www.qcc.com/cassets/example.html">企业备案</a></h3>
    <span class="res-list-summary">www.dewu.comdewu.com <em>沪</em> ICP备16019780号-9 备案域名</span>
    <cite>www.qcc.com</cite>
  </li>
  <li class="res-list">
    <h3><a data-mdurl="https://www.ddooo.com/app/1">软件下载</a></h3>
    <span class="res-desc">应用备案：沪ICP备16019780号-153A</span>
  </li>
  <li class="res-list">
    <h3><a data-mdurl="https://example.org/">其它备案</a></h3>
    <span class="res-list-summary">other.example 沪ICP备99999999号</span>
  </li>
</ul></body></html>`

func TestParseSearchResults(t *testing.T) {
	assets, err := parseSearchResults(searchFixture, "沪ICP备16019780号", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("expected one embedded domain, got %d: %#v", len(assets), assets)
	}
	if assets[0].Domain != "dewu.com" {
		t.Fatalf("unexpected domain %q", assets[0].Domain)
	}
	if assets[0].ICP != "沪ICP备16019780号" {
		t.Fatalf("unexpected ICP %q", assets[0].ICP)
	}
}

func TestParseSearchResultsMaxAssets(t *testing.T) {
	html := `<li class="res-list"><h3><a data-mdurl="https://qcc.com/x">x</a></h3>` +
		`<span class="res-list-summary">a-one.com a-two.cn 沪ICP备16019780号</span></li>`
	assets, err := parseSearchResults(html, "沪ICP备16019780号", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("maxAssets not enforced: %d", len(assets))
	}
}

func TestSearchRetriesServerError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "temporary", http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprint(w, searchFixture)
	}))
	defer srv.Close()

	s := newICPSearch(srv.URL + "?q=%s")
	assets, err := s.Search(context.Background(), "沪ICP备16019780号")
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", calls.Load())
	}
	if len(assets) != 1 || assets[0].Domain != "dewu.com" {
		t.Fatalf("unexpected assets: %#v", assets)
	}
}
