package icplishi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// 取自真实 icplishi.com 京ICP备10046444号 页面结构（精简）：
//   - 两张表：表1 备案类型/主体；表2 子备案号(rowspan) | 备案域名 | 更新时间
//   - 首个子备案号 rowspan 跨多域名，只有分组首行带子备案号单元格
//   - <a class="delete"> 为已注销备案域名
const sampleHTML = `<!DOCTYPE html><html><body>
<div class="box"><div class="c-bd"><table><tbody>
<tr><td class="th">备案类型</td><td><span>企业</span></td></tr>
<tr><td class="th">备案主体</td><td><span><a href="/company/小米科技有限责任公司/">小米科技有限责任公司</a></span></td></tr>
</tbody></table></div></div>
<div class="box"><div class="c-hd">京ICP备10046444号 子备案号</div><div class="c-bd"><div class="table-inner">
<table><thead><tr><th>子备案号</th><th>备案域名</th><th>更新时间</th></tr></thead><tbody>
<tr>
  <td rowspan="3"><a href="/京ICP备10046444号-1/">京ICP备10046444号-1</a></td>
  <td><a href="/xiaomi.com/">xiaomi.com</a></td>
  <td><span>2026-08-10</span></td>
</tr>
<tr>
  <td><a href="/peijian.com/">peijian.com</a></td>
  <td><span>2026-08-10</span></td>
</tr>
<tr>
  <td><a class="delete" href="/shunwei.cn/">shunwei.cn</a></td>
  <td><span>2026-08-09</span></td>
</tr>
<tr>
  <td rowspan="1"><a href="/京ICP备10046444号-2/">京ICP备10046444号-2</a></td>
  <td><a href="/www.mi-img3.com/">www.mi-img3.com</a></td>
  <td><span>2026-08-10</span></td>
</tr>
</tbody></table>
</div></div></div>
</body></html>`

func findByDomain(assets []assetLike, domain string) *assetLike {
	for i := range assets {
		if assets[i].domain == domain {
			return &assets[i]
		}
	}
	return nil
}

type assetLike struct {
	domain     string
	icp        string
	org        string
	updateTime string
	tags       []string
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

func TestParseICPLishi(t *testing.T) {
	assets, err := parseICPLishi(sampleHTML, "京ICP备10046444号", 0)
	if err != nil {
		t.Fatalf("parseICPLishi err: %v", err)
	}
	if len(assets) != 4 {
		t.Fatalf("应解析出 4 个备案域名，实际 %d", len(assets))
	}

	// 转成便于断言的轻结构
	got := make([]assetLike, 0, len(assets))
	for _, a := range assets {
		got = append(got, assetLike{
			domain:     a.Domain,
			icp:        a.ICP,
			org:        a.Org,
			updateTime: a.UpdateTime,
			tags:       a.Tags,
		})
	}

	// 1) rowspan 分组：前三个域名都归属 -1 子备案号
	for _, d := range []string{"xiaomi.com", "peijian.com", "shunwei.cn"} {
		a := findByDomain(got, d)
		if a == nil {
			t.Fatalf("缺少域名 %s", d)
		}
		if a.icp != "京ICP备10046444号-1" {
			t.Errorf("%s 子备案号应为 -1，得 %q", d, a.icp)
		}
		if a.org != "小米科技有限责任公司" {
			t.Errorf("%s 备案主体应为小米科技，得 %q", d, a.org)
		}
		if !hasTag(a.tags, "备案号:京ICP备10046444号") {
			t.Errorf("%s 应带主备案号 tag，得 %v", d, a.tags)
		}
	}

	// 2) 已注销标记
	del := findByDomain(got, "shunwei.cn")
	if !hasTag(del.tags, "已注销") {
		t.Errorf("shunwei.cn 应带 已注销 tag，得 %v", del.tags)
	}
	if live := findByDomain(got, "xiaomi.com"); hasTag(live.tags, "已注销") {
		t.Errorf("xiaomi.com 未注销，不应带 已注销 tag")
	}

	// 3) www 前缀被剥离，归属第二个子备案号
	mi := findByDomain(got, "mi-img3.com")
	if mi == nil {
		t.Fatalf("www.mi-img3.com 应被剥前缀为 mi-img3.com")
	}
	if mi.icp != "京ICP备10046444号-2" {
		t.Errorf("mi-img3.com 子备案号应为 -2，得 %q", mi.icp)
	}
}

func TestParseICPLishiMaxAssets(t *testing.T) {
	assets, err := parseICPLishi(sampleHTML, "x", 2)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(assets) != 2 {
		t.Errorf("maxAssets=2 应截断到 2 条，得 %d", len(assets))
	}
}

func TestParseICPLishiNoTable(t *testing.T) {
	assets, err := parseICPLishi(`<html><body><p>未查询到备案信息</p></body></html>`, "x", 0)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(assets) != 0 {
		t.Errorf("无子备案号表应返回空，得 %d", len(assets))
	}
}

func TestICPHelpers(t *testing.T) {
	if !isICPNumber("京ICP备10046444号-1") {
		t.Error("应识别为备案号")
	}
	if isICPNumber("xiaomi.com") {
		t.Error("域名不应被判为备案号")
	}
	if !isDomainText("xiaomi.com") {
		t.Error("xiaomi.com 应识别为域名")
	}
	if isDomainText("小米科技有限责任公司") {
		t.Error("中文公司名不应识别为域名")
	}
	if got := rootICP("京ICP备10046444号-3"); got != "京ICP备10046444号" {
		t.Errorf("rootICP 应剥出主备案号，得 %q", got)
	}
	if got := rootICP("京ICP备10046444号"); got != "京ICP备10046444号" {
		t.Errorf("无 -N 后缀应原样返回，得 %q", got)
	}
}

func TestSearchRejectsLoopbackRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://127.0.0.1/")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	s := newICPLishi(srv.URL + "/%s/")
	_, err := s.Search(context.Background(), "沪ICP备16019780号")
	if err == nil || !strings.Contains(err.Error(), "redirect to http://127.0.0.1/") {
		t.Fatalf("expected explicit upstream redirect error, got %v", err)
	}
}

func TestSearchRetriesEOF(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("test server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		_, _ = fmt.Fprint(w, sampleHTML)
	}))
	defer srv.Close()

	s := newICPLishi(srv.URL + "/%s/")
	assets, err := s.Search(context.Background(), "京ICP备10046444号")
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", calls.Load())
	}
	if len(assets) != 4 {
		t.Fatalf("expected parsed assets after retry, got %d", len(assets))
	}
}
