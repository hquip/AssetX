package webmeta

import "testing"

// 复现淘宝/天猫这类声明 charset=GBK 的页面：修复前 webmeta 直接把 GBK 字节丢给
// goquery，title 变成 U+FFFD 乱码；修复后应还原成正确中文。字节取自
// zizhanghao.taobao.com 抓到的真实 <title>（GBK「淘宝网 - 子账号」）。
func TestDecodeHTMLBodyGBKTitle(t *testing.T) {
	inner := []byte{0xcc, 0xd4, 0xb1, 0xa6, 0xcd, 0xf8, 0x20, 0x2d, 0x20, 0xd7, 0xd3, 0xd5, 0xcb, 0xba, 0xc5}
	build := func(withMeta bool) []byte {
		var b []byte
		b = append(b, []byte(`<html><head>`)...)
		if withMeta {
			b = append(b, []byte(`<meta http-equiv="Content-Type" content="text/html; charset=GBK" />`)...)
		}
		b = append(b, []byte(`<title>`)...)
		b = append(b, inner...)
		b = append(b, []byte(`</title></head><body>hi</body></html>`)...)
		return b
	}
	want := "淘宝网 - 子账号"

	cases := []struct {
		name        string
		body        []byte
		contentType string
	}{
		{"响应头GBK+meta", build(true), "text/html;charset=GBK"},
		{"响应头GBK无meta", build(false), "text/html;charset=GBK"},
		{"无charset靠meta", build(true), "text/html"},
		{"无声明靠GB18030兜底", build(false), "text/html"},
	}
	for _, c := range cases {
		decoded := decodeHTMLBody(c.body, c.contentType)
		r := &Report{}
		applyHTMLMeta(r, string(decoded))
		if r.Title != want {
			t.Errorf("[%s] title want %q, got %q", c.name, want, r.Title)
		} else {
			t.Logf("[%s] OK: %q", c.name, r.Title)
		}
	}
}

// UTF-8 页面必须零副作用：解码不能改变已经合法的 UTF-8 内容。
func TestDecodeHTMLBodyUTF8Untouched(t *testing.T) {
	body := []byte(`<html><head><meta charset="utf-8"><title>控制台 - 阿里云</title></head></html>`)
	decoded := decodeHTMLBody(body, "text/html;charset=UTF-8")
	r := &Report{}
	applyHTMLMeta(r, string(decoded))
	if r.Title != "控制台 - 阿里云" {
		t.Errorf("UTF-8 title corrupted: got %q", r.Title)
	}
}
