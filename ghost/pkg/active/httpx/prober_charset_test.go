package httpx

import "testing"

// 用 zizhanghao.taobao.com / nike.world.tmall.com 抓到的真实字节验证 extractTitle。
// 生产库里这些站的 title 存成了乱码（U+FFFD），这里复现它们的原始响应看 extractTitle
// 到底能不能解出中文。
func TestExtractTitleRealGBK(t *testing.T) {
	// GBK 编码「淘宝网 - 子账号」：cc d4 b1 a6 cd f8 20 2d 20 d7 d3 d5 cb ba c5
	inner := []byte{0xcc, 0xd4, 0xb1, 0xa6, 0xcd, 0xf8, 0x20, 0x2d, 0x20, 0xd7, 0xd3, 0xd5, 0xcb, 0xba, 0xc5}
	want := "淘宝网 - 子账号"

	// 淘宝真实响应：head 里带 <meta http-equiv charset=GBK>，标准前 1KB 内。
	withMeta := []byte(`<html><head><meta http-equiv="Content-Type" content="text/html; charset=GBK" /><title>`)
	withMeta = append(withMeta, inner...)
	withMeta = append(withMeta, []byte(`</title></head></html>`)...)

	// 只有裸 title、body 里无任何 charset 声明（考验 GB18030 fallback）。
	bare := []byte(`<html><head><title>`)
	bare = append(bare, inner...)
	bare = append(bare, []byte(`</title></head></html>`)...)

	cases := []struct {
		name        string
		body        []byte
		contentType string
	}{
		{"响应头声明GBK+meta", withMeta, "text/html;charset=GBK"},
		{"响应头声明GBK,body无meta", bare, "text/html;charset=GBK"},
		{"响应头无charset,body有meta", withMeta, "text/html"},
		{"响应头无charset,body也无(靠fallback)", bare, "text/html"},
		{"contentType全空,body有meta", withMeta, ""},
		{"contentType全空,body也无(靠fallback)", bare, ""},
	}
	for _, c := range cases {
		got := extractTitle(c.body, c.contentType)
		if got != want {
			t.Errorf("[%s] want %q, got %q", c.name, want, got)
		} else {
			t.Logf("[%s] OK: %q", c.name, got)
		}
	}
}
