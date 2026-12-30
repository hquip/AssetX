package core

import "testing"

func TestRootDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"www.example.com", "example.com"},
		{"sub.example.co.uk", "example.co.uk"},
		{"example.com:443", "example.com"},
		// 回归：之前用首个冒号切端口会把 scheme 当端口，误切成 "https"。
		{"https://www.example.com", "example.com"},
		{"http://www.example.com:8080/login", "example.com"},
		{"ftp://a.b.example.com/x?y=1", "example.com"},
		{"WWW.Example.COM", "example.com"},
		{"", ""},
		{"localhost", "localhost"},
	}
	for _, c := range cases {
		if got := RootDomain(c.in); got != c.want {
			t.Errorf("RootDomain(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeRootDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"tiktok.com", "tiktok.com"},
		{"src.tiktok.com", "src.tiktok.com"}, // 子域保留，不强制 eTLD+1
		{"HTTPS://TikTok.com/path", "tiktok.com"},
		{"tiktok.com:8443", "tiktok.com"},
		// 邮箱 → 取 @ 后域名
		{"57@tiktok.com", "tiktok.com"},
		{"security@sub.douyin.com", "sub.douyin.com"},
		// 非法 → 空（拒绝入库）
		{"foo@bar", ""},
		{"justaword", ""},
		{"", ""},
		{"a b.com", ""}, // 含空格
	}
	for _, c := range cases {
		if got := SanitizeRootDomain(c.in); got != c.want {
			t.Errorf("SanitizeRootDomain(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeHostname(t *testing.T) {
	cases := []struct{ in, want string }{
		{"*.example.com", "example.com"},            // 剥通配符
		{"WWW.Example.COM", "www.example.com"},      // 小写
		{"  api.example.com.  ", "api.example.com"}, // 去空白+尾点
		{"example.com", "example.com"},
		{"*.foo.example.com", "foo.example.com"},
		{"", ""},
		{"*.", ""},
		{"admin@example.com", ""}, // 邮箱判无效
		{"some text", ""},         // 含空格判无效
	}
	for _, c := range cases {
		if got := NormalizeHostname(c.in); got != c.want {
			t.Errorf("NormalizeHostname(%q)=%q want %q", c.in, got, c.want)
		}
	}
}
