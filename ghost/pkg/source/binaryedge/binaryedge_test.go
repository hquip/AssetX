package binaryedge

import "testing"

// TestIsIP 锁死 isIP 的判定：域名不得被判为 IP。
// 曾用 strings.Contains(s,".") → 任何含点的域名都被判成 IP，
// 导致 Accepts() 声明支持 domain，域名却走 ip: 查询分支而恒空。
func TestIsIP(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"1.2.3.4", true},
		{"2001:db8::1", true},
		{"example.com", false},
		{"sub.example.com", false},
		{"foo", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isIP(c.in); got != c.want {
			t.Errorf("isIP(%q)=%v, 期望 %v", c.in, got, c.want)
		}
	}
}
