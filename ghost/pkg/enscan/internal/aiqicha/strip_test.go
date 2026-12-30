package aiqicha

import "testing"

func TestStripHarmfulAQCCookies(t *testing.T) {
	in := "BAIDUID=x:FG=1; BDUSS=abc; STOKEN=def; BAIDUID_BFESS=y; ab_sr=z"
	got := stripHarmfulAQCCookies(in)
	if want := "BDUSS=abc; STOKEN=def; ab_sr=z"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if stripHarmfulAQCCookies("") != "" {
		t.Error("空串应返回空")
	}
	// 无 BAIDUID 时原样保留
	if s := "BDUSS=a; STOKEN=b"; stripHarmfulAQCCookies(s) != s {
		t.Errorf("无害 cookie 不应改动")
	}
}
