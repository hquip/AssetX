package login

import "testing"

func TestClassifyAQCResponse(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		location string
		want     aqcCheckStatus
	}{
		{"正常数据", 200, `{"status":0,"data":{"resultList":[{"pid":"1"}]}}`, "", aqcOK},
		{"图形验证码", 302, "", "https://wappass.baidu.com/static/captcha/tuxing_v2.html?ak=x", aqcCaptcha},
		{"302非验证码", 302, "", "https://www.aiqicha.com/login", aqcCookieDead},
		{"IP风控非法操作", 200, `{"status":-1,"msg":"非法操作"}`, "", aqcIPBlocked},
		{"未登录", 200, `{"status":0,"msg":"nologin"}`, "", aqcCookieDead},
		{"空查询isDidiwei", 200, `{"status":0,"data":{"isDidiwei":true},"ddw":2}`, "", aqcCookieDead},
		{"断连", 0, "", "", aqcDisconnect},
		{"未知", 500, "boom", "", aqcUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classifyAQCResponse(c.status, c.body, c.location); got != c.want {
				t.Errorf("classifyAQCResponse(%d,...) = %v, want %v", c.status, got, c.want)
			}
		})
	}
}

func TestAQCCheckAdvice(t *testing.T) {
	// 只有 aqcOK 判定为通过。
	if ok, _ := aqcCheckAdvice(aqcOK); !ok {
		t.Error("aqcOK 应判定为通过")
	}
	for _, st := range []aqcCheckStatus{aqcCaptcha, aqcIPBlocked, aqcCookieDead, aqcDisconnect, aqcUnknown} {
		if ok, msg := aqcCheckAdvice(st); ok || msg == "" {
			t.Errorf("状态 %v 应判定为不通过且有建议", st)
		}
	}
}

func TestStripBAIDUID(t *testing.T) {
	in := "BAIDUID=x:FG=1; BDUSS=abc; BAIDUID_BFESS=y; STOKEN=def"
	if got, want := stripBAIDUID(in), "BDUSS=abc; STOKEN=def"; got != want {
		t.Errorf("stripBAIDUID = %q, want %q", got, want)
	}
}
