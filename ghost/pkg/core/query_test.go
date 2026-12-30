package core

import "testing"

// TestTranslateToNativeNoCascade 回归：逐字段顺序替换会让产物被后续轮次再次命中
// （hunter: host="x" 误成 web.web.title="x"）。单趟替换后结果应确定且正确。
func TestTranslateToNativeNoCascade(t *testing.T) {
	cases := []struct {
		dsl, engine, want string
	}{
		{`host="x"`, "hunter", `web.title="x"`},
		{`server="y"`, "hunter", `web.server="y"`},
		{`body="z"`, "hunter", `web.body="z"`},
		{`favicon="f"`, "hunter", `web.icon="f"`},
		{`server="s"`, "quake", `service.http.server="s"`},
		{`host="h"`, "quake", `hostname="h"`},
		{`favicon="f"`, "shodan", `http.favicon.hash="f"`},
		{`domain="d"`, "fofa", `domain="d"`}, // 字段名一致 → 原样
		{`product="p"`, "fofa", `app="p"`},   // product→app
		{`domain="d" && ip="1.1.1.1"`, "quake", `domain="d" && ip="1.1.1.1"`},
	}
	for _, c := range cases {
		// 跑多次确认与 map 遍历顺序无关（确定性）。
		for i := 0; i < 100; i++ {
			got, err := TranslateToNative(c.dsl, c.engine)
			if err != nil {
				t.Fatalf("TranslateToNative(%q,%q) err: %v", c.dsl, c.engine, err)
			}
			if got != c.want {
				t.Fatalf("TranslateToNative(%q,%q)=%q want %q", c.dsl, c.engine, got, c.want)
			}
		}
	}
}

func TestTranslateToNativeUnsupported(t *testing.T) {
	if _, err := TranslateToNative(`domain="x"`, "nope"); err == nil {
		t.Fatal("expected error for unsupported engine")
	}
	if _, err := TranslateToNative(`domain="x"`, ""); err == nil {
		t.Fatal("expected error for empty engine")
	}
}

// TestParseNativeReverse 反解析需能整体命中带点的原生字段名。
func TestParseNativeReverse(t *testing.T) {
	cases := []struct {
		native, engine, want string
	}{
		{`web.server="s"`, "hunter", `server="s"`},
		{`service.http.server="s"`, "quake", `server="s"`},
		{`http.favicon.hash="f"`, "shodan", `favicon="f"`},
		{`domain="d"`, "fofa", `domain="d"`},
	}
	for _, c := range cases {
		for i := 0; i < 50; i++ {
			got, err := ParseNative(c.native, c.engine)
			if err != nil {
				t.Fatalf("ParseNative(%q,%q) err: %v", c.native, c.engine, err)
			}
			if got != c.want {
				t.Fatalf("ParseNative(%q,%q)=%q want %q", c.native, c.engine, got, c.want)
			}
		}
	}
}

func TestBuildEngineQuery(t *testing.T) {
	cases := []struct {
		engine, target, want string
	}{
		// 裸域名 → 各引擎原生字段
		{"fofa", "example.com", `domain="example.com"`},
		{"hunter", "example.com", `domain="example.com"`},
		{"zoomeye", "example.com", `domain="example.com"`},
		{"zerozone", "example.com", `domain="example.com"`},
		{"quake", "example.com", `domain: "example.com"`},
		{"shodan", "example.com", `hostname:"example.com"`},
		// 裸 IP
		{"fofa", "1.2.3.4", `ip="1.2.3.4"`},
		{"quake", "1.2.3.4", `ip: "1.2.3.4"`},
		{"shodan", "1.2.3.4", `ip:1.2.3.4`}, // shodan ip: 不带引号
		// URL → 取 host（去端口/路径/querystring）
		{"fofa", "https://app.example.com:8443/login?x=1", `domain="app.example.com"`},
		{"fofa", "http://1.2.3.4/x", `ip="1.2.3.4"`},
		// 已是高级语法 → 原样透传
		{"fofa", `domain="example.com" && port="443"`, `domain="example.com" && port="443"`},
		{"quake", `app:"nginx"`, `app:"nginx"`},
		{"fofa", `app="weblogic"`, `app="weblogic"`},
		// 无法判定（公司名/关键字）→ 原样透传
		{"fofa", "中国移动", "中国移动"},
		{"fofa", "weblogic", "weblogic"}, // 无点，不是域名
		// 未知引擎 → 原样透传
		{"unknown", "example.com", "example.com"},
		// 空目标
		{"fofa", "", ""},
	}
	for _, c := range cases {
		got := BuildEngineQuery(c.engine, c.target)
		if got != c.want {
			t.Errorf("BuildEngineQuery(%q,%q)=%q want %q", c.engine, c.target, got, c.want)
		}
	}
}

// TestTranslateQuery 验证 FOFA 风格 DSL → 各引擎方言（字段名 + 分隔符 + 布尔全翻译）。
func TestTranslateQuery(t *testing.T) {
	cases := []struct {
		dsl, engine, want string
	}{
		// fofa：幂等（输入即 fofa 风格）
		{`title="x" && body="y"`, "fofa", `title="x" && body="y"`},
		{`title="x" || body="y"`, "fofa", `title="x" || body="y"`},
		// quake：= → :，&& → AND，|| → OR，字段名翻译（body→response）
		{`title="x" && body="y"`, "quake", `title:"x" AND response:"y"`},
		{`title="x" || cert="z"`, "quake", `title:"x" OR cert:"z"`},
		// hunter：字段名加前缀（title→web.title、body→web.body），运算符保持 =/&&/||
		{`title="x" && body="y"`, "hunter", `web.title="x" && web.body="y"`},
		{`title="渤海银行" || body="渤海银行"`, "hunter", `web.title="渤海银行" || web.body="渤海银行"`},
		// shodan：= → :，&& → 空格，body→html
		{`title="x" && body="y"`, "shodan", `title:"x" html:"y"`},
		// 括号 + 字段翻译（quake country→country_code）
		{`(title="a" || body="b") && country="CN"`, "quake", `(title:"a" OR response:"b") AND country_code:"CN"`},
		// 引号内空格原样保留
		{`title="hello world"`, "quake", `title:"hello world"`},
		// 未知引擎 → 原样
		{`title="x"`, "nope", `title="x"`},
	}
	for _, c := range cases {
		if got := TranslateQuery(c.dsl, c.engine); got != c.want {
			t.Errorf("TranslateQuery(%q,%q)=%q want %q", c.dsl, c.engine, got, c.want)
		}
	}
}

// TestTranslateQueryNeq 验证 != 跨平台：fofa/hunter 中缀 !=，quake 用 NOT 前缀，shodan 用 - 前缀。
func TestTranslateQueryNeq(t *testing.T) {
	cases := []struct{ dsl, engine, want string }{
		{`title="x" && body!="y"`, "fofa", `title="x" && body!="y"`},
		{`title="x" && body!="y"`, "hunter", `web.title="x" && web.body!="y"`},
		{`title="x" && body!="y"`, "quake", `title:"x" AND NOT response:"y"`},
		{`title="x" && body!="y"`, "shodan", `title:"x" -html:"y"`},
	}
	for _, c := range cases {
		if got := TranslateQuery(c.dsl, c.engine); got != c.want {
			t.Errorf("TranslateQuery(%q,%q)=%q want %q", c.dsl, c.engine, got, c.want)
		}
	}
}

// TestTranslateQueryMulti 验证 shodan 顶层 OR 拆成多条；括号内 OR 不拆；支持 OR 的引擎返回单条。
func TestTranslateQueryMulti(t *testing.T) {
	got := TranslateQueryMulti(`title="a" || body="b" || cert="c"`, "shodan")
	want := []string{`title:"a"`, `html:"b"`, `ssl:"c"`}
	if len(got) != len(want) {
		t.Fatalf("shodan multi len=%d want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("shodan multi[%d]=%q want %q", i, got[i], want[i])
		}
	}
	if got2 := TranslateQueryMulti(`(title="a" || body="b") && country="CN"`, "shodan"); len(got2) != 1 {
		t.Fatalf("括号内 OR 不应拆分，得到 %d 条: %v", len(got2), got2)
	}
	if got3 := TranslateQueryMulti(`title="a" || body="b"`, "fofa"); len(got3) != 1 || got3[0] != `title="a" || body="b"` {
		t.Errorf("fofa 支持 OR 应返回单条，得到 %v", got3)
	}
}
