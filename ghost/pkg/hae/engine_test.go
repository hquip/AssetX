package hae

import (
	"strings"
	"testing"
)

func TestBundledRulesCompile(t *testing.T) {
	engine := New()
	stats := engine.Stats()
	if stats.Groups != 5 {
		t.Fatalf("groups=%d want 5", stats.Groups)
	}
	if stats.Loaded+stats.Skipped != 38 {
		t.Fatalf("loaded=%d skipped=%d want 38 enabled rules; errors=%v", stats.Loaded, stats.Skipped, stats.Errors)
	}
	if stats.Loaded < 35 {
		t.Fatalf("too many official rules failed to compile: %+v", stats)
	}
}

func TestApplyHaERules(t *testing.T) {
	engine := New()
	matches := engine.Apply(Message{
		RequestHeader:  "Authorization: Bearer eyJabcdefghij.payload.signature",
		ResponseHeader: "Content-Type: text/html\r\nLocation: /login",
		ResponseBody:   `<html>Swagger UI <script src="app.js"></script> contact alice@example.com Bearer eyJabcdefghij.payload.signature</html>`,
	})
	names := map[string]bool{}
	for _, match := range matches {
		names[match.Name] = true
		if match.RuleKey != RuleKey(match.Group, match.Name) {
			t.Fatalf("unstable rule key for %+v", match)
		}
	}
	for _, name := range []string{"Swagger UI", "Email", "Authorization Header"} {
		if !names[name] {
			t.Errorf("missing %s match; got=%v", name, names)
		}
	}
	for _, match := range matches {
		if match.Name == "Authorization Header" {
			if !match.Protected || match.MatchedValue != "[受保护的匹配值]" || !strings.Contains(match.RawValue(), "Bearer") {
				t.Fatalf("authorization protection failed: %+v raw=%q", match, match.RawValue())
			}
		}
	}
}

func TestLoadRejectsAliasesAndPreservesOldRules(t *testing.T) {
	engine := New()
	before := engine.Stats()
	_, err := engine.Load([]byte("rules: &r [*r]"), "bad")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "alias") {
		t.Fatalf("expected alias rejection, got %v", err)
	}
	if after := engine.Stats(); after.Checksum != before.Checksum {
		t.Fatal("failed load replaced active rules")
	}
}

func TestNFAFeatures(t *testing.T) {
	yml := `rules:
  - group: Test
    rule:
      - name: Lookaround
        loaded: true
        f_regex: '(?<=token=)([a-z]+)'
        s_regex: ''
        format: '{1}'
        color: red
        scope: response body
        engine: nfa
        sensitive: true
`
	engine := &Engine{}
	stats, err := engine.Load([]byte(yml), "test")
	if err != nil || stats.Loaded != 1 {
		t.Fatalf("load nfa: stats=%+v err=%v", stats, err)
	}
	matches := engine.Apply(Message{ResponseBody: "token=secret"})
	if len(matches) != 1 || matches[0].MatchedValue != "secret" {
		t.Fatalf("matches=%+v", matches)
	}
}
