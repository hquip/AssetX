package pivot

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestPlanDeduplicatesFingerprintsAndEnforcesProviderScope(t *testing.T) {
	assets := []*models.Asset{{URL: "https://one.example.test/", FaviconHash: "-12345", Raw: map[string]string{"javascript_paths": "https://one.example.test/static/app.js"}},
		{URL: "https://two.example.test/", FaviconHash: "-12345"}}
	queries := Plan(assets, []string{"service.example.test", "bad\" || domain=\"outside.test"}, []string{"fofa", "shodan"})
	if len(queries) != 3 {
		t.Fatalf("query deduplication: %+v", queries)
	}
	for _, query := range queries {
		if query.Scope != "service.example.test" || !strings.Contains(query.Query, "service.example.test") || strings.Contains(query.Query, "outside.test") {
			t.Fatal("scope injection or broad query")
		}
		if query.Kind == "favicon" && len(query.Sources) != 2 {
			t.Fatal("fingerprint source evidence lost")
		}
	}
}

func TestPlanHunterUsesNativeSerialAndBodyQueries(t *testing.T) {
	assets := []*models.Asset{{URL: "https://seed.service.example.test/", FaviconHash: "-12345", Raw: map[string]string{
		"cert_serial": "10000000000000001",
		"cert_sha1":   strings.Repeat("a", 40), "cert_sha256": strings.Repeat("b", 64),
		"javascript_paths": "https://seed.service.example.test/static/app.js?v=1\n/static/worker.mjs\n/static/style.css",
	}}}
	queries := Plan(assets, []string{"service.example.test", "192.0.2.10", "2001:db8::10", `bad" || ip="192.0.2.99`}, []string{"hunter"})
	if len(queries) != 9 {
		t.Fatalf("want three supported pivots per valid scope, got %d", len(queries))
	}
	for _, query := range queries {
		if query.Provider != "hunter" || !reflect.DeepEqual(query.Sources, []string{assets[0].URL}) {
			t.Fatalf("provider/source evidence lost: %+v", query)
		}
		var expression string
		switch query.Kind {
		case "certificate_serial":
			if query.Value != "18446744073709551617" {
				t.Fatalf("serial was not converted from hex beyond uint64: %q", query.Value)
			}
			expression = `cert.serial_number="18446744073709551617"`
		case "javascript_path":
			if query.Value != "/static/app.js" && query.Value != "/static/worker.mjs" {
				t.Fatalf("unexpected script path: %q", query.Value)
			}
			expression = `web.body="` + query.Value + `"`
		default:
			t.Fatalf("unsupported Hunter fingerprint mapping: %+v", query)
		}
		field := "domain"
		if query.Scope != "service.example.test" {
			field = "ip"
		}
		want := "(" + expression + ") && (" + field + `="` + query.Scope + `")`
		if query.Query != want {
			t.Fatalf("wrong native query: got %q, want %q", query.Query, want)
		}
	}
}

func TestPlanHunterDeduplicatesEquivalentSerialsAndScriptPaths(t *testing.T) {
	assets := []*models.Asset{
		{URL: "https://two.example.test/", Raw: map[string]string{"cert_serial": "000A", "javascript_paths": "/static/app.js?v=1"}},
		{URL: "https://one.example.test/", Raw: map[string]string{"cert_serial": "a", "javascript_paths": "https://cdn.example.test/static/app.js?v=2"}},
	}
	roots := []string{"EXAMPLE.TEST", "https://example.test/", "example.test"}
	queries := Plan(assets, roots, []string{"hunter", "hunter"})
	if len(queries) != 2 {
		t.Fatalf("equivalent evidence did not deduplicate: %+v", queries)
	}
	for _, query := range queries {
		if !reflect.DeepEqual(query.Sources, []string{"https://one.example.test/", "https://two.example.test/"}) {
			t.Fatalf("sources not retained deterministically: %+v", query.Sources)
		}
	}
	assets[0], assets[1] = assets[1], assets[0]
	if again := Plan(assets, roots, []string{"hunter"}); !reflect.DeepEqual(queries, again) {
		t.Fatal("query IDs or ordering changed with asset ordering")
	}
}

func TestPlanHunterRejectsUnsupportedHashesAndMalformedEvidence(t *testing.T) {
	for _, serial := range []string{"", "0", "00", "-12", "+12", "1_2", "0x12", "zz", "12\n", `12" || ip="192.0.2.99`} {
		t.Run(serial, func(t *testing.T) {
			assets := []*models.Asset{{FaviconHash: "12345", Raw: map[string]string{
				"cert_serial": serial, "cert_sha1": strings.Repeat("a", 40), "cert_sha256": strings.Repeat("b", 64),
				"javascript_paths": "/static/style.css\n/static/bad%0a.js\n/static/bad%00.js\nhttps://[invalid/app.js",
			}}}
			if queries := Plan(assets, []string{"example.test"}, []string{"hunter"}); len(queries) != 0 {
				t.Fatalf("unsupported or malformed evidence produced a lookup: %+v", queries)
			}
		})
	}
}

func TestPlanHunterEscapesBodyLiteralAndRequiresScopeAndProvider(t *testing.T) {
	assets := []*models.Asset{{Raw: map[string]string{"javascript_paths": `/static/app%22%20%7C%7C%20domain%3D%22outside.test.js`}}}
	queries := Plan(assets, []string{"example.test"}, []string{"hunter"})
	if len(queries) != 1 || queries[0].Query != `(web.body="/static/app\" || domain=\"outside.test.js") && (domain="example.test")` {
		t.Fatalf("body literal escaped incorrectly: %+v", queries)
	}
	for _, queries := range [][]Query{
		Plan(assets, nil, []string{"hunter"}),
		Plan(assets, []string{`example.test" || ip="192.0.2.99`}, []string{"hunter"}),
		Plan(assets, []string{"example.test"}, nil),
		Plan(assets, []string{"example.test"}, []string{"unknown"}),
	} {
		if len(queries) != 0 {
			t.Fatal("unscoped or unconfigured lookup generated")
		}
	}
}

func TestPlanFOFAAndHunterKeepDistinctNativeQueriesWithinScope(t *testing.T) {
	assets := []*models.Asset{{URL: "https://seed.service.example.test/", Raw: map[string]string{
		"cert_serial": "0abc", "javascript_paths": "/static/app.js",
	}}}
	want := map[string]bool{
		`fofa|(cert.sn="0abc") && (domain="service.example.test")`:              true,
		`hunter|(cert.serial_number="2748") && (domain="service.example.test")`: true,
		`fofa|(body="/static/app.js") && (domain="service.example.test")`:       true,
		`hunter|(web.body="/static/app.js") && (domain="service.example.test")`: true,
		`fofa|(cert.sn="0abc") && (ip="192.0.2.10")`:                            true,
		`hunter|(cert.serial_number="2748") && (ip="192.0.2.10")`:               true,
		`fofa|(body="/static/app.js") && (ip="192.0.2.10")`:                     true,
		`hunter|(web.body="/static/app.js") && (ip="192.0.2.10")`:               true,
	}
	queries := Plan(assets, []string{"service.example.test", "192.0.2.10"}, []string{"fofa", "hunter"})
	if len(queries) != len(want) {
		t.Fatalf("native queries were lost or mixed: got %d, want %d", len(queries), len(want))
	}
	ids := map[string]bool{}
	for _, query := range queries {
		key := query.Provider + "|" + query.Query
		if !want[key] || ids[query.ID] || query.Scope != "service.example.test" && query.Scope != "192.0.2.10" {
			t.Fatalf("provider syntax or delegated/IP scope changed: %+v", query)
		}
		delete(want, key)
		ids[query.ID] = true
	}
	if len(want) != 0 {
		t.Fatal("expected native provider queries missing")
	}
}
