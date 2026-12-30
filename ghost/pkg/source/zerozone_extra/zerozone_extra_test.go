package zerozone_extra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func TestImportantCodeRequiresScopedEvidenceAndLiteralValues(t *testing.T) {
	for _, item := range []struct {
		name, body string
		want       bool
	}{
		{"company name only", "corp.test company overview", false},
		{"variable", "https://api.corp.test/ token = process.env.ACCESS_TOKEN", false},
		{"quoted variable", "corp.test api_key = \"process.env.PRODUCTION_TOKEN\"", false},
		{"placeholder", "corp.test api_key = \"your_example_12345678901234567890\"", false},
		{"identifier only", "corp.test LTAIq9K7u6N2b5V3x8R4", false},
		{"unrelated", "other.test accessKeySecret = \"u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc\"", false},
		{"literal", "corp.test accessKeySecret = \"u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc\"", true},
		{"scoped endpoint without credentials", "fetch('https://api.corp.test/api/internal/payments')", false},
		{"fields only", "corp.test api_key password accessKeySecret", false},
		{"json account pair", `corp.test {"username":"prod_user","password":"Q8m!R4"}`, true},
		{"dotenv credentials", "HOST=corp.test\nDB_USERNAME=production_user\nDB_PASSWORD=Q8m!R4", true},
		{"yaml credentials", "host: corp.test\nusername: production_user\npassword: Q8m!R4", true},
		{"empty values", `corp.test {"username":"","password":"","api_key":""}`, false},
		{"aliases", "HOST=corp.test\nDB_USERNAME=DB_USERNAME\nDB_PASSWORD=DB_PASSWORD", false},
		{"template token", `corp.test api_key="${PRODUCTION_API_TOKEN}"`, false},
		{"quoted alias", `corp.test api_key="PRODUCTION_API_TOKEN"`, false},
		{"api literal", "corp.test\nAPI_KEY=u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc", true},
		{"token literal", `corp.test token="u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc"`, true},
		{"authorization literal", `corp.test Authorization="bearer u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc"`, true},
		{"connection account pair", `mysql://production_user:Q8m!R4@db.corp.test/business`, true},
		{"connection placeholders", `mysql://your_username:your_password@db.corp.test/business`, false},
		{"example account", `corp.test {"username":"example_user","password":"your_password"}`, false},
		{"same suffix trap", "fetch('https://api.evilcorp.test/admin')", false},
	} {
		t.Run(item.name, func(t *testing.T) {
			row, _ := json.Marshal(map[string]any{"code_detail": item.body})
			_, findings := importantCode(gjson.ParseBytes(row), "corp.test")
			if (len(findings) > 0) != item.want {
				t.Fatalf("classification: %v", findings)
			}
		})
	}
}
func TestUnlimitedCursorPaginationAndNoMobileCalls(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["query_type"] != "domain" || body["zb_pay"].(float64) != 0 {
			t.Error("unexpected module or paid option")
		}
		rows := make([]map[string]any, 100)
		for i := range rows {
			rows[i] = map[string]any{"domain": fmt.Sprintf("s%d.corp.test", (calls-1)*100+i)}
		}
		var next any
		if calls == 1 {
			next = 123
		} else if body["next"].(float64) != 123 {
			t.Error("cursor not resumed")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": rows, "next": next})
	}))
	defer srv.Close()
	z := New()
	z.endpoint = srv.URL
	z.types = []string{"domain"}
	_ = z.SetConfig(map[string]any{"key": "fixture-secret"})
	assets, err := z.Search(context.Background(), "corp.test")
	if err != nil || len(assets) != 200 || calls != 2 {
		t.Fatalf("assets=%d calls=%d err=%v", len(assets), calls, err)
	}
}
func TestPartialErrorsAreNotHiddenAndCredentialsAreRedacted(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			fmt.Fprint(w, `{"code":0,"data":[{"domain":"corp.test"}],"next":123}`)
		} else {
			fmt.Fprint(w, `{"code":403,"message":"permission denied fixture-secret"}`)
		}
	}))
	defer srv.Close()
	z := New()
	z.endpoint = srv.URL
	z.types = []string{"domain"}
	_ = z.SetConfig(map[string]any{"key": "fixture-secret"})
	assets, err := z.Search(context.Background(), "corp.test")
	if len(assets) != 1 || err == nil || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatalf("partial error: assets=%d err=%v", len(assets), err)
	}
}
func TestMissingDataAndRepeatedPagesAreFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"code":0}`) }))
	defer srv.Close()
	z := New()
	z.endpoint = srv.URL
	z.types = []string{"domain"}
	_ = z.SetConfig(map[string]any{"key": "fixture"})
	if _, err := z.Search(context.Background(), "corp.test"); err == nil {
		t.Fatal("malformed response treated as success")
	}
}

func TestPrivateKeyEvidenceMustDecodeAsAKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body := "corp.test\n" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded}))
	row, _ := json.Marshal(map[string]any{"code_detail": body})
	_, findings := importantCode(gjson.ParseBytes(row), "corp.test")
	if len(findings) != 1 || findings[0] != "private_key_content" {
		t.Fatalf("key evidence missing: %v", findings)
	}
	fake := "corp.test\n-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJD", 60) + "\n-----END PRIVATE KEY-----"
	row, _ = json.Marshal(map[string]any{"code_detail": fake})
	_, findings = importantCode(gjson.ParseBytes(row), "corp.test")
	if len(findings) > 0 {
		t.Fatal("fake PEM content accepted")
	}
}

func TestProgrammingLanguageReferencesAreNotConfigurationLiterals(t *testing.T) {
	row, _ := json.Marshal(map[string]any{"name": "client.js", "code_detail": "// corp.test\nusername: currentUser\npassword: currentPassword"})
	_, findings := importantCode(gjson.ParseBytes(row), "corp.test")
	if len(findings) > 0 {
		t.Fatal("JavaScript references treated as leaked values")
	}
	row, _ = json.Marshal(map[string]any{"name": "settings.py", "code_detail": "# corp.test\naccess_key_secret=applicationSecretValue"})
	_, findings = importantCode(gjson.ParseBytes(row), "corp.test")
	if len(findings) > 0 {
		t.Fatal("Python key reference treated as leaked value")
	}
}
func TestNamedModuleCannotRequestOtherQuotaBuckets(t *testing.T) {
	z := NewFor("zerozone_code", "code")
	_ = z.SetConfig(map[string]any{"key": "fixture", "types": []string{"domain", "app", "code"}})
	if len(z.types) != 1 || z.types[0] != "code" {
		t.Fatal("code module selected unrelated APIs")
	}
}

func TestGroupedCodeQueryRequiresOneDeclaredRootAndCredentialValues(t *testing.T) {
	row, _ := json.Marshal(map[string]any{"code_detail": "second.test\nAPI_KEY=u8ZQk4Nr0Va9Pe7M2Bw5T6Ds3Gj1HfXc"})
	_, findings := scopedImportantCode(gjson.ParseBytes(row), `keyword==first.test||keyword==second.test`)
	if len(findings) == 0 {
		t.Fatal("grouped query lost credential evidence")
	}
	_, findings = scopedImportantCode(gjson.ParseBytes(row), `keyword==first.test||keyword==third.test`)
	if len(findings) > 0 {
		t.Fatal("grouped query accepted unrelated evidence")
	}
}

func TestNullCursorDoesNotTruncatePageBasedDomainResults(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var request map[string]any
		_ = json.NewDecoder(r.Body).Decode(&request)
		if request["page"].(float64) != float64(calls) {
			t.Error("page number did not advance")
		}
		n := 100
		if calls == 3 {
			n = 5
		}
		rows := make([]map[string]any, n)
		for i := range rows {
			rows[i] = map[string]any{"domain": fmt.Sprintf("r%d.corp.test", 100*(calls-1)+i)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "total": 205, "next": nil, "page": calls, "data": rows})
	}))
	defer srv.Close()
	z := NewFor("zerozone_domain", "domain")
	z.endpoint = srv.URL
	_ = z.SetConfig(map[string]any{"key": "fixture"})
	assets, err := z.Search(context.Background(), "corp.test")
	if err != nil || len(assets) != 205 || calls != 3 {
		t.Fatalf("truncated: assets=%d calls=%d err=%v", len(assets), calls, err)
	}
}
