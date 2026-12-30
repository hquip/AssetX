package core

import (
	"reflect"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestReportAssetHostnameUsesExistingIdentityWithoutMutating(t *testing.T) {
	for _, test := range []struct {
		asset *models.Asset
		want  string
	}{
		{nil, ""},
		{&models.Asset{Host: "API.Example.COM.:8443", Domain: "example.com"}, "api.example.com"},
		{&models.Asset{URL: "https://app.example.com/path", Domain: "example.com"}, "app.example.com"},
		{&models.Asset{Domain: "mail.example.com."}, "mail.example.com"},
		{&models.Asset{Host: "203.0.113.2"}, ""},
		{&models.Asset{Host: "[2001:db8::1]:443"}, ""},
		{&models.Asset{Host: "person@example.com"}, ""},
		{&models.Asset{Domain: "*.example.com"}, ""},
		{&models.Asset{CertDomains: []string{"hidden.example.com"}}, ""},
		{&models.Asset{Host: "foo..example.com"}, ""},
	} {
		var before *models.Asset
		if test.asset != nil {
			copy := *test.asset
			before = &copy
		}
		if got := ReportAssetHostname(test.asset); got != test.want {
			t.Fatalf("report identity: got %q want %q", got, test.want)
		}
		if !reflect.DeepEqual(test.asset, before) {
			t.Fatal("reporting changed the stored record")
		}
	}
}

func TestRootDomainExportCountsHostAndURLRecords(t *testing.T) {
	assets := []*models.Asset{
		{Host: "api.example.com", Domain: "example.com", IP: "203.0.113.1"},
		{Host: "api.example.com:8443", Domain: "example.com", IP: "203.0.113.1"},
		{Host: "mail.example.com"},
		{URL: "https://app.example.com/", Domain: "example.com"},
		{Domain: "example.com"},
		{Host: "203.0.113.9"}, nil,
	}
	root := buildRootDomainSheet(assets)
	if root == nil || len(root.Rows) != 1 {
		t.Fatalf("missing root export: %+v", root)
	}
	if root.Rows[0][0] != "example.com" || root.Rows[0][1] != 3 || root.Rows[0][3] != 5 {
		t.Fatalf("incorrect root export: %+v", root.Rows)
	}
	subs := buildSubdomainSheet(assets)
	if subs == nil || len(subs.Rows) != 4 {
		t.Fatalf("host/URL export lost names or duplicated port: %+v", subs)
	}
}
