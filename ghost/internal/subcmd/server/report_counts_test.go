package server

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestRootDomainRowsUseActualRecordedHostnames(t *testing.T) {
	rows := buildRootDomainRows([]*models.Asset{
		{Host: "api.example.com", Domain: "example.com", IP: "203.0.113.1"},
		{Host: "api.example.com:8443", Domain: "example.com", IP: "203.0.113.1"},
		{Host: "mail.example.com."},
		{URL: "https://app.example.com/login", Domain: "example.com"},
		{Domain: "example.com"},
		{Host: "203.0.113.9"}, nil,
	})
	if len(rows) != 1 || rows[0].Key != "example.com" || rows[0].Count != 5 {
		t.Fatalf("root rows: %+v", rows)
	}
	counts, ok := rows[0].Extra.(map[string]int)
	if !ok || counts["sub_count"] != 3 || counts["ip_count"] != 1 {
		t.Fatalf("root counts: %+v", rows[0].Extra)
	}
}

func TestRootDomainRowsDoNotExpandCertificateWildcards(t *testing.T) {
	rows := buildRootDomainRows([]*models.Asset{
		{Host: "example.com", CertDomains: []string{"*.example.com", "another.example.net"}},
		{Domain: "*.example.com"},
		{CertDomains: []string{"certificate-only.example.com"}},
	})
	if len(rows) != 1 || rows[0].Count != 1 || rows[0].Extra.(map[string]int)["sub_count"] != 0 {
		t.Fatalf("report inferred unsupported names: %+v", rows)
	}
}
