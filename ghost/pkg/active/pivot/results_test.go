package pivot

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestHunterLookupFiltersMockedNativeResultsAndKeepsEvidence(t *testing.T) {
	query := Plan([]*models.Asset{{URL: "https://seed.service.example.test/", Raw: map[string]string{"cert_serial": "0abc"}}}, []string{"service.example.test"}, []string{"hunter"})[0]
	allowed := func(raw string) bool {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		host := u.Hostname()
		return (host == query.Scope || strings.HasSuffix(host, "."+query.Scope)) && host != "private.service.example.test"
	}
	partialErr := errors.New("mock provider quota")
	want := &models.Asset{Host: "app.service.example.test", Protocol: "https", Port: 8443, Source: "hunter", Raw: map[string]string{"title": "fixture"}, Tags: []string{"hunter"}}
	outside := &models.Asset{Host: "outside.test", IP: "192.0.2.10"}
	calls := 0
	search := func(ctx context.Context, got Query) ([]*models.Asset, error) {
		calls++
		if ctx.Err() != nil || !reflect.DeepEqual(got, query) || got.Query != `(cert.serial_number="2748") && (domain="service.example.test")` {
			t.Fatalf("native query/context not passed to provider: %+v", got)
		}
		return []*models.Asset{
			nil, want, outside,
			{Host: "private.service.example.test"}, {Host: "example.test"},
			{Host: "notservice.example.test"}, {Host: "service.example.test.attacker.test"},
			{URL: "https://outside.test/", Host: "app.service.example.test"},
			{URL: "https://user:pass@app.service.example.test/"},
		}, partialErr
	}
	found, err := Lookup(context.Background(), query, search, allowed)
	if !errors.Is(err, partialErr) || calls != 1 || len(found) != 1 || found[0] != want {
		t.Fatalf("partial results/scope filtering failed: count=%d calls=%d err=%v", len(found), calls, err)
	}
	if want.Raw["pivot_provider"] != "hunter" || want.Raw["pivot_kind"] != "certificate_serial" || want.Raw["pivot_value"] != "2748" || want.Raw["pivot_query_id"] != query.ID || want.Raw["pivot_sources"] != query.Sources[0] || want.Raw["title"] != "fixture" {
		t.Fatalf("pivot evidence was lost: %+v", want.Raw)
	}
	if outside.Raw != nil {
		t.Fatal("out-of-scope result was annotated")
	}
	if got := FilterResults(found, query, allowed); len(got) != 1 || !reflect.DeepEqual(want.Tags, []string{"hunter", "fingerprint-pivot"}) {
		t.Fatal("cached result filtering duplicates pivot tags")
	}
	if got := FilterResults(found, query, func(string) bool { return false }); len(got) != 0 {
		t.Fatal("changed scope did not exclude cached results")
	}
	if got := FilterResults(found, query, nil); len(got) != 0 {
		t.Fatal("missing policy allowed results")
	}
}

func TestHunterLookupKeepsExactIPScope(t *testing.T) {
	for _, ip := range []string{"192.0.2.10", "2001:db8::10"} {
		t.Run(ip, func(t *testing.T) {
			query := Plan([]*models.Asset{{Raw: map[string]string{"javascript_paths": "/static/app.js"}}}, []string{ip}, []string{"hunter"})[0]
			search := func(context.Context, Query) ([]*models.Asset, error) {
				return []*models.Asset{{IP: ip, Protocol: "https", Port: 9443}, {IP: "192.0.2.99"}, {Domain: "outside.test", IP: ip}}, nil
			}
			found, err := Lookup(context.Background(), query, search, func(raw string) bool {
				u, err := url.Parse(raw)
				return err == nil && u.Hostname() == ip
			})
			if err != nil || len(found) != 1 || found[0].IP != ip {
				t.Fatalf("IP scope filtering failed: count=%d err=%v", len(found), err)
			}
		})
	}
}

func TestHunterLookupDoesNotCallProviderAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Lookup(ctx, Query{}, func(context.Context, Query) ([]*models.Asset, error) {
		t.Fatal("cancelled lookup called provider")
		return nil, nil
	}, func(string) bool { return true })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation not preserved: %v", err)
	}
}

func TestAssetURLPreservesHunterProtocolPortAndIPv6(t *testing.T) {
	for _, tc := range []struct {
		asset *models.Asset
		want  string
	}{
		{nil, ""}, {&models.Asset{}, ""},
		{&models.Asset{URL: "https://app.example.test/path", Host: "ignored.test", Port: 80}, "https://app.example.test/path"},
		{&models.Asset{Host: "app.example.test", Protocol: "https", Port: 8443}, "https://app.example.test:8443"},
		{&models.Asset{Domain: "app.example.test", Protocol: "https", Port: 443}, "https://app.example.test:443"},
		{&models.Asset{Host: "app.example.test:9443", Protocol: "https", Port: 443}, "https://app.example.test:9443"},
		{&models.Asset{IP: "192.0.2.10", Port: 8080}, "http://192.0.2.10:8080"},
		{&models.Asset{IP: "2001:db8::10", Protocol: "https", Port: 9443}, "https://[2001:db8::10]:9443"},
		{&models.Asset{Host: "[2001:db8::10]"}, "http://[2001:db8::10]"},
		{&models.Asset{IP: "2001:0db8:0:0:0:0:0:10"}, "http://[2001:0db8:0:0:0:0:0:10]"},
	} {
		if got := AssetURL(tc.asset); got != tc.want {
			t.Errorf("AssetURL: got %q, want %q", got, tc.want)
		}
	}
}
