package subdomain

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// All test names resolve through a loopback-only fixture. No public DNS or
// external target receives a request from these regression tests.
func localStatusDNS(t *testing.T) string {
	t.Helper()
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		switch {
		case strings.HasPrefix(question.Name, "known."):
			if question.Qtype == dns.TypeA {
				response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("127.0.0.2")}}
			}
		case strings.HasPrefix(question.Name, "broken."):
			response.Rcode = dns.RcodeServerFailure
		default:
			response.Rcode = dns.RcodeNameError
		}
		_ = writer.WriteMsg(response)
	})
	server := &dns.Server{PacketConn: connection, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = connection.Close() })
	return connection.LocalAddr().String()
}

func TestProgressCountsNegativeLookupsAndKeepsPartialResults(t *testing.T) {
	resolver := localStatusDNS(t)
	for _, test := range []struct {
		words    []string
		wantErr  bool
		wantHits int
	}{
		{[]string{"known", "missing"}, false, 1},
		{[]string{"known", "missing", "broken"}, true, 1},
	} {
		brute := New(Config{Wordlist: test.words, Resolvers: []string{resolver}, Concurrency: 1, Timeout: time.Second, SkipWildcard: true})
		done, total, hits := 0, 0, 0
		results, err := brute.Run(context.Background(), "example.test", func(completed, planned int, last *Result, hit bool) {
			done, total = completed, planned
			if hit {
				hits++
				if last == nil {
					t.Fatal("hit without result")
				}
			}
		})
		if (err != nil) != test.wantErr || len(results) != test.wantHits || hits != test.wantHits {
			t.Fatalf("lookup states: results=%d hits=%d err=%v", len(results), hits, err)
		}
		if done != len(test.words) || total != len(test.words) {
			t.Fatalf("negative/failed lookups omitted from progress: %d/%d", done, total)
		}
	}
}

func TestCancelledRunIsNotReportedAsCompleted(t *testing.T) {
	brute := New(Config{Wordlist: []string{"known", "missing"}, Resolvers: []string{localStatusDNS(t)}, Concurrency: 1, Timeout: time.Second, SkipWildcard: true})
	ctx, cancel := context.WithCancel(context.Background())
	results, err := brute.Run(ctx, "example.test", func(done, total int, last *Result, hit bool) {
		if done == 1 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run reported success: %v", err)
	}
	if len(results) != 1 || results[0].Name != "known.example.test" {
		t.Fatalf("cancel lost acknowledged result: %+v", results)
	}
}

func TestExcludedNamesAreNotQueried(t *testing.T) {
	connection, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var forbidden atomic.Int32
	handler := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		name := request.Question[0].Name
		if strings.Contains(name, "private.example.test") {
			forbidden.Add(1)
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.Rcode = dns.RcodeNameError
		_ = writer.WriteMsg(response)
	})
	server := &dns.Server{PacketConn: connection, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = connection.Close() })
	brute := New(Config{Wordlist: []string{"known", "private", "nested.private"}, ExcludeDomains: []string{"private.example.test"}, Resolvers: []string{connection.LocalAddr().String()}, Concurrency: 1, Timeout: time.Second, SkipWildcard: true})
	done := 0
	_, err = brute.Run(context.Background(), "example.test", func(completed, total int, last *Result, hit bool) { done = completed })
	if err != nil || done != 1 || forbidden.Load() != 0 {
		t.Fatalf("exclusions were queried: done=%d forbidden=%d err=%v", done, forbidden.Load(), err)
	}
}
