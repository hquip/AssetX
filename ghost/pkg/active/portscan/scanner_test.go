package portscan

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestScanConfigDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want Config
	}{
		{"zero value", Config{}, Config{Concurrency: 500, PerHostConcurrency: 100, MinConcurrency: 50, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
		{"low concurrency", Config{Concurrency: 3}, Config{Concurrency: 3, PerHostConcurrency: 100, MinConcurrency: 1, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
		{"concurrency below per-host limit", Config{Concurrency: 80}, Config{Concurrency: 80, PerHostConcurrency: 100, MinConcurrency: 20, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
		{"low per-host limit", Config{PerHostConcurrency: 5}, Config{Concurrency: 500, PerHostConcurrency: 5, MinConcurrency: 50, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
		{"explicit overrides", Config{Concurrency: 80, PerHostConcurrency: 6, MinConcurrency: 1, Timeout: time.Second, RetryTimeout: 3 * time.Second, RetryPerPort: 2}, Config{Concurrency: 80, PerHostConcurrency: 6, MinConcurrency: 1, Timeout: time.Second, RetryTimeout: 3 * time.Second, RetryPerPort: 2}},
		{"negative retry count", Config{RetryPerPort: -1}, Config{Concurrency: 500, PerHostConcurrency: 100, MinConcurrency: 50, Timeout: 1500 * time.Millisecond, RetryTimeout: 1500 * time.Millisecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, want := tc.cfg, tc.want
			got.Normalize()
			if got.Concurrency != want.Concurrency || got.PerHostConcurrency != want.PerHostConcurrency ||
				got.MinConcurrency != want.MinConcurrency || got.Timeout != want.Timeout ||
				got.RetryTimeout != want.RetryTimeout || got.RetryPerPort != want.RetryPerPort {
				t.Fatalf("unexpected scan defaults: %+v; want %+v", got, want)
			}
		})
	}
}

func TestAdaptiveGateBackoff(t *testing.T) {
	cfg := Config{AdaptiveConcurrency: true}
	cfg.Normalize()
	gate := newAdaptiveGate(cfg)
	feedback := func(state string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			gate.feedback(&Result{State: state})
		}
	}
	gate.feedback(nil)
	for _, state := range []string{StateTimeout, StateFiltered, StateReset, StateOpenFiltered} {
		feedback(state, 16*10)
		if got := gate.current(); got != cfg.Concurrency {
			t.Fatalf("state %s cut concurrency to %d, want %d", state, got, cfg.Concurrency)
		}
	}
	feedback(StateError, 16)
	if got := gate.current(); got != 375 {
		t.Fatalf("transport error concurrency = %d, want 375", got)
	}
	feedback(StateError, 16*10)
	if got := gate.current(); got != cfg.MinConcurrency {
		t.Fatalf("transport error concurrency floor = %d, want %d", got, cfg.MinConcurrency)
	}
	feedback(StateClosed, 16)
	if got := gate.current(); got <= cfg.MinConcurrency {
		t.Fatalf("concurrency did not recover from %d: got %d", cfg.MinConcurrency, got)
	}
}

// TestParseRange validates the textual port-spec parser.
func TestParseRange(t *testing.T) {
	cases := []struct {
		in      string
		want    []int
		wantErr bool
	}{
		{"80", []int{80}, false},
		{"80,443", []int{80, 443}, false},
		{"8000-8003", []int{8000, 8001, 8002, 8003}, false},
		{"80, 80, 80,443 ; 8000-8001", []int{80, 443, 8000, 8001}, false},
		{"abc", nil, true},
		{"0-100", nil, true},
		{"100-50", nil, true},
		{"99999", nil, true},
	}
	for _, tc := range cases {
		got, err := ParseRange(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseRange(%q) expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseRange(%q) err: %v", tc.in, err)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("ParseRange(%q) len=%d want %d (%v)", tc.in, len(got), len(tc.want), got)
			continue
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("ParseRange(%q)[%d]=%d want %d", tc.in, i, got[i], tc.want[i])
				break
			}
		}
	}
}

func TestServiceDetectionFindsHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "portscan-test")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port

	s := New(Config{
		Ports:               []int{port},
		Timeout:             500 * time.Millisecond,
		ServiceDetection:    true,
		ServiceProbeTimeout: 500 * time.Millisecond,
		SkipResolve:         true,
	})
	results, err := s.Run(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results=%d, want 1: %+v", len(results), results)
	}
	got := results[0]
	if got.Protocol != "http" || got.HTTPStatus != http.StatusNoContent || got.HTTPServer != "portscan-test" {
		t.Fatalf("HTTP detection = %+v", got)
	}
}

func TestServiceDetectionFindsTLSCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port

	s := New(Config{
		Ports:               []int{port},
		Timeout:             500 * time.Millisecond,
		ServiceDetection:    true,
		ServiceProbeTimeout: 500 * time.Millisecond,
		SkipResolve:         true,
	})
	results, err := s.Run(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results=%d, want 1: %+v", len(results), results)
	}
	got := results[0]
	if got.Protocol != "tls" || got.TLSVersion == "" || len(got.TLSSANs) == 0 {
		t.Fatalf("TLS detection = %+v", got)
	}
}

// TestEmbeddedPortLists ensures both port-list embeds load with expected counts.
func TestEmbeddedPortLists(t *testing.T) {
	if got := parsePortFile(defaultTop100); len(got) < 90 || len(got) > 110 {
		t.Errorf("top100 size unexpected: %d", len(got))
	}
	if got := parsePortFile(defaultTop1000); len(got) < 990 || len(got) > 1010 {
		t.Errorf("top1000 size unexpected: %d", len(got))
	}
}

// TestSplitHostExtraPort covers IPv4, IPv6, host:port, URL and bare host.
func TestSplitHostExtraPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"example.com", "example.com", 0},
		{"example.com:8080", "example.com", 8080},
		{"https://example.com:8443/path", "example.com", 8443},
		{"http://example.com/foo", "example.com", 0},
		{"127.0.0.1", "127.0.0.1", 0},
		{"127.0.0.1:22", "127.0.0.1", 22},
		{"[::1]:443", "::1", 443},
	}
	for _, tc := range cases {
		h, p := splitHostExtraPort(tc.in)
		if h != tc.host || p != tc.port {
			t.Errorf("splitHostExtraPort(%q) = (%q,%d); want (%q,%d)", tc.in, h, p, tc.host, tc.port)
		}
	}
}

// TestScanLoopback launches a real TCP listener on a random port and verifies
// the scanner finds it. Skipped if the OS cannot bind to localhost (rare).
func TestScanLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind: %v", err)
	}
	defer ln.Close()
	// Echo back a fixed banner immediately so the banner-grab path is exercised.
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("TESTBANNER\r\n"))
		_ = conn.Close()
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	s := New(Config{
		Ports:              []int{port, port + 1}, // open + likely-closed
		Concurrency:        4,
		PerHostConcurrency: 4,
		Timeout:            500 * time.Millisecond,
		RetryTimeout:       1 * time.Second,
		RetryPerPort:       0,
		GrabBanner:         true,
		BannerTimeout:      500 * time.Millisecond,
		SkipResolve:        true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results, err := s.Run(ctx, []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected at least one open port, got none")
	}
	found := false
	for _, r := range results {
		if r.Port == port {
			found = true
			if !strings.Contains(r.Banner, "TESTBANNER") {
				t.Errorf("expected banner to contain TESTBANNER, got %q", r.Banner)
			}
			if r.IP != "127.0.0.1" {
				t.Errorf("expected IP=127.0.0.1, got %q", r.IP)
			}
			if r.Attempts != 1 {
				t.Errorf("expected attempts=1, got %d", r.Attempts)
			}
		}
	}
	if !found {
		t.Errorf("did not detect listener on port %d. results: %+v", port, results)
	}
	// Sanity: total port count matches  Config.Ports.
	for _, r := range results {
		if r.Port != port {
			t.Errorf("unexpected open port %d (only %d should be listening)", r.Port, port)
		}
	}
	_ = strconv.Itoa(port) // keep strconv import used regardless
}

func TestRunReportIncludesStatesAndUDP(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind TCP: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("cannot bind UDP: %v", err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 128)
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err == nil && n >= 0 {
			_, _ = udpConn.WriteToUDP([]byte("udp-test/1.0"), addr)
		}
	}()

	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	s := New(Config{
		Protocols: []string{"tcp", "udp"}, Ports: []int{tcpPort, udpPort},
		Concurrency: 4, PerHostConcurrency: 4, Timeout: 300 * time.Millisecond,
		RetryTimeout: 300 * time.Millisecond, RetryPerPort: 0, GrabBanner: false,
		SkipResolve: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report, err := s.RunReport(ctx, []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.Total != 4 || report.Stats.Completed != 4 {
		t.Fatalf("unexpected stats: %+v", report.Stats)
	}
	var tcpOpen, udpOpen bool
	for _, result := range report.Results {
		if result.Port == tcpPort && result.Transport == "tcp" && result.State == StateOpen {
			tcpOpen = true
		}
		if result.Port == udpPort && result.Transport == "udp" && result.State == StateOpen && result.Banner == "udp-test/1.0" {
			udpOpen = true
		}
	}
	if !tcpOpen || !udpOpen {
		t.Fatalf("expected TCP and UDP opens, results=%+v", report.Results)
	}
	if report.Stats.Closed+report.Stats.OpenFiltered == 0 {
		t.Fatalf("expected non-open state accounting, stats=%+v", report.Stats)
	}
	if len(report.Hosts) != 1 || len(report.Hosts[0].IPs) != 1 {
		t.Fatalf("host merge missing: %+v", report.Hosts)
	}
}

func TestPortPresetsAndExclusions(t *testing.T) {
	s := New(Config{PortPreset: "web", ExcludePorts: []int{443}, ExcludePortRange: "8080-8081"})
	ports, err := s.resolvePorts()
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range ports {
		if port == 443 || port == 8080 || port == 8081 {
			t.Fatalf("excluded port remains: %d", port)
		}
	}
	if len(ports) < 10 {
		t.Fatalf("web preset unexpectedly small: %d", len(ports))
	}
}

func TestRunReportResumeKeysSkipCompletedJob(t *testing.T) {
	s := New(Config{Ports: []int{443}, SkipResolve: true, ResumeKeys: []string{"tcp|127.0.0.1|443"}})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 || report.Stats.Total != 1 || report.Stats.Skipped != 1 {
		t.Fatalf("resume skip not applied: %+v", report)
	}
}

func TestRunReportMergesDeterministicResumeResults(t *testing.T) {
	previous := &Result{Target: "127.0.0.1", IP: "127.0.0.1", Port: 443, Transport: "tcp", State: StateOpen, Service: "https"}
	s := New(Config{
		Ports:         []int{443},
		SkipResolve:   true,
		ResumeKeys:    []string{"tcp|127.0.0.1|443"},
		ResumeResults: []*Result{previous},
	})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 1 || report.Results[0] != previous {
		t.Fatalf("resume result not merged: %+v", report.Results)
	}
	if report.Stats.Total != 1 || report.Stats.Skipped != 1 || report.Stats.Open != 1 || report.Stats.Canceled != 0 {
		t.Fatalf("resume stats incorrect: %+v", report.Stats)
	}
}

func TestCIDRExpansionAndLimit(t *testing.T) {
	ips, ok, truncated := expandCIDR(context.Background(), "192.0.2.0/30", 4)
	if !ok || truncated || len(ips) != 4 || ips[0] != "192.0.2.0" || ips[3] != "192.0.2.3" {
		t.Fatalf("unexpected CIDR expansion: ok=%v truncated=%v ips=%v", ok, truncated, ips)
	}
	_, ok, truncated = expandCIDR(context.Background(), "192.0.2.0/24", 10)
	if !ok || !truncated {
		t.Fatalf("CIDR limit not enforced: ok=%v truncated=%v", ok, truncated)
	}
	host, port := splitHostExtraPort("192.0.2.0/24")
	if host != "192.0.2.0/24" || port != 0 {
		t.Fatalf("CIDR parsed as path: host=%q port=%d", host, port)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ips, ok, truncated := expandCIDR(ctx, "192.0.2.0/24", 10); len(ips) != 0 || !ok || truncated {
		t.Fatalf("canceled CIDR expansion returned %v, %v, %v", ips, ok, truncated)
	}
}

func TestStreamJobsRoundRobinAndResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	scanner := New(Config{SkipResolve: true, ResumeKeys: []string{"tcp|127.0.0.1|81", " TCP|127.0.0.1|81 "}})
	ports, protocols := []int{80, 81}, []string{"tcp"}
	hosts, total, skipped, err := scanner.planJobs(ctx, []string{"127.0.0.1:82", "127.0.0.2"}, ports, protocols)
	if err != nil || total != 4 || skipped != 1 {
		t.Fatalf("plan: total=%d skipped=%d err=%v", total, skipped, err)
	}
	jobs := make(chan scanJob, 2)
	completed := make(chan *scanHost, 2)
	go streamJobs(ctx, hosts, total, 1, ports, protocols, jobs, completed)
	next := func(ip string, port int) scanJob {
		t.Helper()
		select {
		case j := <-jobs:
			if j.ip != ip || j.port != port {
				t.Fatalf("got %s:%d, want %s:%d", j.ip, j.port, ip, port)
			}
			return j
		case <-ctx.Done():
			t.Fatal("timed out waiting for job")
			return scanJob{}
		}
	}
	first := next("127.0.0.1", 80)
	second := next("127.0.0.2", 80)
	completed <- second.address
	completed <- next("127.0.0.2", 81).address
	completed <- first.address
	completed <- next("127.0.0.1", 82).address
	select {
	case _, ok := <-jobs:
		if ok {
			t.Fatal("unexpected extra job")
		}
	case <-ctx.Done():
		t.Fatal("job stream did not close")
	}
}

func TestPortscanCanceledDuringPlanning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	scanner := New(Config{PortPreset: "all"})
	report, err := scanner.RunReport(ctx, []string{"192.0.2.0/24"}, nil)
	if err != nil || report == nil || !report.Canceled || report.Stats.Completed != 0 {
		t.Fatalf("canceled report: %+v, err=%v", report, err)
	}
}

func TestResolveHostnamesConcurrentAndBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	names := make([]string, 40)
	for i := range names {
		names[i] = strconv.Itoa(i)
	}
	started := make(chan time.Duration, len(names))
	done := make(chan error, 1)
	go func() {
		_, err := resolveHostnames(ctx, names, func(ctx context.Context, _ string) ([]string, error) {
			deadline, _ := ctx.Deadline()
			started <- time.Until(deadline)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		done <- err
	}()
	timeout := time.After(2 * time.Second)
	for i := 0; i < 32; i++ {
		select {
		case remaining := <-started:
			if remaining <= 0 || remaining > 5*time.Second {
				t.Fatalf("unexpected lookup deadline: %v", remaining)
			}
		case <-timeout:
			t.Fatal("lookups did not start concurrently")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled || len(started) != 0 {
			t.Fatalf("unexpected error or extra lookups: %v, %d", err, len(started))
		}
	case <-timeout:
		t.Fatal("lookups did not stop on cancellation")
	}
}

func TestCancelEstablishedTCPBannerRead(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scanner := New(Config{Ports: []int{listener.Addr().(*net.TCPAddr).Port}, GrabBanner: true, BannerTimeout: 30 * time.Second})
	done := make(chan *ScanReport, 1)
	go func() {
		report, _ := scanner.RunReport(ctx, []string{"127.0.0.1"}, nil)
		done <- report
	}()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Accept can return before the client finishes dialing. Keep the socket
	// silent and give the client time to enter the banner read.
	select {
	case <-done:
		t.Fatal("probe returned before cancellation")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case report := <-done:
		if report == nil || !report.Canceled {
			t.Fatalf("expected canceled report, got %+v", report)
		}
		if report.Stats.Total != 1 || report.Stats.Completed != 1 || report.Stats.Open != 1 || report.Stats.Canceled != 0 ||
			len(report.Results) != 1 || report.Results[0].State != StateOpen || report.Results[0].Transport != "tcp" {
			t.Fatalf("cancellation lost the confirmed TCP port: stats=%+v results=%+v", report.Stats, report.Results)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt the banner read")
	}
}

func TestPortscanCancelEstablishedUDPRead(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scanner := New(Config{Protocol: "udp", Ports: []int{conn.LocalAddr().(*net.UDPAddr).Port}, Timeout: 30 * time.Second})
	done := make(chan *ScanReport, 1)
	progress := make(chan ProgressEvent, 1)
	go func() {
		report, _ := scanner.RunReport(ctx, []string{"127.0.0.1"}, func(ev ProgressEvent) { progress <- ev })
		done <- report
	}()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadFromUDP(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case report := <-done:
		if report == nil || !report.Canceled {
			t.Fatalf("expected canceled report, got %+v", report)
		}
		if report.Stats.Total != 1 || report.Stats.Canceled != 1 || report.Stats.Completed != 0 || report.Stats.Filtered != 0 || len(report.Results) != 0 || len(progress) != 0 {
			t.Fatalf("canceled UDP probe appeared as a completed result: stats=%+v results=%+v", report.Stats, report.Results)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt the UDP read")
	}
}

func TestCancelHTTPFingerprintRead(t *testing.T) {
	requestStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requestStarted)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	address := server.Listener.Addr().(*net.TCPAddr)
	scanner := New(Config{ServiceProbeTimeout: 30 * time.Second})
	done := make(chan bool, 1)
	go func() {
		_, ok := scanner.probeHTTP(ctx, "localhost", address.IP.String(), address.Port, "")
		done <- ok
	}()
	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP probe did not start")
	}
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("unexpected fingerprint after cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt HTTP fingerprint reading")
	}
}
