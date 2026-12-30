package portscan

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestCompactPortSpec(t *testing.T) {
	got := compactPortSpec([]int{443, 80, 22, 8000, 8001, 8002, 8003, 80, 9000})
	want := "22,80,443,8000-8003,9000"
	if got != want {
		t.Fatalf("compactPortSpec = %q, want %q", got, want)
	}
}

func TestSYNFallbackWithoutPrivilege(t *testing.T) {
	origPriv := hasRawSocketPrivilegeFunc
	defer func() { hasRawSocketPrivilegeFunc = origPriv }()
	hasRawSocketPrivilegeFunc = func() bool { return false }

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-Test\r\n"))
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	s := New(Config{
		Ports:      []int{port},
		ScanType:   ScanTypeAuto,
		GrabBanner: true,
		Timeout:    time.Second,
	})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("RunReport error: %v", err)
	}
	if report.ScanType != ScanTypeConnect {
		t.Fatalf("ScanType = %q, want %q", report.ScanType, ScanTypeConnect)
	}
	if report.FallbackReason == "" {
		t.Fatalf("expected non-empty FallbackReason")
	}
	if report.Stats.Open != 1 {
		t.Fatalf("Stats.Open = %d, want 1", report.Stats.Open)
	}
}

func TestSYNDiscoveryAndTCPConfirmation(t *testing.T) {
	origPriv := hasRawSocketPrivilegeFunc
	origRun := synRunnerFunc
	defer func() {
		hasRawSocketPrivilegeFunc = origPriv
		synRunnerFunc = origRun
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: GhostTest/1.0\r\nContent-Length: 0\r\n\r\n"))
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// Pick a closed port to ensure SYN-undiscovered ports are marked closed
	// without being dialed.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	hasRawSocketPrivilegeFunc = func() bool { return true }
	synRunnerFunc = func(ctx context.Context, ips []string, ports []int, rate int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
		return synDiscoveryResult{
			open: map[ipPort]struct{}{
				{ip: "127.0.0.1", port: openPort}: {},
			},
			closed: map[ipPort]struct{}{
				{ip: "127.0.0.1", port: closedPort}: {},
			},
		}, nil
	}

	s := New(Config{
		Ports:            []int{openPort, closedPort},
		ScanType:         ScanTypeAuto,
		GrabBanner:       true,
		ServiceDetection: true,
		Timeout:          time.Second,
	})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("RunReport error: %v", err)
	}
	if report.ScanType != ScanTypeSYN {
		t.Fatalf("ScanType = %q, want %q", report.ScanType, ScanTypeSYN)
	}
	if report.FallbackReason != "" {
		t.Fatalf("unexpected FallbackReason: %q", report.FallbackReason)
	}
	if report.Stats.Total != 2 || report.Stats.Completed != 2 || report.Stats.Open != 1 || report.Stats.Closed != 1 {
		t.Fatalf("unexpected stats: %+v", report.Stats)
	}
	if len(report.Results) != 1 || report.Results[0].Port != openPort || report.Results[0].State != StateOpen {
		t.Fatalf("unexpected results: %+v", report.Results)
	}
	if report.Results[0].HTTPStatus != 200 || report.Results[0].HTTPServer != "GhostTest/1.0" {
		t.Fatalf("expected HTTP service detection from TCP confirmation, got %+v", report.Results[0])
	}
}

func TestSYNFallbackOnNaabuError(t *testing.T) {
	origPriv := hasRawSocketPrivilegeFunc
	origRun := synRunnerFunc
	defer func() {
		hasRawSocketPrivilegeFunc = origPriv
		synRunnerFunc = origRun
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	hasRawSocketPrivilegeFunc = func() bool { return true }
	synRunnerFunc = func(ctx context.Context, ips []string, ports []int, rate int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
		return synDiscoveryResult{}, errors.New("raw socket open failed")
	}

	s := New(Config{
		Ports:    []int{port},
		ScanType: ScanTypeSYN,
		Timeout:  time.Second,
	})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatalf("RunReport error: %v", err)
	}
	if report.ScanType != ScanTypeConnect {
		t.Fatalf("ScanType = %q, want %q", report.ScanType, ScanTypeConnect)
	}
	if report.FallbackReason == "" {
		t.Fatalf("expected FallbackReason on naabu error")
	}
	if report.Stats.Open != 1 {
		t.Fatalf("Stats.Open = %d, want 1", report.Stats.Open)
	}
}

func TestSYNStreamingOpenBeforeDiscoveryEnds(t *testing.T) {
	origPriv := hasRawSocketPrivilegeFunc
	origRun := synRunnerFunc
	defer func() {
		hasRawSocketPrivilegeFunc = origPriv
		synRunnerFunc = origRun
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	streamedCh := make(chan int, 4)
	hasRawSocketPrivilegeFunc = func() bool { return true }
	synRunnerFunc = func(ctx context.Context, ips []string, ports []int, rate int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
		if onOpen != nil {
			onOpen("127.0.0.1", openPort)
		}
		select {
		case p := <-streamedCh:
			if p != openPort {
				t.Errorf("streamed port = %d, want %d", p, openPort)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("open port was not streamed via progress before SYN discovery returned")
		}
		return synDiscoveryResult{
			open: map[ipPort]struct{}{
				{ip: "127.0.0.1", port: openPort}: {},
			},
		}, nil
	}

	var progressOpenCount int
	s := New(Config{
		Ports:    []int{openPort},
		ScanType: ScanTypeAuto,
		Timeout:  time.Second,
	})
	report, err := s.RunReport(context.Background(), []string{"127.0.0.1"}, func(ev ProgressEvent) {
		if ev.Result != nil && ev.Result.State == StateOpen {
			progressOpenCount++
			select {
			case streamedCh <- ev.Result.Port:
			default:
			}
		}
	})
	if err != nil {
		t.Fatalf("RunReport error: %v", err)
	}
	if progressOpenCount != 1 {
		t.Fatalf("progressOpenCount = %d, want 1 (no duplicates)", progressOpenCount)
	}
	if report.Stats.Open != 1 || len(report.Results) != 1 {
		t.Fatalf("unexpected report: open=%d results=%d", report.Stats.Open, len(report.Results))
	}
}
