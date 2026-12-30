//go:build linux

package portscan

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

func runRawSYNScan(ctx context.Context, ips []string, ports []int, initialRate int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
	if initialRate <= 0 {
		initialRate = DefaultSynRate
	}
	res := synDiscoveryResult{
		open:       make(map[ipPort]struct{}),
		closed:     make(map[ipPort]struct{}),
		unverified: make(map[ipPort]struct{}),
	}
	// Validate all targets are IPv4 before emitting any streamed open callbacks,
	// so a later IPv6 target cannot trigger TCP fallback after partial streaming.
	dstIPs := make([]net.IP, len(ips))
	for i, ipStr := range ips {
		dstIP := net.ParseIP(ipStr).To4()
		if dstIP == nil {
			return synDiscoveryResult{}, fmt.Errorf("raw SYN scan only supports IPv4 (got %q)", ipStr)
		}
		dstIPs[i] = dstIP
	}
	for i, ipStr := range ips {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		dstIP := dstIPs[i]
		var hostOnOpen func(int)
		if onOpen != nil {
			ip := ipStr
			hostOnOpen = func(port int) { onOpen(ip, port) }
		}
		openPorts, closedPorts, unverifiedPorts, err := scanHostRawSYN(ctx, dstIP, ports, initialRate, hostOnOpen)
		if err != nil {
			return synDiscoveryResult{}, err
		}
		for p := range openPorts {
			res.open[ipPort{ip: ipStr, port: p}] = struct{}{}
		}
		for p := range closedPorts {
			if _, ok := openPorts[p]; !ok {
				res.closed[ipPort{ip: ipStr, port: p}] = struct{}{}
			}
		}
		for p := range unverifiedPorts {
			if _, ok := openPorts[p]; !ok {
				res.unverified[ipPort{ip: ipStr, port: p}] = struct{}{}
			}
		}
	}
	return res, nil
}

func localIPv4For(dst net.IP) (net.IP, error) {
	conn, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "80"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP.To4() == nil {
		return nil, errors.New("failed to determine local IPv4 address")
	}
	return addr.IP.To4(), nil
}

func randUint16Range(min, max uint16) uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint16(b[:])
	return min + (v % (max - min + 1))
}

func randUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func buildTCPSYN(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32) []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], srcPort)
	binary.BigEndian.PutUint16(pkt[2:4], dstPort)
	binary.BigEndian.PutUint32(pkt[4:8], seq)
	// Ack = 0
	pkt[12] = 5 << 4 // Data offset = 5 (20 bytes)
	pkt[13] = 0x02   // SYN
	binary.BigEndian.PutUint16(pkt[14:16], 65535)
	// Checksum with IPv4 pseudo-header
	csum := tcpChecksum(srcIP, dstIP, pkt)
	binary.BigEndian.PutUint16(pkt[16:18], csum)
	return pkt
}

func tcpChecksum(srcIP, dstIP net.IP, tcp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(syscall.IPPROTO_TCP)
	sum += uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func scanHostRawSYN(ctx context.Context, dstIP net.IP, ports []int, initialRate int, onOpen func(port int)) (map[int]struct{}, map[int]struct{}, map[int]struct{}, error) {
	srcIP, err := localIPv4For(dstIP)
	if err != nil {
		return nil, nil, nil, err
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open raw TCP socket: %w", err)
	}
	defer syscall.Close(fd)

	// Set a short receive timeout so the reader goroutine checks ctx.Done() promptly.
	tv := syscall.Timeval{Sec: 0, Usec: 100000} // 100ms
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	srcPort := randUint16Range(40000, 50000)
	baseSeq := randUint32()

	var (
		mu            sync.Mutex
		openPorts     = make(map[int]struct{})
		closedPorts   = make(map[int]struct{})
		canaryPort    int
		canarySrcPort uint16
		canaryCh      = make(chan struct{}, 8)
		doneReader    = make(chan struct{})
	)

	readerCtx, cancelReader := context.WithCancel(ctx)
	defer func() {
		cancelReader()
		<-doneReader
	}()

	go func() {
		defer close(doneReader)
		buf := make([]byte, 4096)
		for readerCtx.Err() == nil {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			if n < 20 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || n < ihl+20 {
				continue
			}
			// Verify source IP matches target.
			if buf[12] != dstIP[0] || buf[13] != dstIP[1] || buf[14] != dstIP[2] || buf[15] != dstIP[3] {
				continue
			}
			tcp := buf[ihl:n]
			rSrcPort := int(binary.BigEndian.Uint16(tcp[0:2]))
			rDstPort := binary.BigEndian.Uint16(tcp[2:4])
			flags := tcp[13]
			// SYN (0x02) + ACK (0x10) or RST (0x04)
			if (flags & 0x12) == 0x12 {
				mu.Lock()
				isScanPort := rDstPort == srcPort
				isCanaryReply := canarySrcPort != 0 && rDstPort == canarySrcPort && rSrcPort == canaryPort
				newlyOpen := false
				if isScanPort {
					if _, seen := openPorts[rSrcPort]; !seen {
						newlyOpen = true
					}
					openPorts[rSrcPort] = struct{}{}
					if canaryPort == 0 {
						canaryPort = rSrcPort
					}
				}
				mu.Unlock()
				if newlyOpen && onOpen != nil {
					onOpen(rSrcPort)
				}
				if isCanaryReply {
					select {
					case canaryCh <- struct{}{}:
					default:
					}
				}
			} else if (flags&0x04) != 0 && rDstPort == srcPort {
				mu.Lock()
				closedPorts[rSrcPort] = struct{}{}
				mu.Unlock()
			}
		}
	}()

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], dstIP)

	sendSYNFrom := func(sp uint16, port int) error {
		sa.Port = port
		pkt := buildTCPSYN(srcIP, dstIP, sp, uint16(port), baseSeq+uint32(port))
		return syscall.Sendto(fd, pkt, 0, &sa)
	}

	sendSYN := func(port int) error {
		return sendSYNFrom(srcPort, port)
	}

	probeCanary := func(cp int) bool {
		// Use a fresh ephemeral source port on every canary probe so stateful
		// NAT/conntrack cannot mask new-connection drops via an existing entry.
		csp := randUint16Range(50001, 60000)
		mu.Lock()
		canarySrcPort = csp
		mu.Unlock()
		// Drain stale signals.
		for {
			select {
			case <-canaryCh:
			default:
				goto drained
			}
		}
	drained:
		if ctx.Err() != nil {
			return false
		}
		_ = sendSYNFrom(csp, cp)
		select {
		case <-canaryCh:
			return true
		case <-time.After(600 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
		return false
	}

	waitForCanaryRecovery := func(cp int) bool {
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return false
			}
			select {
			case <-time.After(5 * time.Second):
			case <-ctx.Done():
				return false
			}
			if probeCanary(cp) {
				return true
			}
		}
		return false
	}

	const (
		windowSize = 4096
		minRate    = 200
		maxReplays = 2
	)
	currentRate := initialRate
	if currentRate < minRate {
		currentRate = minRate
	}

	unverified := make(map[int]struct{})
	verifiedIdx := 0
	idx := 0
	replaysForWindow := 0

	for idx < len(ports) {
		if ctx.Err() != nil {
			return openPorts, closedPorts, unverified, ctx.Err()
		}
		interval := time.Second / time.Duration(currentRate)
		if interval < 100*time.Microsecond {
			interval = 100 * time.Microsecond
		}
		windowEnd := idx + windowSize
		if windowEnd > len(ports) {
			windowEnd = len(ports)
		}

		// Fast single SYN pass per window; any port that gives neither SYN-ACK
		// nor RST is verified in Phase 2 by the slow TCP connect pass.
		nextSend := time.Now()
		for i := idx; i < windowEnd; i++ {
			if ctx.Err() != nil {
				return openPorts, closedPorts, unverified, ctx.Err()
			}
			if now := time.Now(); now.Before(nextSend) {
				time.Sleep(nextSend.Sub(now))
			}
			_ = sendSYN(ports[i])
			nextSend = nextSend.Add(interval)
		}

		// Brief settle wait for in-flight SYN-ACKs from this window (4096 ports -> 16 windows total).
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return openPorts, closedPorts, unverified, ctx.Err()
		}

		mu.Lock()
		cp := canaryPort
		mu.Unlock()

		if cp > 0 {
			if probeCanary(cp) {
				verifiedIdx = windowEnd
				idx = windowEnd
				replaysForWindow = 0
			} else if replaysForWindow < maxReplays {
				// Drop window detected! Back off, wait for recovery, and replay unverified window.
				replaysForWindow++
				if currentRate > minRate {
					currentRate = currentRate * 2 / 3
					if currentRate < minRate {
						currentRate = minRate
					}
				}
				if !waitForCanaryRecovery(cp) {
					if ctx.Err() != nil {
						return openPorts, closedPorts, unverified, ctx.Err()
					}
					// Recovery timed out: mark remaining ports in this window unverified.
					for i := verifiedIdx; i < windowEnd; i++ {
						unverified[ports[i]] = struct{}{}
					}
					verifiedIdx = windowEnd
					idx = windowEnd
					replaysForWindow = 0
					continue
				}
				idx = verifiedIdx
			} else {
				// Could not verify this window after maxReplays: mark ports unverified
				// instead of silently reporting them as closed.
				for i := verifiedIdx; i < windowEnd; i++ {
					unverified[ports[i]] = struct{}{}
				}
				verifiedIdx = windowEnd
				idx = windowEnd
				replaysForWindow = 0
			}
		} else {
			verifiedIdx = windowEnd
			idx = windowEnd
		}
	}

	// Final tail wait for any late SYN-ACKs.
	select {
	case <-time.After(500 * time.Millisecond):
	case <-ctx.Done():
	}

	mu.Lock()
	result := make(map[int]struct{}, len(openPorts))
	for p := range openPorts {
		result[p] = struct{}{}
	}
	closed := make(map[int]struct{}, len(closedPorts))
	for p := range closedPorts {
		closed[p] = struct{}{}
	}
	mu.Unlock()
	return result, closed, unverified, nil
}
