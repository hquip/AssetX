package portscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// serviceProbe is deliberately small: it enriches an already-open TCP result
// with protocol metadata without sending application data such as credentials,
// queries, or form submissions.
type serviceProbe struct {
	Service        string
	Protocol       string
	ServiceVersion string
	Confidence     float64
	HTTPStatus     int
	HTTPServer     string
	TLSVersion     string
	TLSSubject     string
	TLSIssuer      string
	TLSSANs        []string
}

func classifyBanner(port int, banner string) (service, protocol string) {
	service = wellKnownService(port)
	lower := strings.ToLower(strings.TrimSpace(banner))
	switch {
	case strings.HasPrefix(lower, "ssh-"):
		return "ssh", "ssh"
	case strings.HasPrefix(lower, "http/"):
		return "http", "http"
	case strings.Contains(lower, "ftp") && (strings.HasPrefix(lower, "220") || strings.Contains(lower, "welcome")):
		return "ftp", "ftp"
	case strings.Contains(lower, "smtp") || strings.Contains(lower, "esmtp"):
		return "smtp", "smtp"
	case strings.HasPrefix(lower, "+ok"):
		return "pop3", "pop3"
	case strings.HasPrefix(lower, "* ok"):
		return "imap", "imap"
	case strings.Contains(lower, "redis") || strings.Contains(lower, "+pong"):
		return "redis", "redis"
	case strings.Contains(lower, "postgres") || strings.Contains(lower, "postgresql"):
		return "postgres", "postgres"
	case strings.Contains(lower, "mongodb"):
		return "mongodb", "mongodb"
	case strings.Contains(lower, "docker"):
		return "docker", "docker"
	}
	return service, ""
}

func (s *Scanner) detectService(ctx context.Context, host, ip string, port int, current string) serviceProbe {
	if isLikelyTLSPort(port, current) {
		if result, ok := s.probeTLS(ctx, host, ip, port, current); ok {
			return result
		}
	}
	if isLikelyHTTPPort(port, current) {
		if result, ok := s.probeHTTP(ctx, host, ip, port, current); ok {
			return result
		}
	}
	// The following probes are small, read-only protocol handshakes. They are
	// used only after a TCP connect succeeded and never carry credentials or
	// state-changing commands.
	switch strings.ToLower(current) {
	case "redis":
		if result, ok := s.probeApplication(ctx, host, ip, port, []byte("PING\r\n"), "PONG", "redis"); ok {
			return result
		}
	case "postgres":
		// PostgreSQL SSLRequest asks only whether TLS is supported.
		if result, ok := s.probeApplication(ctx, host, ip, port, []byte{0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f}, "S", "postgres"); ok {
			return result
		}
	case "mongodb":
		// MongoDB commonly returns a protocol error to a short invalid frame;
		// retain the well-known service label without sending a query.
		return serviceProbe{Service: current, Protocol: "mongodb", Confidence: 0.3}
	case "mysql":
		return serviceProbe{Service: current, Protocol: "mysql", Confidence: 0.35}
	case "smb":
		return serviceProbe{Service: current, Protocol: "smb", Confidence: 0.25}
	case "rdp":
		payload := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
		if result, ok := s.probeBinaryPrefix(ctx, ip, port, payload, []byte{0x03, 0x00}, "rdp"); ok {
			return result
		}
		return serviceProbe{Service: current, Protocol: "rdp", Confidence: 0.25}
	case "kubernetes-api", "kubelet":
		return serviceProbe{Service: current, Protocol: "http", Confidence: 0.35}
	}
	return serviceProbe{}
}

func isLikelyTLSPort(port int, service string) bool {
	if port == 443 || port == 8443 || port == 9443 || port == 10443 || strings.HasSuffix(strconv.Itoa(port), "443") {
		return true
	}
	lower := strings.ToLower(service)
	switch lower {
	case "smtps", "ftps", "imaps", "pop3s", "ldaps", "nntps", "docker-tls", "oracle-tns-ssl":
		return true
	}
	return lower == "" || strings.Contains(lower, "https") || strings.HasSuffix(lower, "-ssl") || strings.Contains(lower, "tls")
}

func isLikelyHTTPPort(port int, service string) bool {
	lower := strings.ToLower(service)
	if strings.Contains(lower, "http") || lower == "grafana" || lower == "kibana" || lower == "prometheus" || lower == "webmin" || lower == "couchdb" || lower == "influxdb" || lower == "docker" || lower == "kubernetes-api" || lower == "kubelet" || lower == "elasticsearch" || lower == "consul" || lower == "vault" {
		return true
	}
	// An unknown open port is worth one safe HEAD probe. This catches services
	// deployed on custom ports while banner-silent SSH/database ports are still
	// protected by the known service mapping above.
	return lower == ""
}

func (s *Scanner) probeTLS(ctx context.Context, host, ip string, port int, current string) (serviceProbe, bool) {
	conn, err := dialWithCtx(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), s.cfg.ServiceProbeTimeout)
	if err != nil {
		return serviceProbe{}, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(deadlineFromNow(s.cfg.ServiceProbeTimeout))
	serverName := strings.Trim(host, "[]")
	if net.ParseIP(serverName) != nil {
		serverName = ""
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // reconnaissance records the certificate even when invalid
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return serviceProbe{}, false
	}
	state := tlsConn.ConnectionState()
	out := serviceProbe{Protocol: "tls", Service: current, Confidence: 0.98}
	if out.Service == "" || strings.Contains(strings.ToLower(out.Service), "http") {
		out.Service = "https"
	}
	out.TLSVersion = tlsVersionName(state.Version)
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		out.TLSSubject = cert.Subject.String()
		out.TLSIssuer = cert.Issuer.String()
		out.TLSSANs = append([]string(nil), cert.DNSNames...)
		out.ServiceVersion = out.TLSVersion
	}
	return out, true
}

func (s *Scanner) probeHTTP(ctx context.Context, host, ip string, port int, current string) (serviceProbe, bool) {
	conn, err := dialWithCtx(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), s.cfg.ServiceProbeTimeout)
	if err != nil {
		return serviceProbe{}, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(deadlineFromNow(s.cfg.ServiceProbeTimeout))
	hostHeader := strings.TrimSpace(host)
	if hostHeader == "" {
		hostHeader = ip
	}
	hostHeader = strings.NewReplacer("\r", "", "\n", "").Replace(hostHeader)
	if strings.Contains(hostHeader, ":") && !strings.HasPrefix(hostHeader, "[") {
		hostHeader = "[" + hostHeader + "]"
	}
	request := fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: GhostPortScan/1.0\r\nConnection: close\r\n\r\n", hostHeader)
	if _, err := conn.Write([]byte(request)); err != nil {
		return serviceProbe{}, false
	}
	reader := bufio.NewReader(conn)
	var firstLine string
	server := ""
	readBytes := 0
	for {
		line, err := reader.ReadString('\n')
		readBytes += len(line)
		if readBytes > s.cfg.ServiceProbeMaxBytes {
			return serviceProbe{}, false
		}
		line = strings.TrimRight(line, "\r\n")
		if firstLine == "" {
			firstLine = line
		} else if i := strings.IndexByte(line, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(line[:i]), "server") {
			server = strings.TrimSpace(line[i+1:])
		}
		if line == "" || err != nil {
			break
		}
	}
	parts := strings.Fields(firstLine)
	if len(parts) < 2 || !strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP/") {
		return serviceProbe{}, false
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil || status < 100 || status > 999 {
		return serviceProbe{}, false
	}
	service := strings.TrimSpace(current)
	if service == "" || strings.Contains(strings.ToLower(service), "http") {
		service = "http"
	}
	return serviceProbe{Service: service, Protocol: "http", HTTPStatus: status, HTTPServer: server, ServiceVersion: server, Confidence: 0.96}, true
}

func (s *Scanner) probeApplication(ctx context.Context, host, ip string, port int, payload []byte, marker, service string) (serviceProbe, bool) {
	conn, err := dialWithCtx(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), s.cfg.ServiceProbeTimeout)
	if err != nil {
		return serviceProbe{}, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(deadlineFromNow(s.cfg.ServiceProbeTimeout))
	if _, err := conn.Write(payload); err != nil {
		return serviceProbe{}, false
	}
	buf := make([]byte, s.cfg.ServiceProbeMaxBytes)
	n, err := conn.Read(buf)
	if n <= 0 || err != nil && !isTimeout(err) {
		return serviceProbe{}, false
	}
	text := strings.ToLower(cleanPrintable(buf[:n]))
	if !strings.Contains(text, strings.ToLower(marker)) {
		return serviceProbe{}, false
	}
	return serviceProbe{Service: service, Protocol: service, Confidence: 0.9, ServiceVersion: extractVersion(text)}, true
}

func (s *Scanner) probeBinaryPrefix(ctx context.Context, ip string, port int, payload, prefix []byte, service string) (serviceProbe, bool) {
	conn, err := dialWithCtx(ctx, net.JoinHostPort(ip, strconv.Itoa(port)), s.cfg.ServiceProbeTimeout)
	if err != nil {
		return serviceProbe{}, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(deadlineFromNow(s.cfg.ServiceProbeTimeout))
	if _, err := conn.Write(payload); err != nil {
		return serviceProbe{}, false
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n < len(prefix) || err != nil && !isTimeout(err) {
		return serviceProbe{}, false
	}
	for i := range prefix {
		if buf[i] != prefix[i] {
			return serviceProbe{}, false
		}
	}
	return serviceProbe{Service: service, Protocol: service, Confidence: 0.94}, true
}

func bannerConfidence(protocol, service, banner string) float64 {
	if protocol != "" {
		return 0.95
	}
	if banner != "" && service != "" {
		return 0.65
	}
	if service != "" {
		return 0.25
	}
	return 0.1
}

func serviceVersionFor(service, banner string) string {
	if banner == "" {
		return ""
	}
	if version := extractVersion(banner); version != "" {
		return version
	}
	return ""
}

func extractVersion(value string) string {
	fields := strings.Fields(strings.TrimSpace(value))
	for _, field := range fields {
		field = strings.Trim(field, "()[],:;")
		if len(field) >= 3 && strings.Contains(field, ".") {
			digits := 0
			for _, r := range field {
				if r >= '0' && r <= '9' {
					digits++
				}
			}
			if digits >= 2 {
				return field
			}
		}
	}
	return ""
}

func inferOS(result *Result) (string, float64) {
	if result == nil {
		return "", 0
	}
	value := strings.ToLower(strings.Join([]string{result.Service, result.Protocol, result.Banner, result.HTTPServer, result.TLSIssuer}, " "))
	switch {
	case strings.Contains(value, "microsoft"), strings.Contains(value, "windows"), result.Protocol == "rdp", result.Protocol == "smb":
		return "Windows", 0.82
	case strings.Contains(value, "ubuntu"):
		return "Linux (Ubuntu)", 0.88
	case strings.Contains(value, "debian"):
		return "Linux (Debian)", 0.88
	case strings.Contains(value, "centos"), strings.Contains(value, "red hat"), strings.Contains(value, "rhel"):
		return "Linux (RHEL family)", 0.86
	case strings.Contains(value, "freebsd"):
		return "FreeBSD", 0.86
	case strings.Contains(value, "darwin"), strings.Contains(value, "macos"), strings.Contains(value, "apple"):
		return "macOS", 0.78
	case result.Protocol == "ssh":
		return "Unix-like", 0.4
	}
	return "", 0
}

func deadlineFromNow(timeout time.Duration) time.Time {
	return time.Now().Add(timeout)
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return ""
	}
}
