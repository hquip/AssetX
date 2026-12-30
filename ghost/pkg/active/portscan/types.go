// Package portscan provides a TCP/UDP port scanner with banner grabbing,
// nmap top-N port presets, per-host concurrency limiting and adaptive concurrency.
//
// Design choices:
//   - Portable TCP connect and UDP datagram scans. Raw SYN scans remain an
//     explicit Npcap/external-backend capability rather than changing the
//     default socket behavior.
//   - Per-host concurrency cap: each target IP/host is limited to a maximum of
//     N simultaneous open connections to avoid tripping SYN-flood mitigations
//     that would otherwise cause every subsequent port to RST.
//   - The first attempt and any retry each wait up to 1.5s by default.
//   - Banner grab: optional. When enabled, the scanner reads up to 256 bytes
//     for a brief window after connect; many services (SSH, FTP, SMTP, MySQL,
//     Redis MOTD-on-AUTH) volunteer a banner immediately, others stay silent.
package portscan

import (
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

const (
	DefaultConcurrency        = 500
	DefaultPerHostConcurrency = 100
	DefaultTimeout            = 1500 * time.Millisecond
	DefaultRetryTimeout       = 1500 * time.Millisecond
	DefaultRetryPerPort       = 1
	DefaultSynRate            = 1000
	DefaultNaabuPath          = "naabu"

	ScanTypeAuto    = "auto"
	ScanTypeSYN     = "syn"
	ScanTypeConnect = "connect"
)

// Config tunes a port-scan run. The zero value gets sane defaults via Normalize.
type Config struct {
	// Protocol selects the transports to scan: tcp (default), udp, or both.
	// Protocols is accepted as an equivalent multi-value form for API callers.
	Protocol  string   `json:"protocol" yaml:"protocol"`
	Protocols []string `json:"protocols" yaml:"protocols"`
	// Ports is the explicit list of TCP port numbers to scan. If empty,
	// PortPreset / PortRange are consulted. The list will be deduped + sorted.
	Ports []int `json:"ports" yaml:"ports"`
	// PortPreset selects an embedded list. Recognised values:
	//   "top100"   - nmap top-100 by frequency (default)
	//   "top1000"  - nmap top-1000 by frequency
	//   "web"      - common HTTP/HTTPS and web management ports
	//   "services" - common database, middleware and management ports
	//   "all"      - every port 1..65535 (slow!)
	//   ""         - empty == top100
	PortPreset string `json:"port_preset" yaml:"port_preset"`
	// PortRange is a textual port spec like "80,443,8000-8100,9200".
	// When non-empty it overrides PortPreset.
	PortRange string `json:"port_range" yaml:"port_range"`
	// ExcludePorts and ExcludePortRange remove ports after preset/range
	// expansion. This is useful for known-safe exclusions in large scans.
	ExcludePorts     []int  `json:"exclude_ports" yaml:"exclude_ports"`
	ExcludePortRange string `json:"exclude_port_range" yaml:"exclude_port_range"`
	// ExcludeIPs accepts exact IPs, host names, and CIDR ranges.
	ExcludeIPs []string `json:"exclude_ips" yaml:"exclude_ips"`
	// MaxIPs bounds CIDR expansion and the total resolved address set.
	MaxIPs int `json:"max_ips" yaml:"max_ips"`
	// Concurrency caps the total number of in-flight TCP connect attempts
	// across all targets. Defaults to 500.
	Concurrency int `json:"concurrency" yaml:"concurrency"`
	// AdaptiveConcurrency adjusts the worker gate based on transport errors,
	// not remote port states. MaxConcurrency defaults to Concurrency.
	AdaptiveConcurrency bool `json:"adaptive_concurrency" yaml:"adaptive_concurrency"`
	MinConcurrency      int  `json:"min_concurrency" yaml:"min_concurrency"`
	MaxConcurrency      int  `json:"max_concurrency" yaml:"max_concurrency"`
	// PerHostConcurrency caps simultaneous connections to a single target.
	// Critical for avoiding RST cascades from SYN-flood mitigations.
	// Defaults to 100.
	PerHostConcurrency int `json:"per_host_concurrency" yaml:"per_host_concurrency"`
	// Timeout is the first-attempt connection timeout. Defaults to 1.5s.
	Timeout time.Duration `json:"timeout" yaml:"timeout"`
	// RetryTimeout is the timeout used for retry attempts. Defaults to 1.5s.
	RetryTimeout time.Duration `json:"retry_timeout" yaml:"retry_timeout"`
	// RetryPerPort is the number of retries on transient errors. Zero disables
	// retries; CLI and HTTP callers use DefaultRetryPerPort when unspecified.
	RetryPerPort int `json:"retry_per_port" yaml:"retry_per_port"`
	// GrabBanner enables banner grabbing on open ports. Defaults to true.
	GrabBanner bool `json:"grab_banner" yaml:"grab_banner"`
	// BannerTimeout caps how long we wait for unsolicited banner bytes.
	// Defaults to 1500ms.
	BannerTimeout time.Duration `json:"banner_timeout" yaml:"banner_timeout"`
	// BannerMaxBytes caps the banner read length. Defaults to 256.
	BannerMaxBytes int `json:"banner_max_bytes" yaml:"banner_max_bytes"`
	// ServiceDetection enables lightweight protocol probes on open TCP ports.
	// HTTP uses HEAD and TLS performs a handshake; no application payloads are
	// submitted. Defaults to false for callers that only want connect scans.
	ServiceDetection bool `json:"service_detection" yaml:"service_detection"`
	// OSFingerprint enables conservative OS hints derived from banners and
	// remote-administration protocol fingerprints.
	OSFingerprint bool `json:"os_fingerprint" yaml:"os_fingerprint"`
	// ServiceProbeTimeout is the timeout for each protocol probe. Defaults to 2s.
	ServiceProbeTimeout time.Duration `json:"service_probe_timeout" yaml:"service_probe_timeout"`
	// ServiceProbeMaxBytes caps the response headers retained by protocol probes.
	// Defaults to 4096 bytes.
	ServiceProbeMaxBytes int `json:"service_probe_max_bytes" yaml:"service_probe_max_bytes"`
	// IncludeNonOpen is only a reporting hint. RunReport always returns every
	// completed attempt; callers can filter closed/filtered records when they
	// need the legacy open-only view.
	IncludeNonOpen bool `json:"include_non_open" yaml:"include_non_open"`
	// UDPReadMaxBytes bounds the response retained from a UDP probe.
	UDPReadMaxBytes int `json:"udp_read_max_bytes" yaml:"udp_read_max_bytes"`
	// ResumeKeys contains completed transport|ip|port keys from a previous
	// partial run. Recovered scans omit those jobs.
	ResumeKeys []string `json:"resume_keys" yaml:"resume_keys"`
	// ResumeResults carries the deterministic results represented by ResumeKeys.
	// They are included in the final report and aggregate statistics, while
	// transient results (timeouts/filtered/reset) are deliberately re-probed.
	// It is an internal recovery field and is never treated as user config.
	ResumeResults []*Result `json:"-" yaml:"-"`
	// SkipResolve disables DNS resolution; useful when caller already
	// resolved targets to IP literals. Defaults to false.
	SkipResolve bool `json:"skip_resolve" yaml:"skip_resolve"`
	// ScanType selects the TCP discovery engine: "auto" (default, SYN via
	// naabu when raw-socket privileges and binary are available, otherwise
	// TCP connect), "syn" (prefer SYN with fallback), or "connect" (always
	// use portable TCP connect).
	ScanType string `json:"scan_type" yaml:"scan_type"`
	// SynRate caps packets per second passed to naabu (-rate). Defaults to
	// DefaultSynRate (1000).
	SynRate int `json:"syn_rate" yaml:"syn_rate"`
	// NaabuPath overrides the naabu executable path (default "naabu").
	NaabuPath string `json:"naabu_path" yaml:"naabu_path"`
}

// Normalize fills in defaults for unset fields.
func (c *Config) Normalize() {
	if strings.TrimSpace(c.Protocol) == "" && len(c.Protocols) == 0 {
		c.Protocol = "tcp"
	}
	if c.Protocol == "" && len(c.Protocols) > 0 {
		c.Protocol = strings.Join(c.Protocols, ",")
	}
	if c.Concurrency <= 0 {
		c.Concurrency = DefaultConcurrency
	}
	if c.MaxConcurrency <= 0 {
		c.MaxConcurrency = c.Concurrency
	}
	if c.MaxConcurrency < c.Concurrency {
		c.MaxConcurrency = c.Concurrency
	}
	if c.PerHostConcurrency <= 0 {
		c.PerHostConcurrency = DefaultPerHostConcurrency
	}
	if c.MinConcurrency <= 0 {
		c.MinConcurrency = min(50, max(1, c.Concurrency/4))
	}
	if c.MinConcurrency > c.MaxConcurrency {
		c.MinConcurrency = c.MaxConcurrency
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = 65536
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.RetryTimeout <= 0 {
		c.RetryTimeout = DefaultRetryTimeout
	}
	if c.RetryPerPort < 0 {
		c.RetryPerPort = 0
	}
	if c.BannerTimeout <= 0 {
		c.BannerTimeout = 1500 * time.Millisecond
	}
	if c.BannerMaxBytes <= 0 {
		c.BannerMaxBytes = 256
	}
	if c.ServiceProbeTimeout <= 0 {
		c.ServiceProbeTimeout = 2 * time.Second
	}
	if c.ServiceProbeMaxBytes <= 0 {
		c.ServiceProbeMaxBytes = 4096
	}
	if c.UDPReadMaxBytes <= 0 {
		c.UDPReadMaxBytes = 2048
	}
	if c.PortPreset == "" && len(c.Ports) == 0 && c.PortRange == "" {
		c.PortPreset = "top100"
	}
	c.ScanType = strings.ToLower(strings.TrimSpace(c.ScanType))
	if c.ScanType == "" {
		c.ScanType = ScanTypeAuto
	}
	if c.SynRate <= 0 {
		c.SynRate = DefaultSynRate
	}
	if strings.TrimSpace(c.NaabuPath) == "" {
		c.NaabuPath = DefaultNaabuPath
	}
}

// Port states are intentionally explicit so a report can distinguish a
// deterministic closed port from a timeout that may actually be filtered.
const (
	StateOpen         = "open"
	StateClosed       = "closed"
	StateFiltered     = "filtered"
	StateTimeout      = "timeout"
	StateReset        = "reset"
	StateOpenFiltered = "open|filtered"
	StateError        = "error"
)

// ScanStats is the aggregate result of all completed transport/port jobs.
type ScanStats struct {
	Total              int     `json:"total"`
	Completed          int     `json:"completed"`
	Open               int     `json:"open"`
	Closed             int     `json:"closed"`
	Filtered           int     `json:"filtered"`
	Timeout            int     `json:"timeout"`
	Reset              int     `json:"reset"`
	OpenFiltered       int     `json:"open_filtered"`
	Errors             int     `json:"errors"`
	Canceled           int     `json:"canceled"`
	Skipped            int     `json:"skipped"`
	CurrentConcurrency int     `json:"current_concurrency"`
	AverageRate        float64 `json:"average_rate"`
}

// HostSummary merges IPv4 and IPv6 observations for one logical target while
// retaining the detailed per-IP records in ScanReport.Results.
type HostSummary struct {
	Target     string         `json:"target"`
	IPs        []string       `json:"ips"`
	OpenPorts  []int          `json:"open_ports"`
	Transports map[string]int `json:"transports"`
	States     map[string]int `json:"states"`
}

// ScanReport is the resumable/reporting form of a scan. Results contains one
// record for every completed attempt, including closed and timed-out ports.
type ScanReport struct {
	Results        []*Result     `json:"results"`
	Hosts          []HostSummary `json:"hosts"`
	Stats          ScanStats     `json:"stats"`
	StartedAt      time.Time     `json:"started_at"`
	FinishedAt     time.Time     `json:"finished_at"`
	DurationMS     int64         `json:"duration_ms"`
	Canceled       bool          `json:"canceled"`
	Incomplete     bool          `json:"incomplete,omitempty"`
	ScanType       string        `json:"scan_type,omitempty"`
	FallbackReason string        `json:"fallback_reason,omitempty"`
}

// ProgressEvent is emitted by RunReport after each completed attempt.
type ProgressEvent struct {
	Done   int       `json:"done"`
	Total  int       `json:"total"`
	Result *Result   `json:"result,omitempty"`
	Stats  ScanStats `json:"stats"`
	Rate   float64   `json:"rate"`
}

// ReportProgressFunc receives incremental scan progress.
type ReportProgressFunc func(ProgressEvent)

// Result describes a single open port discovery.
type Result struct {
	// Target is the original input string the user supplied (host or IP).
	Target string `json:"target"`
	// IP is the resolved IPv4/IPv6 address actually probed.
	IP string `json:"ip"`
	// Port is the open TCP port.
	Port int `json:"port"`
	// Transport is tcp or udp.
	Transport string `json:"transport"`
	// State is one of StateOpen, StateClosed, StateFiltered, StateTimeout,
	// StateReset, StateOpenFiltered, or StateError.
	State string `json:"state"`
	Error string `json:"error,omitempty"`
	// Service is the well-known service name guessed from the port number
	// (e.g. "http", "ssh"). Empty when the port is not in the IANA table.
	Service string `json:"service,omitempty"`
	// Banner is the first up to BannerMaxBytes received after connect, with
	// non-printable bytes replaced. Empty when GrabBanner is false or the
	// service stayed silent.
	Banner string `json:"banner,omitempty"`
	// LatencyMS records connect latency in milliseconds.
	LatencyMS int64 `json:"latency_ms"`
	// Attempts is how many TCP connect attempts were needed before success.
	Attempts int `json:"attempts"`
	// Protocol is the protocol observed by a lightweight service probe.
	Protocol string `json:"protocol,omitempty"`
	// HTTPStatus and HTTPServer are populated when an HTTP response is observed.
	HTTPStatus int    `json:"http_status,omitempty"`
	HTTPServer string `json:"http_server,omitempty"`
	// TLSVersion and certificate fields are populated after a TLS handshake.
	TLSVersion string   `json:"tls_version,omitempty"`
	TLSSubject string   `json:"tls_subject,omitempty"`
	TLSIssuer  string   `json:"tls_issuer,omitempty"`
	TLSSANs    []string `json:"tls_sans,omitempty"`
	// ServiceVersion and Confidence are best-effort fingerprints. Confidence
	// is in [0,1] and is deliberately separate from a vulnerability claim.
	ServiceVersion string  `json:"service_version,omitempty"`
	Confidence     float64 `json:"confidence,omitempty"`
	OSGuess        string  `json:"os_guess,omitempty"`
	OSConfidence   float64 `json:"os_confidence,omitempty"`
}

// ToAsset converts the open-port result to a *models.Asset for session storage.
func (r *Result) ToAsset() *models.Asset {
	a := models.NewAsset()
	a.IP = r.IP
	a.Domain = r.Target
	a.Host = r.Target
	a.Source = "portscan"
	a.Protocol = r.Protocol
	a.Service = r.Service
	a.Server = r.HTTPServer
	if r.HTTPStatus > 0 {
		a.Raw = map[string]string{"http_status": itoa(r.HTTPStatus)}
	} else {
		a.Raw = map[string]string{}
	}
	if r.TLSSubject != "" {
		a.CertSubject = r.TLSSubject
	}
	if r.TLSIssuer != "" {
		a.CertIssuer = r.TLSIssuer
	}
	if len(r.TLSSANs) > 0 {
		a.CertDomains = append([]string(nil), r.TLSSANs...)
	}
	a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
	raw := a.Raw
	raw["port"] = itoa(r.Port)
	if r.Protocol != "" {
		raw["protocol"] = r.Protocol
	}
	if r.Service != "" {
		raw["service"] = r.Service
	}
	if r.Transport != "" {
		raw["transport"] = r.Transport
	}
	if r.State != "" {
		raw["state"] = r.State
	}
	if r.ServiceVersion != "" {
		raw["service_version"] = r.ServiceVersion
	}
	if r.Banner != "" {
		raw["banner"] = r.Banner
	}
	if r.LatencyMS > 0 {
		raw["latency_ms"] = itoa(int(r.LatencyMS))
	}
	a.Raw = raw
	return a
}

// itoa is strconv.Itoa without the import dependency from this small file.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
