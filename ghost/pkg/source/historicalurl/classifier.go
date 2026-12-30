// Package historicalurl classifies passive archive records before an
// expensive historical-content fetch is scheduled.
package historicalurl

import (
	"mime"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultKeepThreshold is the minimum score retained by Classify.
const DefaultKeepThreshold = 50

// Category is a stable, machine-readable historical URL category.
type Category string

const (
	CategoryUnknown       Category = "unknown"
	CategoryNoise         Category = "noise"
	CategoryJavaScript    Category = "javascript"
	CategorySourceMap     Category = "source_map"
	CategoryManifest      Category = "manifest"
	CategoryAPI           Category = "api"
	CategoryGraphQL       Category = "graphql"
	CategoryAuth          Category = "auth"
	CategoryAdmin         Category = "admin"
	CategoryUpload        Category = "upload"
	CategoryParameterized Category = "parameterized"
)

// Reason explains why a record was retained, scored, or filtered.
type Reason string

const (
	ReasonInvalidURL             Reason = "invalid_url"
	ReasonImageResource          Reason = "image_resource"
	ReasonStylesheetResource     Reason = "stylesheet_resource"
	ReasonFontResource           Reason = "font_resource"
	ReasonMediaResource          Reason = "media_resource"
	ReasonBinaryResource         Reason = "binary_resource"
	ReasonAdvertisingOrAnalytics Reason = "advertising_or_analytics"
	ReasonPublicLibrary          Reason = "public_library"
	ReasonNoContentStatus        Reason = "no_content_status"
	ReasonLowValue               Reason = "low_value"
	ReasonDuplicateURLDigest     Reason = "duplicate_url_digest"

	ReasonJavaScript       Reason = "javascript"
	ReasonSourceMap        Reason = "source_map"
	ReasonManifest         Reason = "manifest"
	ReasonAPIPath          Reason = "api_path"
	ReasonGraphQLPath      Reason = "graphql_path"
	ReasonAuthPath         Reason = "auth_path"
	ReasonAdminPath        Reason = "admin_path"
	ReasonUploadPath       Reason = "upload_path"
	ReasonQueryParameters  Reason = "query_parameters"
	ReasonSensitiveParam   Reason = "sensitive_parameter"
	ReasonBusinessScript   Reason = "business_script_name"
	ReasonHashedChunk      Reason = "hashed_chunk"
	ReasonJavaScriptMIME   Reason = "javascript_mime"
	ReasonStructuredMIME   Reason = "structured_mime"
	ReasonSuccessStatus    Reason = "success_status"
	ReasonRestrictedStatus Reason = "restricted_status"
	ReasonRedirectStatus   Reason = "redirect_status"
	ReasonClientError      Reason = "client_error_status"
	ReasonServerError      Reason = "server_error_status"
	ReasonUnknownStatus    Reason = "unknown_status"
	ReasonMIMEMismatch     Reason = "mime_mismatch"
	ReasonTimestampValid   Reason = "timestamp_valid"
	ReasonTimestampInvalid Reason = "timestamp_invalid"
	ReasonDigestPresent    Reason = "digest_present"
)

// Candidate is the metadata returned by an archive index such as Wayback CDX.
// URL should be the original URL, although raw web.archive.org snapshot URLs
// are also accepted and unwrapped.
type Candidate struct {
	URL        string `json:"url"`
	MIMEType   string `json:"mime_type,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Timestamp  string `json:"timestamp,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

// Decision is a pure metadata classification. Category is the primary
// category; Categories contains every matching category in priority order.
type Decision struct {
	Keep                 bool       `json:"keep"`
	Category             Category   `json:"category"`
	Categories           []Category `json:"categories,omitempty"`
	Score                int        `json:"score"`
	Reasons              []Reason   `json:"reasons,omitempty"`
	CanonicalURL         string     `json:"canonical_url,omitempty"`
	MeaningfulParameters []string   `json:"meaningful_parameters,omitempty"`
}

// Classifier adds URL+digest duplicate suppression to the stateless Classify
// function. It is safe for concurrent batch classification.
type Classifier struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

var (
	waybackTimestamp = regexp.MustCompile(`^\d{14}$`)
	hashedChunkName  = regexp.MustCompile(`(?i)(?:^|[._~-])(?:[0-9a-f]{7,}|\d+[._~-][a-z0-9]{6,})(?:[._~-]|$)`)
	businessJSName   = regexp.MustCompile(`(?i)(?:^|[._~-])(app|main|runtime|config|env|chunk|bundle|bootstrap|client|portal|dashboard|admin|auth|login|index)(?:[._~-]|$)`)
	publicLibraryJS  = regexp.MustCompile(`(?i)^(?:jquery(?:-\d+(?:\.\d+)*)?(?:\.slim)?(?:\.min)?|react(?:-dom)?(?:\.production(?:\.min)?)?|vue(?:\.runtime(?:\.esm(?:-browser)?)?)?(?:\.global(?:\.prod)?)?(?:\.min)?|angular(?:-\w+)?(?:\.min)?|bootstrap(?:\.bundle)?(?:\.min)?|lodash(?:\.min)?|underscore(?:-umd)?(?:\.min)?|moment(?:\.min)?|dayjs(?:\.min)?|axios(?:\.min)?|zepto(?:\.min)?|require(?:\.min)?|core(?:\.min)?|polyfills?(?:\.min)?)\.(?:m?js|cjs)$`)
)

var categoryPriority = []Category{
	CategorySourceMap,
	CategoryManifest,
	CategoryJavaScript,
	CategoryGraphQL,
	CategoryAuth,
	CategoryAdmin,
	CategoryUpload,
	CategoryAPI,
	CategoryParameterized,
}

var baseScores = map[Category]int{
	CategorySourceMap:     90,
	CategoryManifest:      82,
	CategoryJavaScript:    50,
	CategoryGraphQL:       86,
	CategoryAuth:          78,
	CategoryAdmin:         76,
	CategoryUpload:        74,
	CategoryAPI:           70,
	CategoryParameterized: 54,
}

var blockedExtensions = map[string]Reason{
	".png": ReasonImageResource, ".jpg": ReasonImageResource, ".jpeg": ReasonImageResource,
	".gif": ReasonImageResource, ".webp": ReasonImageResource, ".avif": ReasonImageResource,
	".svg": ReasonImageResource, ".ico": ReasonImageResource, ".bmp": ReasonImageResource,
	".tif": ReasonImageResource, ".tiff": ReasonImageResource,
	".css":  ReasonStylesheetResource,
	".woff": ReasonFontResource, ".woff2": ReasonFontResource, ".ttf": ReasonFontResource,
	".otf": ReasonFontResource, ".eot": ReasonFontResource,
	".mp3": ReasonMediaResource, ".wav": ReasonMediaResource, ".flac": ReasonMediaResource,
	".ogg": ReasonMediaResource, ".mp4": ReasonMediaResource, ".m4a": ReasonMediaResource,
	".m4v": ReasonMediaResource, ".webm": ReasonMediaResource, ".avi": ReasonMediaResource,
	".mov": ReasonMediaResource, ".mkv": ReasonMediaResource,
	".pdf": ReasonBinaryResource, ".zip": ReasonBinaryResource, ".gz": ReasonBinaryResource,
	".bz2": ReasonBinaryResource, ".7z": ReasonBinaryResource, ".rar": ReasonBinaryResource,
	".tar": ReasonBinaryResource, ".exe": ReasonBinaryResource, ".dmg": ReasonBinaryResource,
	".apk": ReasonBinaryResource, ".wasm": ReasonBinaryResource,
}

var trackingHosts = []string{
	"google-analytics.com", "googletagmanager.com", "doubleclick.net",
	"hotjar.com", "hotjar.io", "clarity.ms", "segment.io", "segment.com",
	"bat.bing.com", "connect.facebook.net", "static.ads-twitter.com",
	"analytics.tiktok.com",
}

var trackingScriptNames = map[string]struct{}{
	"analytics.js": {}, "gtag.js": {}, "ga.js": {}, "fbevents.js": {},
	"hotjar.js": {}, "clarity.js": {}, "adsbygoogle.js": {}, "pixel.js": {},
}

var ignoredQueryParameters = map[string]struct{}{
	"_": {}, "_ga": {}, "cb": {}, "cache": {}, "cachebuster": {},
	"dclid": {}, "fbclid": {}, "gclid": {}, "hash": {}, "mc_cid": {},
	"mc_eid": {}, "msclkid": {}, "t": {}, "ts": {}, "timestamp": {},
	"v": {}, "ver": {}, "version": {},
}

var sensitiveParameters = map[string]struct{}{
	"access_token": {}, "apikey": {}, "api_key": {}, "auth": {}, "callback": {},
	"cmd": {}, "command": {}, "continue": {}, "dest": {}, "destination": {},
	"exec": {}, "file": {}, "filename": {}, "host": {}, "id": {}, "include": {},
	"jwt": {}, "key": {}, "next": {}, "path": {}, "query": {}, "redirect": {},
	"return": {}, "return_to": {}, "returnto": {}, "secret": {}, "session": {},
	"sid": {}, "sign": {}, "signature": {}, "target": {}, "token": {}, "uid": {},
	"uri": {}, "url": {}, "user": {},
}

// NewClassifier creates an empty stateful classifier.
func NewClassifier() *Classifier {
	return &Classifier{seen: make(map[string]struct{})}
}

// Reset clears duplicate history without changing classification rules.
func (c *Classifier) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.seen = make(map[string]struct{})
	c.mu.Unlock()
}

// Classify evaluates one archive record without remembering prior records.
func Classify(candidate Candidate) Decision {
	rawURL := unwrapWaybackURL(strings.TrimSpace(candidate.URL))
	u, err := url.Parse(rawURL)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return rejected(ReasonInvalidURL)
	}

	canonical := canonicalizeURL(u)
	mediaType := normalizeMIME(candidate.MIMEType)
	ext := strings.ToLower(path.Ext(u.EscapedPath()))
	lowerPath := strings.ToLower(decodedPath(u))
	baseName := strings.ToLower(path.Base(lowerPath))

	isSourceMap := isJavaScriptSourceMap(lowerPath)
	if !isSourceMap {
		if reason, blocked := blockedResource(mediaType, ext); blocked {
			decision := rejected(reason)
			decision.CanonicalURL = canonical
			return decision
		}
	}

	isJS := isSourceMap || isJavaScript(lowerPath, mediaType)
	if isAdvertisingOrAnalytics(u, lowerPath, baseName, isJS) {
		decision := rejected(ReasonAdvertisingOrAnalytics)
		decision.CanonicalURL = canonical
		return decision
	}
	if isJS && !isSourceMap && isPublicLibrary(u, baseName) {
		decision := rejected(ReasonPublicLibrary)
		decision.CanonicalURL = canonical
		return decision
	}
	if candidate.StatusCode >= 100 && candidate.StatusCode < 200 || candidate.StatusCode == 204 || candidate.StatusCode == 304 {
		decision := rejected(ReasonNoContentStatus)
		decision.CanonicalURL = canonical
		return decision
	}

	categorySet := make(map[Category]bool)
	reasons := make([]Reason, 0, 12)
	if isSourceMap {
		addSignal(categorySet, &reasons, CategorySourceMap, ReasonSourceMap)
	}
	if isManifest(lowerPath) {
		addSignal(categorySet, &reasons, CategoryManifest, ReasonManifest)
	}
	if isJS && !isSourceMap {
		addSignal(categorySet, &reasons, CategoryJavaScript, ReasonJavaScript)
	}
	segments := pathSegments(lowerPath)
	if hasSegment(segments, "graphql", "gql") {
		addSignal(categorySet, &reasons, CategoryGraphQL, ReasonGraphQLPath)
	}
	if hasSegment(segments, "auth", "authentication", "login", "signin", "sign-in", "oauth", "oauth2", "sso", "token", "session", "callback") {
		addSignal(categorySet, &reasons, CategoryAuth, ReasonAuthPath)
	}
	if hasSegment(segments, "admin", "administrator", "manage", "management", "console", "backoffice", "internal") {
		addSignal(categorySet, &reasons, CategoryAdmin, ReasonAdminPath)
	}
	if hasSegment(segments, "upload", "uploads", "uploader", "import", "attachment", "attachments") {
		addSignal(categorySet, &reasons, CategoryUpload, ReasonUploadPath)
	}
	if isAPIURL(u, segments) {
		addSignal(categorySet, &reasons, CategoryAPI, ReasonAPIPath)
	}

	parameters, sensitive := meaningfulParameters(u)
	if len(parameters) > 0 {
		addSignal(categorySet, &reasons, CategoryParameterized, ReasonQueryParameters)
		if sensitive {
			reasons = appendUniqueReason(reasons, ReasonSensitiveParam)
		}
	}

	categories := orderedCategories(categorySet)
	if len(categories) == 0 {
		decision := rejected(ReasonLowValue)
		decision.CanonicalURL = canonical
		return decision
	}

	score := baseScore(categories)
	if len(categories) > 1 {
		score += min((len(categories)-1)*3, 9)
	}
	if categorySet[CategoryJavaScript] {
		nameWithoutExtensions := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(baseName, ".mjs"), ".cjs"), ".js")
		if businessJSName.MatchString(nameWithoutExtensions) {
			score += 14
			reasons = appendUniqueReason(reasons, ReasonBusinessScript)
		}
		if hashedChunkName.MatchString(nameWithoutExtensions) || hasSegment(segments, "chunk", "chunks") {
			score += 8
			reasons = appendUniqueReason(reasons, ReasonHashedChunk)
		}
	}
	if sensitive {
		score += 10
	}
	if isJavaScriptMIME(mediaType) && (categorySet[CategoryJavaScript] || categorySet[CategoryManifest]) {
		score += 4
		reasons = appendUniqueReason(reasons, ReasonJavaScriptMIME)
	}
	if isStructuredMIME(mediaType) && (categorySet[CategorySourceMap] || categorySet[CategoryManifest] || categorySet[CategoryAPI] || categorySet[CategoryGraphQL]) {
		score += 4
		reasons = appendUniqueReason(reasons, ReasonStructuredMIME)
	}

	score, reasons = applyStatus(candidate.StatusCode, score, reasons)
	if mediaType == "text/html" && (categorySet[CategoryJavaScript] || categorySet[CategorySourceMap] || categorySet[CategoryManifest]) {
		score -= 15
		reasons = appendUniqueReason(reasons, ReasonMIMEMismatch)
	}
	if strings.TrimSpace(candidate.Timestamp) != "" {
		if validTimestamp(candidate.Timestamp) {
			reasons = appendUniqueReason(reasons, ReasonTimestampValid)
		} else {
			reasons = appendUniqueReason(reasons, ReasonTimestampInvalid)
		}
	}
	if strings.TrimSpace(candidate.Digest) != "" {
		reasons = appendUniqueReason(reasons, ReasonDigestPresent)
	}

	score = clamp(score, 0, 100)
	return Decision{
		Keep:                 score >= DefaultKeepThreshold,
		Category:             categories[0],
		Categories:           categories,
		Score:                score,
		Reasons:              reasons,
		CanonicalURL:         canonical,
		MeaningfulParameters: parameters,
	}
}

// Classify evaluates one record and suppresses repeated snapshots having the
// same canonical URL and digest. Different digests remain visible so callers
// can compare historical content changes.
func (c *Classifier) Classify(candidate Candidate) Decision {
	decision := Classify(candidate)
	if c == nil || !decision.Keep {
		return decision
	}
	digest := normalizeDigest(candidate.Digest)
	if digest == "" {
		return decision
	}
	key := decision.CanonicalURL + "\x00" + digest
	c.mu.Lock()
	if c.seen == nil {
		c.seen = make(map[string]struct{})
	}
	_, duplicate := c.seen[key]
	if !duplicate {
		c.seen[key] = struct{}{}
	}
	c.mu.Unlock()
	if duplicate {
		decision.Keep = false
		decision.Reasons = appendUniqueReason(decision.Reasons, ReasonDuplicateURLDigest)
	}
	return decision
}

func rejected(reason Reason) Decision {
	return Decision{Category: CategoryNoise, Categories: []Category{CategoryNoise}, Reasons: []Reason{reason}}
}

func addSignal(categories map[Category]bool, reasons *[]Reason, category Category, reason Reason) {
	categories[category] = true
	*reasons = appendUniqueReason(*reasons, reason)
}

func appendUniqueReason(reasons []Reason, reason Reason) []Reason {
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	return append(reasons, reason)
}

func orderedCategories(set map[Category]bool) []Category {
	out := make([]Category, 0, len(set))
	for _, category := range categoryPriority {
		if set[category] {
			out = append(out, category)
		}
	}
	return out
}

func baseScore(categories []Category) int {
	best := 0
	for _, category := range categories {
		if baseScores[category] > best {
			best = baseScores[category]
		}
	}
	return best
}

func normalizeMIME(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if parsed, _, err := mime.ParseMediaType(value); err == nil {
		return strings.ToLower(parsed)
	}
	if separator := strings.IndexByte(value, ';'); separator >= 0 {
		value = value[:separator]
	}
	return strings.TrimSpace(value)
}

func blockedResource(mediaType, ext string) (Reason, bool) {
	if reason, ok := blockedExtensions[ext]; ok {
		return reason, true
	}
	switch {
	case strings.HasPrefix(mediaType, "image/"):
		return ReasonImageResource, true
	case mediaType == "text/css":
		return ReasonStylesheetResource, true
	case strings.HasPrefix(mediaType, "font/") || strings.Contains(mediaType, "font-"):
		return ReasonFontResource, true
	case strings.HasPrefix(mediaType, "audio/") || strings.HasPrefix(mediaType, "video/"):
		return ReasonMediaResource, true
	case mediaType == "application/pdf" || mediaType == "application/zip" || mediaType == "application/gzip" || mediaType == "application/wasm":
		return ReasonBinaryResource, true
	default:
		return "", false
	}
}

func isJavaScriptSourceMap(lowerPath string) bool {
	return strings.HasSuffix(lowerPath, ".js.map") || strings.HasSuffix(lowerPath, ".mjs.map") || strings.HasSuffix(lowerPath, ".cjs.map")
}

func isJavaScript(lowerPath, mediaType string) bool {
	return strings.HasSuffix(lowerPath, ".js") || strings.HasSuffix(lowerPath, ".mjs") ||
		strings.HasSuffix(lowerPath, ".cjs") || isJavaScriptMIME(mediaType)
}

func isJavaScriptMIME(mediaType string) bool {
	switch mediaType {
	case "application/javascript", "application/ecmascript", "application/x-javascript",
		"text/javascript", "text/ecmascript", "text/jscript":
		return true
	default:
		return strings.HasSuffix(mediaType, "+javascript")
	}
}

func isStructuredMIME(mediaType string) bool {
	return mediaType == "application/json" || mediaType == "text/json" ||
		mediaType == "application/manifest+json" || strings.HasSuffix(mediaType, "+json")
}

func isManifest(lowerPath string) bool {
	base := path.Base(lowerPath)
	if base == "manifest.webmanifest" || base == "manifest.json" || base == "manifest.js" || base == "manifest.mjs" {
		return true
	}
	for _, marker := range []string{
		"asset-manifest", "build-manifest", "routes-manifest", "webpack-manifest",
		"vite-manifest", "client-manifest", "server-manifest", "reference-manifest",
		"_buildmanifest", "_ssgmanifest",
	} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return strings.Contains(lowerPath, "/.vite/manifest.")
}

func pathSegments(lowerPath string) []string {
	parts := strings.FieldsFunc(lowerPath, func(r rune) bool { return r == '/' || r == '\\' })
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func hasSegment(segments []string, values ...string) bool {
	for _, segment := range segments {
		for _, value := range values {
			if segment == value {
				return true
			}
		}
	}
	return false
}

func isAPIURL(u *url.URL, segments []string) bool {
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(host, "api.") || hasSegment(segments, "api", "apis", "rest", "rpc", "service", "services") {
		return true
	}
	for _, segment := range segments {
		if len(segment) >= 2 && segment[0] == 'v' {
			if version, err := strconv.Atoi(segment[1:]); err == nil && version >= 1 && version <= 99 {
				return true
			}
		}
	}
	return false
}

func meaningfulParameters(u *url.URL) ([]string, bool) {
	set := make(map[string]struct{})
	sensitive := false
	for key := range u.Query() {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" || strings.HasPrefix(key, "utm_") {
			continue
		}
		if _, ignored := ignoredQueryParameters[key]; ignored {
			continue
		}
		set[key] = struct{}{}
		if _, important := sensitiveParameters[key]; important {
			sensitive = true
		}
	}
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out, sensitive
}

func isAdvertisingOrAnalytics(u *url.URL, lowerPath, baseName string, isJS bool) bool {
	host := strings.ToLower(u.Hostname())
	for _, tracked := range trackingHosts {
		if host == tracked || strings.HasSuffix(host, "."+tracked) {
			return true
		}
	}
	if isJS {
		if _, tracked := trackingScriptNames[baseName]; tracked {
			return true
		}
		segments := pathSegments(lowerPath)
		if hasSegment(segments, "ads", "advertising", "tracking", "telemetry") {
			return true
		}
	}
	return false
}

func isPublicLibrary(u *url.URL, baseName string) bool {
	if publicLibraryJS.MatchString(baseName) {
		return true
	}
	host := strings.ToLower(u.Hostname())
	lowerPath := strings.ToLower(u.Path)
	return host == "cdnjs.cloudflare.com" && strings.Contains(lowerPath, "/ajax/libs/") ||
		host == "cdn.jsdelivr.net" && strings.Contains(lowerPath, "/npm/") && publicPackagePath(lowerPath) ||
		host == "unpkg.com" && publicPackagePath(lowerPath)
}

func publicPackagePath(lowerPath string) bool {
	for _, packageName := range []string{
		"jquery", "react", "react-dom", "vue", "angular", "bootstrap", "lodash",
		"underscore", "moment", "dayjs", "axios", "zepto", "core-js",
	} {
		for _, prefix := range []string{"/" + packageName + "@", "/" + packageName + "/", "/npm/" + packageName + "@", "/npm/" + packageName + "/"} {
			if strings.Contains(lowerPath, prefix) {
				return true
			}
		}
	}
	return false
}

func applyStatus(status, score int, reasons []Reason) (int, []Reason) {
	switch {
	case status == 0:
		return score, appendUniqueReason(reasons, ReasonUnknownStatus)
	case status >= 200 && status <= 299:
		return score + 2, appendUniqueReason(reasons, ReasonSuccessStatus)
	case status == 301 || status == 302 || status == 303 || status == 307 || status == 308:
		return score - 5, appendUniqueReason(reasons, ReasonRedirectStatus)
	case status == 401 || status == 403:
		return score + 2, appendUniqueReason(reasons, ReasonRestrictedStatus)
	case status == 404 || status == 410:
		return score - 25, appendUniqueReason(reasons, ReasonClientError)
	case status >= 400 && status <= 499:
		return score - 10, appendUniqueReason(reasons, ReasonClientError)
	case status >= 500 && status <= 599:
		return score - 15, appendUniqueReason(reasons, ReasonServerError)
	default:
		return score - 5, appendUniqueReason(reasons, ReasonUnknownStatus)
	}
}

func validTimestamp(value string) bool {
	value = strings.TrimSpace(value)
	if waybackTimestamp.MatchString(value) {
		_, err := time.Parse("20060102150405", value)
		return err == nil
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

func normalizeDigest(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), ""))
}

func decodedPath(u *url.URL) string {
	if value, err := url.PathUnescape(u.EscapedPath()); err == nil {
		return value
	}
	return u.Path
}

func unwrapWaybackURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Hostname(), "web.archive.org") {
		return raw
	}
	lower := strings.ToLower(raw)
	marker := strings.Index(lower, "/http://")
	if marker < 0 {
		marker = strings.Index(lower, "/https://")
	}
	if marker < 0 {
		return raw
	}
	return raw[marker+1:]
}

func canonicalizeURL(u *url.URL) string {
	copyURL := *u
	copyURL.Scheme = strings.ToLower(copyURL.Scheme)
	host := strings.ToLower(copyURL.Hostname())
	port := copyURL.Port()
	if port != "" && !((copyURL.Scheme == "http" && port == "80") || (copyURL.Scheme == "https" && port == "443")) {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	copyURL.Host = host
	copyURL.Fragment = ""
	query := copyURL.Query()
	for key := range query {
		lower := strings.ToLower(strings.TrimSpace(key))
		if strings.HasPrefix(lower, "utm_") {
			query.Del(key)
			continue
		}
		if _, ignored := ignoredQueryParameters[lower]; ignored {
			query.Del(key)
		}
	}
	copyURL.RawQuery = query.Encode()
	return copyURL.String()
}

func clamp(value, low, high int) int {
	if value < low {
		return low
	}
	if value > high {
		return high
	}
	return value
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
