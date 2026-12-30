package veo

import (
	"crypto/sha256"
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/hquip/agent_ai/internal/veo/types"
)

var (
	volatileField = regexp.MustCompile(`(?i)((?:request[-_]?id|trace[-_]?id|correlation[-_]?id|timestamp|nonce|csrf[-_]?token)["'\s]*[:=]["'\s]*)([A-Za-z0-9_+./:\-]{6,})`)
	uuidField     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	isoTimeField  = regexp.MustCompile(`\b20\d\d-\d\d-\d\d[T ][0-2]\d:[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?\b`)
	spaceField    = regexp.MustCompile(`\s+`)
)

type BaselineEvidence struct {
	Base       string `json:"base"`
	Status     int    `json:"status"`
	Mode       string `json:"mode"`
	Confidence string `json:"confidence"`
	Samples    int    `json:"samples"`
	Signature  string `json:"signature"`
}

type missingPageBaseline struct {
	evidence      BaselineEvidence
	signature     [32]byte
	textSignature [32]byte
	semantic      bool
}

func normalizeMissingBody(response *types.HTTPResponse) string {
	body := response.Body
	u, _ := url.Parse(response.URL)
	if u != nil && u.Path != "/" {
		for _, path := range []string{response.URL, u.EscapedPath(), u.Path, html.EscapeString(u.Path), url.QueryEscape(u.Path), strings.TrimPrefix(u.Path, "/")} {
			if path != "" {
				body = strings.ReplaceAll(body, path, "__PATH__")
			}
		}
	}
	body = volatileField.ReplaceAllString(body, "${1}__VOLATILE__")
	body = uuidField.ReplaceAllString(body, "__UUID__")
	body = isoTimeField.ReplaceAllString(body, "__TIME__")
	return strings.TrimSpace(spaceField.ReplaceAllString(body, " "))
}

func missingText(body string) string {
	if document, err := goquery.NewDocumentFromReader(strings.NewReader(body)); err == nil {
		document.Find("script,style,noscript").Remove()
		body = document.Text()
	}
	return strings.ToLower(strings.TrimSpace(spaceField.ReplaceAllString(body, " ")))
}

func hasMissingMessage(value string) bool {
	value = strings.ToLower(value)
	for _, marker := range []string{"not found", "does not exist", "page unavailable", "页面不存在", "页面未找到", "页面找不到", "404"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func normalizedMissingSignature(response *types.HTTPResponse) ([32]byte, [32]byte, bool) {
	body := normalizeMissingBody(response)
	meta := response.ContentType + "|" + string(rune(response.StatusCode)) + "|"
	visible := missingText(body)
	return sha256.Sum256([]byte(meta + body)), sha256.Sum256([]byte(meta + visible)), visible != "" && hasMissingMessage(visible)
}

// LearnMissingPage requires agreement across all successful random probes.
// Similar lengths or common titles alone never discard a candidate directory.
func learnMissingPage(base string, samples []*types.HTTPResponse) *missingPageBaseline {
	if len(samples) < 3 {
		return nil
	}
	first := samples[0]
	if first == nil || first.StatusCode == 429 || first.StatusCode >= 500 {
		return nil
	}
	full, visible, semantic := normalizedMissingSignature(first)
	allFull, allVisible := true, semantic
	for _, sample := range samples[1:] {
		if sample == nil || sample.StatusCode != first.StatusCode {
			return nil
		}
		current, textSignature, missing := normalizedMissingSignature(sample)
		allFull = allFull && current == full
		allVisible = allVisible && missing && textSignature == visible
	}
	if !allFull && !allVisible {
		return nil
	}
	mode := "normalized_response"
	signature := full
	if !allFull {
		mode = "missing_page_text"
		signature = visible
	}
	return &missingPageBaseline{evidence: BaselineEvidence{Base: base, Status: first.StatusCode, Mode: mode, Confidence: "high", Samples: len(samples), Signature: hex.EncodeToString(signature[:])}, signature: full, textSignature: visible, semantic: !allFull}
}

func (baseline *missingPageBaseline) matches(response *types.HTTPResponse) bool {
	if baseline == nil || response.StatusCode != baseline.evidence.Status {
		return false
	}
	full, visible, semantic := normalizedMissingSignature(response)
	if baseline.semantic {
		return semantic && visible == baseline.textSignature
	}
	return full == baseline.signature
}
