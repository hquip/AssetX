package hae

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Leave headroom under the receiver's 16 MiB request limit, including JSON
// escaping. Counting matches alone can put several 10 MiB values in one body.
const maxRuleReportBatchBytes = 12 << 20

func boundRuleReportJSON(match ReportMatch, limit int) (ReportMatch, int, error) {
	encoded, err := json.Marshal(match)
	if err != nil || len(encoded) <= limit {
		return match, len(encoded), err
	}
	value := strings.ToValidUTF8(match.MatchedValue, "\uFFFD")
	digest := sha256.Sum256([]byte(value))
	suffix := fmt.Sprintf("\n[truncated for transport: original_bytes=%d sha256=%x]", len(value), digest)
	best := match
	best.MatchedValue = suffix
	encoded, err = json.Marshal(best)
	if err != nil {
		return ReportMatch{}, 0, err
	}
	if len(encoded) > limit {
		return ReportMatch{}, 0, fmt.Errorf("rule report metadata exceeds request byte limit")
	}
	bestSize := len(encoded)
	// JSON can expand quotes, control bytes and HTML characters. Search on
	// encoded size and preserve UTF-8 boundaries rather than guessing a ratio.
	for low, high := 0, len(value); low <= high; {
		middle := low + (high-low)/2
		end := middle
		for end > 0 && end < len(value) && !utf8.RuneStart(value[end]) {
			end--
		}
		candidate := match
		candidate.MatchedValue = value[:end] + suffix
		encoded, err = json.Marshal(candidate)
		if err != nil {
			return ReportMatch{}, 0, err
		}
		if len(encoded) <= limit {
			best, bestSize = candidate, len(encoded)
			low = middle + 1
		} else {
			high = middle - 1
		}
	}
	return best, bestSize, nil
}
