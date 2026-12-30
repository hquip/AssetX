// Recursive helpers from neouks/veo f39bb544; see UPSTREAM.json.
package dirscan

import (
	"context"
	"errors"
	"github.com/hquip/agent_ai/internal/veo/logger"
	"github.com/hquip/agent_ai/internal/veo/shared"
	interfaces "github.com/hquip/agent_ai/internal/veo/types"
	"strings"
)

var ErrNoValidHTTPResponse = errors.New("no valid HTTP response received")

type LayerScanner func(targets []string, filter *ResponseFilter, depth int) ([]interfaces.HTTPResponse, error)

func RunRecursiveScan(
	ctx context.Context,
	initialTargets []string,
	maxDepth int,
	layerScanner LayerScanner,
	sharedFilter *ResponseFilter,
) ([]interfaces.HTTPResponse, error) {
	var allResults []interfaces.HTTPResponse
	var failures []error

	currentTargets := initialTargets
	alreadyScanned := make(map[string]bool)

	for _, t := range initialTargets {
		alreadyScanned[t] = true
		if !strings.HasSuffix(t, "/") {
			alreadyScanned[t+"/"] = true
		}
	}

	// Ghost semantics: zero means unlimited depth; URL dedup and cancellation
	// still apply. Negative depth requests a single non-recursive layer.
	for d := 0; maxDepth == 0 || d <= maxDepth || (maxDepth < 0 && d == 0); d++ {
		select {
		case <-ctx.Done():
			if maxDepth > 0 {
				logger.Warn("Recursive scan canceled")
			} else {
				logger.Warn("Scan canceled")
			}
			return allResults, errors.Join(append(failures, ctx.Err())...)
		default:
		}

		if len(currentTargets) == 0 {
			break
		}

		if d > 0 {
			logger.Infof("Running recursive dirscan depth %d, target count: %d", d, len(currentTargets))
			if len(currentTargets) <= 5 {
				for _, target := range currentTargets {
					logger.Debugf("  └─ 递归目标: %s", target)
				}
			}
		}

		var currentFilter *ResponseFilter
		if d > 0 {
			currentFilter = sharedFilter
		} else if sharedFilter != nil {
			currentFilter = sharedFilter
		}

		results, err := layerScanner(currentTargets, currentFilter, d)
		if err != nil {
			failures = append(failures, err)
			if errors.Is(err, ErrNoValidHTTPResponse) {
				target := ""
				if len(currentTargets) == 1 {
					target = currentTargets[0]
				}
				if target != "" {
					logger.Errorf("Scanning For %s Error，No Valid HTTP response received", target)
				} else {
					logger.Errorf("Scanning Error，No Valid HTTP response received")
				}
			} else {
				logger.Errorf("Dirscan error (depth %d): %v", d, err)
			}
		}

		if len(results) > 0 {
			allResults = append(allResults, results...)
		}

		if maxDepth == 0 || d < maxDepth {
			newTargets := ExtractNextLevelTargets(results, alreadyScanned)
			var finalTargets []string
			for _, nt := range newTargets {
				if !alreadyScanned[nt] {
					alreadyScanned[nt] = true
					finalTargets = append(finalTargets, nt)
				}
			}
			currentTargets = finalTargets
		}
	}

	return allResults, errors.Join(failures...)
}

func ExtractNextLevelTargets(results []interfaces.HTTPResponse, alreadyScanned map[string]bool) []string {
	var newTargets []string
	thisRoundTargets := make(map[string]struct{})

	for _, resp := range results {
		if resp.StatusCode != 200 && resp.StatusCode != 403 {
			continue
		}

		targetURL := resp.URL
		if targetURL == "" {
			continue
		}

		if shared.IsStaticResource(targetURL) {
			logger.Debugf("跳过黑名单目录: %s", targetURL)
			continue
		}

		if !strings.HasSuffix(targetURL, "/") {
			// File responses are findings, not recursive directory seeds.
			continue
		}

		if alreadyScanned[targetURL] {
			continue
		}
		if _, ok := thisRoundTargets[targetURL]; ok {
			continue
		}

		thisRoundTargets[targetURL] = struct{}{}
		newTargets = append(newTargets, targetURL)
	}

	logger.Debugf("从 %d 个结果中提取到 %d 个新递归目标", len(results), len(newTargets))
	if len(newTargets) > 0 {
		count := 5
		if len(newTargets) < count {
			count = len(newTargets)
		}
		logger.Debugf("递归目标示例 (Top %d):", count)
		for i := 0; i < count; i++ {
			logger.Debugf("  -> %s", newTargets[i])
		}
	}
	return newTargets
}

type RecursionCollector struct {
	urls map[string]int
}

func NewRecursionCollector(targets []string) *RecursionCollector {
	urls := make(map[string]int, len(targets))
	for _, t := range targets {
		if t == "" {
			continue
		}
		urls[t] = 1
	}
	return &RecursionCollector{urls: urls}
}

func (rc *RecursionCollector) GetURLMap() map[string]int {
	return rc.urls
}

func (rc *RecursionCollector) GetURLCount() int {
	return len(rc.urls)
}
