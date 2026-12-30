package jscrawl

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/hquip/agent_ai/pkg/hae"
	"net/url"
	"path"
	"strings"
)

type resourceMatchKey struct {
	Origin string
	Match  Match
}
type resourceHAEKey struct {
	Origin string
	Match  hae.Match
}

// Automatic JS recovery keeps one copy of identical public analysis and a
// link from every alias page to its representative. Protected/secret findings
// remain per-page because redacted values may conceal distinct credentials.
// Full original checkpoints remain durable when this mode completes.
type ResourceResumeCompactor struct {
	matches map[[32]byte]string
	hae     map[[32]byte]string
	inline  map[string]string
}

func (g *ResourceResumeCompactor) Compact(cp *PageCheckpoint) {
	if cp == nil || cp.Page == nil || cp.Page.Historical {
		return
	}
	CompactCheckpointNavigation(cp)
	p := cp.Page
	u, err := url.Parse(p.URL)
	if err != nil {
		return
	}
	origin := u.Scheme + "://" + u.Host
	if g.matches == nil {
		g.matches = map[[32]byte]string{}
		g.hae = map[[32]byte]string{}
		g.inline = map[string]string{}
	}
	owners := map[string]bool{}
	for _, source := range p.SharedAnalysisSources {
		owners[source] = true
	}
	alias := func(owner string) {
		if owner != "" && owner != p.URL && !owners[owner] {
			owners[owner] = true
			p.SharedAnalysisSources = append(p.SharedAnalysisSources, owner)
		}
	}
	var matches []*Match
	for _, m := range p.Matches {
		if m == nil {
			continue
		}
		location := origin
		if !strings.HasPrefix(m.Value, "/") && !strings.Contains(m.Value, "://") {
			location += path.Dir(u.Path)
		}
		encoded, _ := json.Marshal(resourceMatchKey{location, *m})
		key := sha256.Sum256(encoded)
		if m.Type != "secret" {
			if owner, ok := g.matches[key]; ok {
				alias(owner)
				continue
			}
			if len(g.matches) < 262144 {
				g.matches[key] = p.URL
			}
		}
		matches = append(matches, m)
	}
	p.Matches = matches
	var rules []hae.Match
	for _, m := range p.HaEMatches {
		encoded, _ := json.Marshal(struct {
			Key resourceHAEKey
			Raw string
		}{resourceHAEKey{origin + path.Dir(u.Path), m}, m.RawValue()})
		key := sha256.Sum256(encoded)
		if !m.Protected {
			if owner, ok := g.hae[key]; ok {
				alias(owner)
				continue
			}
			if len(g.hae) < 262144 {
				g.hae[key] = p.URL
			}
		}
		rules = append(rules, m)
	}
	p.HaEMatches = rules
	var scripts []*InlineScript
	for _, script := range cp.InlineScripts {
		if script == nil {
			continue
		}
		key := origin + path.Dir(u.Path) + "\x00" + script.BodySHA256
		if script.BodySHA256 != "" {
			if owner, ok := g.inline[key]; ok {
				alias(owner)
				continue
			}
			if len(g.inline) < 262144 {
				g.inline[key] = p.URL
			}
		}
		scripts = append(scripts, script)
	}
	cp.InlineScripts = scripts
}
