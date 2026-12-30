package jscrawl

// The cache bounds only interning overhead, never findings/pages. Many
// thousands of template pages carry identical rule names, URLs and findings.
// Share those immutable values rather than retaining another copy per page.
const analysisInternCacheSize = 65536

func (g *ResumeCompactor) intern(value string) string {
	if value == "" {
		return value
	}
	if existing, ok := g.strings[value]; ok {
		return existing
	}
	if g.strings == nil {
		g.strings = map[string]string{}
	}
	if len(g.strings) < analysisInternCacheSize {
		g.strings[value] = value
	}
	return value
}

func (g *ResumeCompactor) shareAnalysis(cp *PageCheckpoint) {
	p := cp.Page
	if p == nil {
		return
	}
	p.URL = g.intern(p.URL)
	p.Source = g.intern(p.Source)
	p.ContentType = g.intern(p.ContentType)
	p.BodySHA256 = g.intern(p.BodySHA256)
	p.RenderedSHA256 = g.intern(p.RenderedSHA256)
	for i, v := range p.References {
		p.References[i] = g.intern(v)
	}
	for i, v := range p.ResourceReferences {
		p.ResourceReferences[i] = g.intern(v)
	}
	for i, m := range p.Matches {
		if m == nil {
			continue
		}
		if existing, ok := g.matches[*m]; ok {
			p.Matches[i] = existing
			continue
		}
		m.Type = g.intern(m.Type)
		m.Rule = g.intern(m.Rule)
		m.Value = g.intern(m.Value)
		m.Severity = g.intern(m.Severity)
		m.Method = g.intern(m.Method)
		if g.matches == nil {
			g.matches = map[Match]*Match{}
		}
		if len(g.matches) < analysisInternCacheSize {
			g.matches[*m] = m
		}
	}
	for i := range p.HaEMatches {
		m := &p.HaEMatches[i]
		m.RuleKey = g.intern(m.RuleKey)
		m.Group = g.intern(m.Group)
		m.Name = g.intern(m.Name)
		m.Color = g.intern(m.Color)
		m.Scope = g.intern(m.Scope)
		m.Engine = g.intern(m.Engine)
		m.MatchedValue = g.intern(m.MatchedValue)
		m.CredentialKind = g.intern(m.CredentialKind)
	}
	for _, s := range cp.InlineScripts {
		if s == nil {
			continue
		}
		s.PageURL = g.intern(s.PageURL)
		s.Type = g.intern(s.Type)
		s.BodySHA256 = g.intern(s.BodySHA256)
		for i, v := range s.Reasons {
			s.Reasons[i] = g.intern(v)
		}
	}
	for i, v := range cp.Parameters {
		cp.Parameters[i] = g.intern(v)
	}
	for i, v := range cp.WebSockets {
		cp.WebSockets[i] = g.intern(v)
	}
}

// Keep original navigation in durable checkpoints. Automatic resource crawls
// only need resource references in memory to rebuild unfinished JS work.
func CompactCheckpointNavigation(cp *PageCheckpoint) {
	if cp == nil || cp.Page == nil {
		return
	}
	follow := false
	c := crawler{cfg: &Config{FollowDocumentLinks: &follow}}
	cp.Page.References = c.expansionReferences(cp.Page)
	cp.Page.ResourceReferences = nil
}
