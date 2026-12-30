// Package hae loads and applies HaE-compatible HTTP matching rules.
// Rules are passive: this package only scans content Ghost has already fetched.
package hae

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dlclark/regexp2"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

const (
	MaxRules       = 2000
	MaxDocument    = 1 << 20
	MaxRegexLength = 64 << 10
	MaxInputBytes  = 5 << 20
	MaxRuleMatches = 50
	NFATimeout     = 100 * time.Millisecond
)

//go:embed Rules.yml
var bundledRules []byte

type Validator struct {
	Command string `yaml:"command,omitempty" json:"command,omitempty"`
	Timeout int    `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Bulk    int    `yaml:"bulk,omitempty" json:"bulk,omitempty"`
}

type Rule struct {
	Name      string     `yaml:"name" json:"name"`
	Loaded    bool       `yaml:"loaded" json:"loaded"`
	FRegex    string     `yaml:"f_regex" json:"f_regex"`
	SRegex    string     `yaml:"s_regex" json:"s_regex"`
	Format    string     `yaml:"format" json:"format"`
	Color     string     `yaml:"color" json:"color"`
	Scope     string     `yaml:"scope" json:"scope"`
	Engine    string     `yaml:"engine" json:"engine"`
	Sensitive bool       `yaml:"sensitive" json:"sensitive"` // HaE: case-sensitive matching.
	Validator *Validator `yaml:"validator,omitempty" json:"validator,omitempty"`

	group  string
	key    string
	first  compiledRegex
	second compiledRegex
}

type Group struct {
	Group string `yaml:"group" json:"group"`
	Rule  []Rule `yaml:"rule" json:"rule"`
}

type Document struct {
	Rules []Group `yaml:"rules" json:"rules"`
}

type Message struct {
	RequestLine    string
	RequestHeader  string
	RequestBody    string
	ResponseLine   string
	ResponseHeader string
	ResponseBody   string
}

type Match struct {
	RuleKey        string `json:"rule_key"`
	Group          string `json:"group"`
	Name           string `json:"name"`
	Color          string `json:"color"`
	Scope          string `json:"scope"`
	Engine         string `json:"engine"`
	CaseSensitive  bool   `json:"case_sensitive"`
	Protected      bool   `json:"protected"`
	MatchedValue   string `json:"matched_value"`
	CredentialKind string `json:"credential_kind,omitempty"`

	rawValue string
}

func (m Match) RawValue() string {
	if m.rawValue != "" {
		return m.rawValue
	}
	return m.MatchedValue
}

type Stats struct {
	Loaded   int      `json:"loaded"`
	Skipped  int      `json:"skipped"`
	Groups   int      `json:"groups"`
	Checksum string   `json:"checksum"`
	Version  string   `json:"version,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

type compiledRegex interface {
	findAll(string, int) ([][]string, error)
}

type dfaRegex struct{ re *regexp.Regexp }

func (r dfaRegex) findAll(text string, limit int) ([][]string, error) {
	return r.re.FindAllStringSubmatch(text, limit), nil
}

type nfaRegex struct{ re *regexp2.Regexp }

func (r nfaRegex) findAll(text string, limit int) ([][]string, error) {
	out := make([][]string, 0)
	m, err := r.re.FindStringMatch(text)
	for err == nil && m != nil && len(out) < limit {
		groups := m.Groups()
		values := make([]string, len(groups))
		for i := range groups {
			values[i] = groups[i].String()
		}
		out = append(out, values)
		m, err = r.re.FindNextMatch(m)
	}
	return out, err
}

type Engine struct {
	mu      sync.RWMutex
	rules   []*Rule
	stats   Stats
	rawYAML []byte
}

func New() *Engine {
	e := &Engine{}
	_, _ = e.Load(bundledRules, "bundled")
	return e
}

func BundledRules() []byte { return append([]byte(nil), bundledRules...) }

func RuleKey(group, name string) string {
	identity := strings.ToLower(norm.NFKC.String(strings.TrimSpace(group))) + "\x00" +
		strings.ToLower(norm.NFKC.String(strings.TrimSpace(name)))
	sum := sha256.Sum256([]byte(identity))
	return "hae_" + hex.EncodeToString(sum[:16])
}

func (e *Engine) Load(data []byte, version string) (Stats, error) {
	if len(data) == 0 {
		return e.Stats(), errors.New("empty HaE rule document")
	}
	if len(data) > MaxDocument {
		return e.Stats(), fmt.Errorf("HaE rule document exceeds %d bytes", MaxDocument)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return e.Stats(), fmt.Errorf("parse HaE rules: %w", err)
	}
	if err := validateYAMLNode(&node, 0, new(int)); err != nil {
		return e.Stats(), err
	}
	var doc Document
	if err := node.Decode(&doc); err != nil {
		return e.Stats(), fmt.Errorf("decode HaE rules: %w", err)
	}

	compiled := make([]*Rule, 0)
	errs := make([]string, 0)
	total := 0
	for _, group := range doc.Rules {
		groupName := strings.TrimSpace(group.Group)
		if groupName == "" {
			errs = append(errs, "empty rule group")
			continue
		}
		for i := range group.Rule {
			total++
			if total > MaxRules {
				return e.Stats(), fmt.Errorf("HaE rule count exceeds %d", MaxRules)
			}
			rule := group.Rule[i]
			rule.Name = strings.TrimSpace(rule.Name)
			rule.group = groupName
			rule.key = RuleKey(groupName, rule.Name)
			if !rule.Loaded || rule.Name == "" || strings.TrimSpace(rule.FRegex) == "" {
				continue
			}
			if len(rule.FRegex) > MaxRegexLength || len(rule.SRegex) > MaxRegexLength {
				errs = append(errs, groupName+"/"+rule.Name+": regex too long")
				continue
			}
			first, err := compile(rule.FRegex, rule.Engine, rule.Sensitive)
			if err != nil {
				errs = append(errs, groupName+"/"+rule.Name+": "+err.Error())
				continue
			}
			rule.first = first
			if strings.TrimSpace(rule.SRegex) != "" {
				second, secondErr := compile(rule.SRegex, rule.Engine, rule.Sensitive)
				if secondErr != nil {
					errs = append(errs, groupName+"/"+rule.Name+" secondary: "+secondErr.Error())
					continue
				}
				rule.second = second
			}
			copyRule := rule
			compiled = append(compiled, &copyRule)
		}
	}
	sum := sha256.Sum256(data)
	stats := Stats{Loaded: len(compiled), Skipped: len(errs), Groups: len(doc.Rules),
		Checksum: hex.EncodeToString(sum[:]), Version: strings.TrimSpace(version), Errors: errs}
	e.mu.Lock()
	e.rules = compiled
	e.stats = stats
	e.rawYAML = append(e.rawYAML[:0], data...)
	e.mu.Unlock()
	return stats, nil
}

func validateYAMLNode(node *yaml.Node, depth int, count *int) error {
	if node == nil {
		return nil
	}
	*count++
	if *count > 20000 || depth > 32 {
		return errors.New("HaE YAML structure is too large")
	}
	if node.Kind == yaml.AliasNode {
		return errors.New("HaE YAML aliases are not allowed")
	}
	for _, child := range node.Content {
		if err := validateYAMLNode(child, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}

func compile(pattern, engine string, caseSensitive bool) (compiledRegex, error) {
	if strings.EqualFold(strings.TrimSpace(engine), "nfa") {
		options := regexp2.RegexOptions(0)
		if !caseSensitive {
			options |= regexp2.IgnoreCase
		}
		re, err := regexp2.Compile(pattern, options)
		if err != nil {
			return nil, err
		}
		re.MatchTimeout = NFATimeout
		return nfaRegex{re: re}, nil
	}
	if !caseSensitive && !strings.HasPrefix(pattern, "(?i)") {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return dfaRegex{re: re}, nil
}

func (e *Engine) Apply(message Message) []Match {
	e.mu.RLock()
	rules := append([]*Rule(nil), e.rules...)
	e.mu.RUnlock()
	out := make([]Match, 0)
	for _, rule := range rules {
		text := scopeText(rule.Scope, message)
		if text == "" {
			continue
		}
		if len(text) > MaxInputBytes {
			text = text[:MaxInputBytes]
		}
		if strings.EqualFold(rule.Name, "Cloud Key") {
			for _, credential := range extractCloudCredentialMatches(text, MaxRuleMatches) {
				out = append(out, Match{RuleKey: rule.key, Group: rule.group, Name: rule.Name, Color: rule.Color,
					Scope: rule.Scope, Engine: rule.Engine, CaseSensitive: rule.Sensitive, Protected: true,
					MatchedValue: "[受保护的匹配值]", rawValue: strings.Clone(credential.text), CredentialKind: credential.kind})
			}
			continue
		}
		values := extractRule(rule, text)
		for _, value := range values {
			value = strings.Clone(value)
			protected := protectedRule(rule.group, rule.Name)
			display := value
			if protected {
				display = "[受保护的匹配值]"
			}
			out = append(out, Match{RuleKey: rule.key, Group: rule.group, Name: rule.Name,
				Color: rule.Color, Scope: rule.Scope, Engine: rule.Engine,
				CaseSensitive: rule.Sensitive, Protected: protected,
				MatchedValue: display, rawValue: value})
		}
	}
	return out
}

func protectedRule(group, name string) bool {
	group = strings.ToLower(strings.TrimSpace(group))
	name = strings.ToLower(strings.TrimSpace(name))
	if group == "sensitive information" {
		return true
	}
	if group == "basic information" {
		for _, exact := range []string{"email", "chinese idcard", "chinese mobile number", "mobile number field"} {
			if name == exact {
				return true
			}
		}
	}
	for _, marker := range []string{"password", "authorization", "cloud key", "jdbc", "user identity", "userinfo", "credential", "secret", "token"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func extractRule(rule *Rule, text string) []string {
	first, err := rule.first.findAll(text, MaxRuleMatches)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, groups := range first {
		value := formatGroups(rule.Format, groups)
		if rule.second != nil {
			second, secondErr := rule.second.findAll(value, MaxRuleMatches-len(out))
			if secondErr != nil {
				continue
			}
			for _, secondary := range second {
				candidate := secondary[0]
				if len(secondary) > 1 {
					candidate = secondary[1]
				}
				appendUnique(&out, seen, candidate)
			}
		} else {
			appendUnique(&out, seen, value)
		}
		if len(out) >= MaxRuleMatches {
			break
		}
	}
	return out
}

func appendUnique(out *[]string, seen map[string]struct{}, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if _, exists := seen[value]; exists {
		return
	}
	seen[value] = struct{}{}
	*out = append(*out, value)
}

func formatGroups(format string, groups []string) string {
	if format == "" {
		format = "{0}"
	}
	out := format
	for i, value := range groups {
		out = strings.ReplaceAll(out, "{"+strconv.Itoa(i)+"}", value)
	}
	return out
}

func scopeText(scope string, message Message) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", "any":
		return join(message.RequestLine, message.RequestHeader, message.RequestBody,
			message.ResponseLine, message.ResponseHeader, message.ResponseBody)
	case "any header":
		return join(message.RequestHeader, message.ResponseHeader)
	case "any body":
		return join(message.RequestBody, message.ResponseBody)
	case "request":
		return join(message.RequestLine, message.RequestHeader, message.RequestBody)
	case "request line":
		return message.RequestLine
	case "request header":
		return message.RequestHeader
	case "request body":
		return message.RequestBody
	case "response":
		return join(message.ResponseLine, message.ResponseHeader, message.ResponseBody)
	case "response line":
		return message.ResponseLine
	case "response header":
		return message.ResponseHeader
	case "response body":
		return message.ResponseBody
	default:
		return join(message.RequestLine, message.RequestHeader, message.RequestBody,
			message.ResponseLine, message.ResponseHeader, message.ResponseBody)
	}
}

func join(values ...string) string {
	nonEmpty := values[:0]
	for _, value := range values {
		if value != "" {
			nonEmpty = append(nonEmpty, value)
		}
	}
	return strings.Join(nonEmpty, "\n")
}

func (e *Engine) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	stats := e.stats
	stats.Errors = append([]string(nil), stats.Errors...)
	return stats
}

func (e *Engine) YAML() []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]byte(nil), e.rawYAML...)
}
