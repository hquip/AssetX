package veo

import (
	"fmt"
	"net/url"
	"strings"
)

// BuildDictionary handles text/file contents, deduplication and explicit merge
// or replace semantics. It never opens paths on the Ghost server.
func BuildDictionary(text, mode string) ([]string, error) {
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "replace" {
		return nil, fmt.Errorf("veo_dict_mode must be merge or replace")
	}
	var entries []string
	seen := map[string]bool{}
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			entries = append(entries, path)
		}
	}
	if mode == "merge" {
		for _, entry := range Dictionary() {
			add(entry)
		}
	}
	text = strings.TrimPrefix(text, "\ufeff")
	for index, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "/")
		if strings.ContainsAny(line, "\x00\r\t\\?#") || strings.Contains(line, "://") || strings.HasPrefix(line, "/") {
			return nil, fmt.Errorf("directory dictionary line %d must be a relative path", index+1)
		}
		decoded, err := url.PathUnescape(line)
		if err != nil {
			return nil, fmt.Errorf("invalid dictionary escape on line %d", index+1)
		}
		for _, part := range strings.Split(decoded, "/") {
			if part == ".." {
				return nil, fmt.Errorf("dictionary traversal on line %d", index+1)
			}
		}
		if strings.Trim(line, "/.") == "" {
			return nil, fmt.Errorf("empty dictionary path on line %d", index+1)
		}
		add(line)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("replacement directory dictionary is empty")
	}
	return entries, nil
}
