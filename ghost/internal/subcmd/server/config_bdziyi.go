package server

import (
	"fmt"
	"strings"
)

var bdziyiSources = []string{"bdziyi_fofa", "bdziyi_ze", "bdziyi_icp"}

func isBDZiyiSource(name string) bool {
	for _, source := range bdziyiSources {
		if source == name {
			return true
		}
	}
	return false
}

func bdziyiICPEnabled(m map[string]any) bool {
	switch enabled := m["enabled"].(type) {
	case bool:
		return enabled
	case string:
		return enabled == "true" || enabled == "1" || enabled == "yes"
	}
	return false
}

// Accept the single current editor and legacy three-card clients, but store
// exactly one credential in sources.bdziyi.cookie.
func applyBDZiyiCookieUpdates(sources map[string]any, updates map[string]webConfigEngineUpdate) error {
	cookie := ""
	clear := false
	for _, name := range append([]string{"bdziyi"}, bdziyiSources...) {
		update, ok := updates[name]
		if !ok {
			continue
		}
		clear = clear || update.ClearCookie
		value := strings.TrimSpace(update.Cookie)
		if value == "" || value == configSecretPlaceholder {
			continue
		}
		if strings.HasPrefix(strings.ToLower(value), "cookie:") {
			value = value[len("cookie:"):]
		}
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("BDZiyi Cookie 必须是一行请求 Cookie，不要粘贴全部请求头")
		}
		if cookie != "" && cookie != value {
			return fmt.Errorf("BDZiyi 三种模式共用 Cookie，请只填一处或填写相同值")
		}
		cookie = value
	}
	if clear && cookie != "" {
		return fmt.Errorf("请勿同时填写和清空 BDZiyi Cookie")
	}
	if !clear && cookie == "" {
		return nil
	}
	sourceConfigMapForWrite(sources, "bdziyi")["cookie"] = cookie
	if cookies, ok := sources["cookies"].(map[string]any); ok {
		delete(cookies, "bdziyi")
	}
	for _, name := range bdziyiSources {
		m := sourceConfigMapForWrite(sources, name)
		delete(m, "cookie")
		if cookies, ok := m["cookies"].(map[string]any); ok {
			delete(cookies, "bdziyi")
		}
	}
	return nil
}
