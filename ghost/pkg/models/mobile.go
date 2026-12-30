package models

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// MobileAssetType identifies an application without treating its store URL as a web host.
func (a *Asset) MobileAssetType() string {
	if a == nil {
		return ""
	}
	if typ := a.Raw["asset_type"]; typ == "app" || typ == "miniapp" || typ == "wechat" {
		return typ
	}
	text := strings.ToLower(a.Raw["app_type"] + " " + strings.Join(a.Tags, " "))
	if strings.Contains(text, "小程序") || strings.Contains(text, "miniapp") {
		return "miniapp"
	}
	if strings.Contains(text, "公众号") || (a.Host == "" && strings.Contains(text, "wechat")) {
		return "wechat"
	}
	if a.Host == "" {
		for _, tag := range a.Tags {
			if tag == "app" || tag == "apk" || tag == "ios" || tag == "mobile" {
				return "app"
			}
		}
	}
	return ""
}

// MobileIdentity excludes changing names, icons, descriptions and store URLs when an ID exists.
func (a *Asset) MobileIdentity() string {
	typ := a.MobileAssetType()
	if typ == "" {
		return ""
	}
	keys := []string{"appid", "app_id", "package_name", "bundle_id", "original_id", "wechat_id", "wechat_fakeid", "provider_id"}
	for _, key := range keys {
		if value := strings.TrimSpace(a.Raw[key]); value != "" {
			return "mobile:" + typ + ":" + key + ":" + value
		}
	}
	name := strings.TrimSpace(a.Raw["name"])
	if name == "" {
		name = strings.TrimSpace(a.Title)
	}
	if name == "" && a.URL == "" {
		return ""
	}
	// The company and platform distinguish unrelated same-name applications.
	value := strings.ToLower(strings.Join([]string{a.Org, a.Raw["app_type"], name, a.URL}, "\x00"))
	digest := sha256.Sum256([]byte(value))
	return "mobile:" + typ + ":name:" + hex.EncodeToString(digest[:])
}
