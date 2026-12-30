package zerozone

import (
	"encoding/json"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/tidwall/gjson"
)

func rowToMobile(it gjson.Result, company string) *models.Asset {
	name := firstZE(it, "title", "app_name", "name")
	typ := firstZE(it, "type", "msg.type")
	kind := "app"
	tags := []string{"engine", "zerozone", "zerozone-apk", "mobile"}
	switch {
	case strings.Contains(typ, "小程序") || strings.EqualFold(typ, "miniapp"):
		kind = "miniapp"
		tags = append(tags, "miniapp", "小程序")
	case strings.Contains(typ, "公众号") || strings.EqualFold(typ, "wechat"):
		kind = "wechat"
		tags = append(tags, "wechat", "公众号")
	case strings.Contains(strings.ToLower(typ), "ios") || strings.Contains(typ, "苹果"):
		tags = append(tags, "app", "ios")
	default:
		tags = append(tags, "app", "apk")
	}
	label := typ
	if label == "" {
		label = "移动应用"
	}
	a := models.NewAsset().WithTitle("["+label+"] "+name).WithProduct(name).
		WithOrg(company).WithSource("zerozone-apk").WithTags(tags...).
		WithRaw("asset_type", kind).WithRaw("app_type", typ).WithRaw("name", name)
	fields := map[string][]string{
		"appid":           {"msg.app_id", "msg.appid", "appid", "app_id"},
		"original_id":     {"msg.original_id", "original_id", "msg.principal_id", "msg.gh_id"},
		"wechat_id":       {"msg.wechat_id", "wechat_id"},
		"wechat_fakeid":   {"msg.wechat_fakeid", "wechat_fakeid"},
		"page_path":       {"msg.page_path", "page_path", "msg.path", "msg.ext_information.page_path", "msg.ext_information.path"},
		"description":     {"msg.introduction", "description", "msg.description", "brief"},
		"icon_url":        {"msg.iconUrl", "iconUrl", "msg.icon_url", "icon_url", "icon"},
		"qr_code_url":     {"msg.code", "qr_code_url"},
		"service_type":    {"msg.service_type", "service_type"},
		"package_name":    {"msg.package_name", "package_name", "msg.package", "msg.ext_information.package_name"},
		"bundle_id":       {"msg.bundle_id", "bundle_id", "msg.ext_information.bundle_id"},
		"version":         {"msg.version", "version", "app_version", "msg.ext_information.version"},
		"app_url":         {"msg.app_url", "app_url", "url", "msg.url"},
		"download_url":    {"msg.download_url", "download_url"},
		"store_url":       {"msg.store_url", "store_url"},
		"related_domains": {"msg.domains", "domains", "related_domains", "msg.ext_information.domains"},
		"provider_id":     {"_id", "id"},
		"ext_information": {"msg.ext_information"},
		"check_time":      {"check_time"},
	}
	for key, paths := range fields {
		if value := firstZE(it, paths...); value != "" {
			a.WithRaw(key, value)
		}
	}
	var companies []string
	if value := it.Get("company"); value.IsArray() {
		for _, entry := range value.Array() {
			if name := strings.TrimSpace(entry.String()); name != "" {
				companies = append(companies, name)
			}
		}
	} else if value.Type == gjson.String && strings.TrimSpace(value.String()) != "" {
		companies = []string{strings.TrimSpace(value.String())}
	}
	if len(companies) > 0 {
		encoded, _ := json.Marshal(companies)
		a.WithRaw("provider_company", companies[0]).WithRaw("provider_companies", string(encoded))
	}
	if kind == "miniapp" && a.Raw["original_id"] == "" && strings.HasPrefix(a.Raw["wechat_id"], "gh_") {
		a.WithRaw("original_id", a.Raw["wechat_id"])
	}
	if value := firstZE(it, "icp", "beian"); value != "" {
		a.WithICP(value)
	}
	if value := firstZE(it, "timestamp_update", "update_time", "timestamp"); value != "" {
		a.WithUpdateTime(value)
	}
	// Applications are identified by their IDs, never by download/store URLs.
	if name == "" && a.Raw["appid"] == "" && a.Raw["provider_id"] == "" && a.Raw["wechat_id"] == "" && a.Raw["wechat_fakeid"] == "" && a.URL == "" {
		return nil
	}
	return a
}
