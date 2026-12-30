package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

type mobileCollectionRequest struct {
	ProjectID    int      `json:"project_id"`
	Query        string   `json:"query"`
	QueryField   string   `json:"query_field"`
	AssetType    string   `json:"asset_type"`
	MaxAssets    int      `json:"max_assets"`
	Timeout      int      `json:"timeout"`
	CompanyNames []string `json:"company_names"`
}

func (s *server) handleMobileStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	cfg := s.buildRunnerConfigOpts([]string{"zerozone_mobile"}, 0, false)
	req := searchReq{Sources: []string{"zerozone_mobile"}, MobileType: "all"}
	_ = configureMobileCollection(cfg, &req)
	m, _ := cfg.SourceConfigs["zerozone_mobile"].(map[string]any)
	writeJSON(w, 200, map[string]any{"provider": "zerozone", "query_type": "app", "configured": configHasCredential(m),
		"asset_types": []string{"app", "miniapp", "wechat"}, "zero_unlimited": true, "scroll_pagination": true, "domain_company_discovery": true, "exact_company_attribution": true,
		"docs_url": "https://0.zone/applyParticulars?type=apk", "permission_note": "移动应用 API 需对应账号权限；网页查询权限不等于 API 权限。"})
}

func (s *server) handleMobileRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	if !s.projectDBAvailable(w) {
		return
	}
	var input mobileCollectionRequest
	if err := decodeProjectJSON(w, r, &input); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if input.ProjectID <= 0 {
		writeError(w, 400, "请选择所属项目")
		return
	}
	if input.QueryField == "" {
		input.QueryField = "project_domains"
	}
	if input.AssetType == "" {
		input.AssetType = "all"
	}
	if input.AssetType != "all" && input.AssetType != "app" && input.AssetType != "miniapp" && input.AssetType != "wechat" {
		writeError(w, 400, "invalid asset_type")
		return
	}
	if input.MaxAssets < 0 || input.Timeout < 0 {
		writeError(w, 400, "数量和超时应为 0 或正整数")
		return
	}
	query := strings.TrimSpace(input.Query)
	var targets, companies []string
	seen := make(map[string]bool)
	addCompany := func(name string) error {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil
		}
		if hasControlCharacter(name) || len([]rune("company==="+strconv.Quote(name))) > 500 {
			return fmt.Errorf("公司主体名称无效或超过接口查询长度")
		}
		key := models.NormalizeCompanyName(name)
		if !seen[key] {
			seen[key] = true
			companies = append(companies, name)
		}
		return nil
	}
	if input.QueryField == "company" {
		if err := addCompany(query); err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	for _, name := range input.CompanyNames {
		if err := addCompany(name); err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	switch input.QueryField {
	case "project_domains":
		if _, err := core.GetProject(input.ProjectID); err != nil {
			writeProjectStorageError(w, err)
			return
		}
		scopes, err := core.ListProjectScopes(input.ProjectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		roots, err := mobileRootsFromScopes(scopes)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		targets = roots
		if len(targets) == 0 {
			writeError(w, 400, "项目尚未配置根域名，请添加项目范围或选择按公司查询")
			return
		}
		query = targets[0]
	case "company":
		if len(companies) == 0 {
			writeError(w, 400, "请输入完整公司名称")
			return
		}
		for _, name := range companies {
			targets = append(targets, "company==="+strconv.Quote(name))
		}
		query = targets[0]
	case "keyword", "advanced":
		if query == "" || hasControlCharacter(query) || len([]rune(query)) > 500 {
			writeError(w, 400, "请输入有效关键词或表达式（最多 500 字符）")
			return
		}
	default:
		writeError(w, 400, "invalid query_field")
		return
	}
	req := searchReq{ProjectID: input.ProjectID, Target: query, Targets: targets, Sources: []string{"zerozone_mobile"}, MobileType: input.AssetType, MobileMode: input.QueryField, MobileCompanies: companies, MaxAssets: input.MaxAssets, Timeout: input.Timeout, Concurrency: 1, TargetConcurrency: 1}
	no := false
	req.Strict = &no
	req.VEOFingerprint = &no
	cfg := s.buildRunnerConfigOpts(req.Sources, req.Timeout, false)
	if err := configureMobileCollection(cfg, &req); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	m, _ := cfg.SourceConfigs["zerozone_mobile"].(map[string]any)
	if !configHasCredential(m) {
		writeError(w, 400, "请先在配置中填写 0.zone API Key")
		return
	}
	encoded, _ := json.Marshal(req)
	next := r.Clone(r.Context())
	next.Body = http.NoBody
	next.Body = io.NopCloser(bytes.NewReader(encoded))
	next.ContentLength = int64(len(encoded))
	s.handleRun(w, next)
}

// Keep requests/checkpoints credential-free; reuse secrets from settings at execution time.
func configureMobileCollection(cfg *runner.Config, req *searchReq) error {
	if len(req.Sources) != 1 || req.Sources[0] != "zerozone_mobile" {
		return nil
	}
	if req.MobileType == "" {
		req.MobileType = "all"
	}
	if req.MobileType != "all" && req.MobileType != "app" && req.MobileType != "miniapp" && req.MobileType != "wechat" {
		return fmt.Errorf("asset_type must be all, app, miniapp, or wechat")
	}
	merged := make(map[string]any)
	if defaults, ok := cfg.SourceConfigs["zerozone"].(map[string]any); ok {
		for k, v := range defaults {
			merged[k] = v
		}
	}
	if overrides, ok := cfg.SourceConfigs["zerozone_mobile"].(map[string]any); ok {
		for k, v := range overrides {
			merged[k] = v
		}
	}
	merged["asset_type"] = req.MobileType
	merged["query_mode"] = req.MobileMode
	merged["expected_companies"] = append([]string(nil), req.MobileCompanies...)
	cfg.SourceConfigs["zerozone_mobile"] = merged
	if req.Timeout == 0 {
		cfg.Timeout = 0
	}
	// Individual HTTP calls remain bounded by the engine; the paginated task is cancellable and unlimited.
	cfg.Cache = nil
	return nil
}

func collectionContext(parent context.Context, duration time.Duration) (context.Context, context.CancelFunc) {
	if duration <= 0 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, duration)
}

func mobileRootsFromScopes(scopes []core.ProjectScope) ([]string, error) {
	var targets []string
	for _, scope := range scopes {
		if scope.ScopeType == "root_domain" {
			targets = append(targets, scope.Value)
		}
	}
	roots, _, err := scopedDNSRoots(targets, scopes, true)
	if err != nil {
		return nil, fmt.Errorf("项目没有可采集的根域名，或根域名均被排除")
	}
	return roots, nil
}
