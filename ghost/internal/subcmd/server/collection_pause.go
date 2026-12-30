package server

import (
	"net/http"
	"strings"
)

// The web interface remains available while collection is administratively
// paused. Local configuration/history operations do not start network jobs.
func startsCollection(r *http.Request) bool {
	p := strings.TrimSuffix(r.URL.Path, "/")
	switch p {
	case "/api/search", "/api/run", "/api/mobile/run", "/api/retry_failed", "/api/retry_stage", "/api/import_smart", "/api/company/candidates", "/api/js-intel/run", "/api/js-intel/retry":
		return true
	}
	if strings.HasPrefix(p, "/api/active/") {
		return !strings.HasSuffix(p, "/status") && !strings.HasSuffix(p, "/cancel")
	}
	return false
}

func (s *server) withCollectionPause(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.collectionPaused && startsCollection(r) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "主服务器采集已暂停，可继续查看历史结果和配置。",
				"code":  "collection_paused",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

const collectionPausedBanner = `<div id="collectionPausedBanner" role="status" style="margin:12px 24px;padding:12px 16px;border:1px solid #d7aa43;border-radius:8px;background:#fff8e6;color:#684c0b;font-size:14px;line-height:1.6"><strong>采集已暂停</strong> · 可以查看项目、历史结果和配置；已有任务不会自动续跑。</div>`
