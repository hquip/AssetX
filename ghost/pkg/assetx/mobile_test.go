package assetx

import (
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestMobileAssetXKeepsIDsWithoutNetworkIdentity(t *testing.T) {
	for _, typ := range []string{"app", "miniapp", "wechat"} {
		a := models.NewAsset().WithTitle("同名").WithOrg("公司").WithRaw("asset_type", typ).WithRaw("appid", "wx123").WithRaw("page_path", "pages/index/index").WithURL("https://store.example.test/app")
		converted, ok := FromAsset(a, time.Now())
		extra, _ := converted.Extra.(map[string]any)
		if !ok || converted.Type != typ || converted.Host != "" || converted.URL != "" || converted.Domain != "" || converted.Port != 0 || extra["appid"] != "wx123" || extra["page_path"] != "pages/index/index" {
			t.Fatalf("mobile delivery lost or became a web record: %+v", converted)
		}
	}
}
