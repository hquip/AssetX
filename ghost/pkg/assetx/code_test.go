package assetx

import (
	"github.com/hquip/agent_ai/pkg/models"
	"testing"
	"time"
)

func TestImportantCodeEvidenceStaysSeparateFromLiveWebAssets(t *testing.T) {
	a := models.NewAsset().WithSource("zerozone-code").WithURL("https://github.com/example/config/blob/main/config.yml").WithRaw("code_important", "true").WithRaw("code_findings", `["authentication_literal"]`)
	converted, ok := FromAsset(a, time.Now())
	if !ok || converted.Type != "leak" || converted.Host != "" || converted.Risk != "medium" {
		t.Fatalf("incorrect evidence asset: %+v", converted)
	}
}
