package server

import (
	"bufio"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

// TestWriteAssetsCSV_EquityColumnsAndNoNil 验证后端权威 CSV 导出：
// ① 控股字段(hold_ratio/hold_level/parent_company)随子公司域名一并带出；
// ② 空字段不再输出字面量 "<nil>"。
func TestWriteAssetsCSV_EquityColumnsAndNoNil(t *testing.T) {
	// 子公司域名资产（穿透采集，带控股标记）+ 普通资产（多数列为空）。
	sub := models.NewAsset().
		WithSource("aiqicha").
		WithHost("suba.com").
		WithDomain("suba.com").
		WithTags("icp").
		WithRaw("hold_ratio", "60%").
		WithRaw("hold_level", "2").
		WithRaw("parent_company", "母公司")
	plain := models.NewAsset().WithSource("fofa").WithHost("example.com")

	rec := httptest.NewRecorder()
	writeAssetsCSV(rec, []*models.Asset{sub, plain})
	body := rec.Body.String()

	if strings.Contains(body, "<nil>") {
		t.Errorf("CSV 不应含 <nil>，得:\n%s", body)
	}

	// 表头须含控股列。
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Scan()
	header := sc.Text()
	for _, col := range []string{"hold_ratio", "hold_level", "parent_company"} {
		if !strings.Contains(header, col) {
			t.Errorf("表头缺列 %q：%s", col, header)
		}
	}

	// 子公司行须含比例与母公司。
	if !strings.Contains(body, "60%") || !strings.Contains(body, "母公司") {
		t.Errorf("子公司域名行应带控股比例/母公司，得:\n%s", body)
	}
}
