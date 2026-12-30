package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestListenAddressRequiresAuth(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", false},
		{"[::1]:8080", false},
		{"localhost:8080", false},
		{":8080", true},
		{"0.0.0.0:8080", true},
		{"192.168.1.10:8080", true},
	} {
		if got := listenAddressRequiresAuth(tc.addr); got != tc.want {
			t.Errorf("listenAddressRequiresAuth(%q)=%v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestResultPagination(t *testing.T) {
	e := &runEntry{ID: "run-1", Target: "example.com", Status: "done", Assets: []*models.Asset{
		models.NewAsset().WithDomain("a.example.com"),
		models.NewAsset().WithDomain("b.example.com"),
		models.NewAsset().WithDomain("c.example.com"),
	}}
	s := &server{store: newRunStore(5)}
	s.store.put(e)
	req := httptest.NewRequest(http.MethodGet, "/api/result?id=run-1&offset=1&limit=1", nil)
	rec := httptest.NewRecorder()
	s.handleResult(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Total  int             `json:"total"`
		Offset int             `json:"offset"`
		Assets []*models.Asset `json:"assets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 3 || got.Offset != 1 || len(got.Assets) != 1 || got.Assets[0].Domain != "b.example.com" {
		t.Fatalf("unexpected page: %+v", got)
	}
}
