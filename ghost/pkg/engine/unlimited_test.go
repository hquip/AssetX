package engine

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestChunkedZeroLimitReadsBeyondPreviousFiveThousandDefault(t *testing.T) {
	assets, err := ChunkedSearch(context.Background(), "fixture", []string{"fixture-key"}, func(ctx context.Context, query string, page, size int, key string) PageResult {
		var items []*models.Asset
		for index := (page - 1) * size; index < min(page*size, 6001); index++ {
			items = append(items, models.NewAsset().WithHost(fmt.Sprintf("host%d.example.test", index)))
		}
		return PageResult{Assets: items, HasTotal: true, Total: 6001}
	}, ChunkedConfig{Size: 1000, MaxTotal: 0, Concurrency: 2, PageGap: time.Nanosecond})
	if err != nil || len(assets) != 6001 {
		t.Fatalf("zero retained a hidden count cutoff: %d %v", len(assets), err)
	}
}
