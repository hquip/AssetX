package assetx

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/hquip/agent_ai/pkg/models"
)

// utf16Len 返回字符串的 UTF-16 code unit 数，即 X(AssetX) 端 zod .max() 的计数口径。
func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

func repeatStrings(value string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = value
	}
	return out
}

// TestFromAssetClampsFieldsToAssetXLimits 校验出站转换会把超长字段截到 X 的 zod 上限，
// 使含超长资产的批次不再被 X 整批 400 拒收。
func TestFromAssetClampsFieldsToAssetXLimits(t *testing.T) {
	asset := &models.Asset{
		Host:     strings.Repeat("x", 4000) + ".example.com",       // >1024
		Domain:   "example.com",
		URL:      "https://example.com/" + strings.Repeat("a", 6000), // >4096
		Title:    strings.Repeat("标题", 2000),                        // 4000 UTF-16 单元 >2048
		Server:   strings.Repeat("s", 2000),                         // >1024
		Products: repeatStrings("framework", 200),                   // >128
		Tags:     repeatStrings("tag", 200),                         // >64
	}
	got, ok := FromAsset(asset, time.Unix(1_700_000_000, 0))
	if !ok {
		t.Fatal("FromAsset dropped a valid asset")
	}

	for _, c := range []struct {
		name string
		got  int
		max  int
	}{
		{"host", utf16Len(got.Host), maxHostLen},
		{"url", utf16Len(got.URL), maxURLLen},
		{"title", utf16Len(got.Title), maxTitleLen},
		{"server", utf16Len(got.Server), maxServerLen},
	} {
		if c.got > c.max {
			t.Errorf("%s not clamped: got %d UTF-16 units, want <= %d", c.name, c.got, c.max)
		}
	}
	if len(got.Frameworks) > maxFrameworks {
		t.Errorf("frameworks not clamped: got %d, want <= %d", len(got.Frameworks), maxFrameworks)
	}
	if len(got.Tags) > maxTags {
		t.Errorf("tags not clamped: got %d, want <= %d", len(got.Tags), maxTags)
	}
	if !utf8.ValidString(got.Title) {
		t.Error("clamped title is not valid UTF-8 (split a rune)")
	}
}

// TestClampFieldCountsUTF16LikeZod 校验截断口径与 zod .max()（UTF-16 code unit）一致，
// 且在 rune 边界截断、不切碎增补平面字符（emoji 代理对）。
func TestClampFieldCountsUTF16LikeZod(t *testing.T) {
	// 每个 😀(U+1F600) 占 2 个 UTF-16 单元；预算 5 只能容下 2 个（4 单元），第 3 个会超。
	emoji := strings.Repeat("😀", 10)
	out := clampField(emoji, 5)
	if utf16Len(out) > 5 {
		t.Fatalf("clampField exceeded UTF-16 budget: got %d units for %q", utf16Len(out), out)
	}
	if !utf8.ValidString(out) {
		t.Fatal("clampField produced invalid UTF-8 (split a surrogate pair)")
	}
	if got := clampField("abcdef", 3); got != "abc" {
		t.Fatalf("ascii clamp = %q, want abc", got)
	}
	if got := clampField("abc", 0); got != "" {
		t.Fatalf("clampField(_, 0) = %q, want empty", got)
	}
	if got := clampField("abc", 10); got != "abc" {
		t.Fatalf("under-limit clamp = %q, want abc", got)
	}
}
