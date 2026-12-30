package leak_index

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// LeakIndex 本地泄露索引：扫描本地文件目录中包含 target 的行
// 默认读 data/leaks 下的文本文件（邮箱、凭据、URL、paste 导出）。
// 可通过配置项 dir 调整扫描路径，max_file_size_mb 限制单文件大小。
type LeakIndex struct {
	*source.BaseSource
	dir         string
	maxFileSize int64
}

func NewLeakIndex() *LeakIndex {
	return &LeakIndex{
		BaseSource:  source.NewBaseSource("leak_index"),
		dir:         "data/leaks",
		maxFileSize: 64 * 1024 * 1024, // 64MB 单文件上限
	}
}

func (s *LeakIndex) Name() string      { return s.BaseSource.Name() }
func (s *LeakIndex) Accepts() []string { return []string{"email", "domain", "keyword"} }
func (s *LeakIndex) NeedsKey() bool    { return false }
func (s *LeakIndex) SetConfig(cfg map[string]any) error {
	if err := s.BaseSource.SetConfig(cfg); err != nil {
		return err
	}
	if v, ok := cfg["dir"].(string); ok && v != "" {
		s.dir = v
	}
	if v, ok := cfg["max_file_size_mb"].(int); ok && v > 0 {
		s.maxFileSize = int64(v) * 1024 * 1024
	}
	return nil
}

func (s *LeakIndex) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 100}
	for _, opt := range opts {
		opt(cfg)
	}
	q := strings.TrimSpace(target)
	if q == "" {
		return nil, nil
	}
	info, err := os.Stat(s.dir)
	if err != nil || !info.IsDir() {
		return nil, nil // 未配置本地泄露目录，黙认返回空
	}

	qlow := strings.ToLower(q)
	var out []*models.Asset
	err = filepath.Walk(s.dir, func(path string, fi os.FileInfo, werr error) error {
		if werr != nil || fi == nil || fi.IsDir() {
			return nil
		}
		if fi.Size() > s.maxFileSize {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		f, e := os.Open(path)
		if e != nil {
			return nil
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Text()
			if !strings.Contains(strings.ToLower(line), qlow) {
				continue
			}
			leakName := filepath.Base(path)
			contextStr := line
			if len(contextStr) > 240 {
				contextStr = contextStr[:240] + "…"
			}
			type_ := classifyLeakLine(line)
			tags := []string{"leak", "darknet", "index", "type:" + type_, "leak:" + leakName}
			if type_ == "credential" || type_ == "document" {
				tags = append(tags, "high-value")
			}
			a := models.NewAsset().
				WithTitle(fmt.Sprintf("[leak/%s] %s", type_, contextStr)).
				WithSource("leak_index").
				WithTags(tags...).
				WithRaw("leak_name", leakName).WithRaw("file", path).WithRaw("line", fmt.Sprintf("%d", lineNo)).
				WithRaw("context", contextStr).WithRaw("leak_type", type_)
			out = append(out, a)
			if len(out) >= cfg.MaxAssets {
				return fmt.Errorf("__done__")
			}
		}
		return nil
	})
	if err != nil && err.Error() != "__done__" && err != context.Canceled && err != context.DeadlineExceeded {
		return out, err
	}
	return out, nil
}

func classifyLeakLine(line string) string {
	l := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.Contains(l, "@") && (strings.Contains(l, ":") || strings.Contains(l, ";") || strings.Contains(l, "|")):
		return "credential"
	case strings.Contains(l, "@"):
		return "email"
	case strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://"):
		return "url"
	case strings.Contains(l, "-----begin"):
		return "document"
	default:
		return "text"
	}
}
