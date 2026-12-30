// Pagination follows ProjectDiscovery URLFinder's Common Crawl source.
// MIT attribution: third_party/urlfinder/LICENSE.md.
package commoncrawl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type Source struct {
	*source.BaseSource
	client     *archivehttp.Client
	endpoint   string
	maxIndexes int
}

func New() *Source {
	return &Source{BaseSource: source.NewBaseSource("commoncrawl"), client: archivehttp.New(), endpoint: "https://index.commoncrawl.org"}
}
func (s *Source) Accepts() []string { return []string{"domain"} }
func (s *Source) SetConfig(cfg map[string]any) error {
	s.client.Configure(cfg)
	if n, ok := cfg["max_indexes"].(int); ok && n >= 0 {
		s.maxIndexes = n
	}
	return s.BaseSource.SetConfig(cfg)
}
func validJSON(r *archivehttp.Response) error {
	if !json.Valid(r.Body) {
		return fmt.Errorf("commoncrawl returned invalid JSON")
	}
	return nil
}
func (s *Source) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	host := archivehttp.Host(target)
	response, err := s.client.Get(ctx, s.endpoint+"/collinfo.json", nil, validJSON)
	if err != nil {
		return nil, err
	}
	var indexes []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body, &indexes); err != nil || len(indexes) == 0 {
		return nil, fmt.Errorf("commoncrawl index list unavailable")
	}
	assets := []*models.Asset{}
	seen := map[string]bool{}
	var failures []error
	for index, item := range indexes {
		if s.maxIndexes > 0 && index >= s.maxIndexes {
			break
		}
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
		if !strings.HasPrefix(item.ID, "CC-MAIN-") || strings.ContainsAny(item.ID, "/?#\\") {
			continue
		}
		endpoint := s.endpoint + "/" + item.ID + "-index"
		query := url.Values{"url": {"*." + host + "/*"}, "output": {"json"}, "pageSize": {"1"}, "showNumPages": {"true"}}
		response, err = s.client.Get(ctx, endpoint+"?"+query.Encode(), nil, validJSON)
		if response != nil && response.Status == 404 {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("commoncrawl %s: %w", item.ID, err))
			continue
		}
		var info struct {
			Pages int `json:"pages"`
		}
		var pageShape map[string]json.RawMessage
		json.Unmarshal(response.Body, &pageShape)
		if _, exists := pageShape["pages"]; !exists {
			failures = append(failures, fmt.Errorf("commoncrawl page count missing"))
			continue
		}
		if err = json.Unmarshal(response.Body, &info); err != nil {
			failures = append(failures, err)
			continue
		}
		query.Del("showNumPages")
		for page := 0; page < info.Pages; page++ {
			query.Set("page", strconv.Itoa(page))
			response, err = s.client.Get(ctx, endpoint+"?"+query.Encode(), nil, func(r *archivehttp.Response) error {
				for _, line := range bytes.Split(r.Body, []byte{'\n'}) {
					if len(bytes.TrimSpace(line)) > 0 && !json.Valid(line) {
						return fmt.Errorf("commoncrawl invalid index row")
					}
				}
				return nil
			})
			if err != nil {
				failures = append(failures, fmt.Errorf("commoncrawl %s page %d: %w", item.ID, page, err))
				break
			}
			for _, line := range bytes.Split(response.Body, []byte{'\n'}) {
				var row struct {
					URL       string `json:"url"`
					Timestamp string `json:"timestamp"`
					MIME      string `json:"mime"`
					Status    string `json:"status"`
					Digest    string `json:"digest"`
					Filename  string `json:"filename"`
					Offset    string `json:"offset"`
					Length    string `json:"length"`
				}
				if json.Unmarshal(line, &row) != nil || !archivehttp.InScope(row.URL, host) {
					continue
				}
				status, _ := strconv.Atoi(row.Status)
				key := row.URL + "\x00" + row.Digest
				if row.Digest == "" {
					key += "\x00" + row.Timestamp
				}
				if seen[key] {
					continue
				}
				a := archivehttp.Record(row.URL, s.Name(), row.Timestamp, row.MIME, row.Digest, status)
				if a == nil {
					continue
				}
				seen[key] = true
				a.WithRaw("commoncrawl_index", item.ID).WithRaw("warc_filename", row.Filename).WithRaw("warc_offset", row.Offset).WithRaw("warc_length", row.Length)
				assets = append(assets, a)
				if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
					return assets, errors.Join(failures...)
				}
			}
		}
	}
	return assets, errors.Join(failures...)
}
