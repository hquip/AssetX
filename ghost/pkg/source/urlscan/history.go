// Native source adapted from URLFinder's cursor pagination and waymore's
// archived-response workflow. See third_party/{urlfinder,waymore}/LICENSE*.
package urlscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type URLScan struct {
	*source.BaseSource
	client   *archivehttp.Client
	endpoint string
}

func NewURLScan() *URLScan {
	c := archivehttp.New()
	c.Interval = 2 * time.Second
	return &URLScan{BaseSource: source.NewBaseSource("urlscan"), client: c, endpoint: "https://urlscan.io"}
}
func (s *URLScan) Accepts() []string { return []string{"domain", "url", "ip"} }
func (s *URLScan) SetConfig(cfg map[string]any) error {
	s.client.Configure(cfg)
	return s.BaseSource.SetConfig(cfg)
}
func validObject(r *archivehttp.Response) error {
	var v map[string]json.RawMessage
	if json.Unmarshal(r.Body, &v) != nil || v == nil {
		return fmt.Errorf("urlscan invalid JSON response")
	}
	return nil
}
func (s *URLScan) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	root := archivehttp.Host(target)
	headers := http.Header{}
	if s.Key() != "" {
		headers.Set("API-Key", s.Key())
	}
	assets := []*models.Asset{}
	seen := map[string]bool{}
	seenCursor := map[string]bool{}
	seenScan := map[string]bool{}
	cursor := ""
	currentScan := ""
	var failures []error
	add := func(raw, stamp, mime, digest string, status int) *models.Asset {
		if !archivehttp.InScope(raw, root) {
			return nil
		}
		key := raw + "\x00" + digest
		if digest == "" {
			key += "\x00" + stamp + "\x00" + currentScan
		}
		if seen[key] {
			return nil
		}
		a := archivehttp.Record(raw, s.Name(), stamp, mime, digest, status)
		if a != nil && digest == "" {
			a.WithRaw("dedup_key", archivehttp.Identity(s.Name(), raw, "", stamp+currentScan))
		}
		if a != nil {
			seen[key] = true
			assets = append(assets, a)
		}
		return a
	}
	for {
		query := url.Values{"q": {"domain:" + root}, "size": {"100"}}
		if cursor != "" {
			query.Set("search_after", cursor)
		}
		response, err := s.client.Get(ctx, s.endpoint+"/api/v1/search/?"+query.Encode(), headers, validObject)
		if err != nil {
			failures = append(failures, err)
			break
		}
		var page struct {
			Results []struct {
				ID   string            `json:"_id"`
				Sort []json.RawMessage `json:"sort"`
				Page struct {
					URL   string `json:"url"`
					Title string `json:"title"`
					IP    string `json:"ip"`
				} `json:"page"`
				Task struct {
					URL  string `json:"url"`
					Time string `json:"time"`
				} `json:"task"`
			} `json:"results"`
			HasMore bool `json:"has_more"`
		}
		if err := json.Unmarshal(response.Body, &page); err != nil {
			failures = append(failures, err)
			break
		}
		var shape map[string]json.RawMessage
		json.Unmarshal(response.Body, &shape)
		if _, ok := shape["results"]; !ok {
			failures = append(failures, fmt.Errorf("urlscan search results missing"))
			break
		}
		for _, scan := range page.Results {
			currentScan = scan.ID
			stamp := ""
			if at, err := time.Parse(time.RFC3339Nano, scan.Task.Time); err == nil {
				stamp = at.UTC().Format("20060102150405")
			}
			if a := add(scan.Page.URL, stamp, "text/html", "", 200); a != nil {
				a.WithTitle(scan.Page.Title).WithIP(scan.Page.IP).WithRaw("urlscan_uuid", scan.ID)
				if regexp.MustCompile(`^[a-fA-F0-9-]{36}$`).MatchString(scan.ID) {
					a.WithRaw("snapshot_raw_url", s.endpoint+"/dom/"+scan.ID+"/").WithRaw("archive_transport", "urlscan")
				}
			}
			if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
				return assets, errors.Join(failures...)
			}
			if seenScan[scan.ID] || !regexp.MustCompile(`^[a-fA-F0-9-]{36}$`).MatchString(scan.ID) {
				continue
			}
			seenScan[scan.ID] = true
			result, err := s.client.Get(ctx, s.endpoint+"/api/v1/result/"+scan.ID+"/", headers, validObject)
			if err != nil {
				failures = append(failures, fmt.Errorf("urlscan scan detail: %w", err))
				continue
			}
			var detail struct {
				Data struct {
					Requests []struct {
						Request struct {
							Request struct {
								URL string `json:"url"`
							} `json:"request"`
						} `json:"request"`
						Response struct {
							Hash     string `json:"hash"`
							Response struct {
								URL    string `json:"url"`
								Status int    `json:"status"`
								MIME   string `json:"mimeType"`
							} `json:"response"`
						} `json:"response"`
					} `json:"requests"`
				} `json:"data"`
			}
			if err := json.Unmarshal(result.Body, &detail); err != nil {
				failures = append(failures, err)
				continue
			}
			for _, record := range detail.Data.Requests {
				raw := record.Request.Request.URL
				if raw == "" {
					raw = record.Response.Response.URL
				}
				a := add(raw, stamp, record.Response.Response.MIME, record.Response.Hash, record.Response.Response.Status)
				if a == nil {
					continue
				}
				a.WithRaw("urlscan_uuid", scan.ID)
				if regexp.MustCompile(`^[a-fA-F0-9]{64}$`).MatchString(record.Response.Hash) {
					a.WithRaw("snapshot_raw_url", s.endpoint+"/responses/"+record.Response.Hash+"/").WithRaw("archive_transport", "urlscan")
				}
				if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
					return assets, errors.Join(failures...)
				}
			}
		}
		if len(page.Results) == 0 || (!page.HasMore && len(page.Results) < 100) {
			break
		}
		last := page.Results[len(page.Results)-1]
		if len(last.Sort) < 2 {
			if page.HasMore {
				failures = append(failures, fmt.Errorf("urlscan pagination cursor missing"))
			}
			break
		}
		parts := []string{}
		for _, v := range last.Sort {
			var value any
			if json.Unmarshal(v, &value) != nil {
				continue
			}
			switch n := value.(type) {
			case string:
				parts = append(parts, n)
			case float64:
				parts = append(parts, strconv.FormatFloat(n, 'f', -1, 64))
			}
		}
		cursor = strings.Join(parts, ",")
		if cursor == "" || seenCursor[cursor] {
			failures = append(failures, fmt.Errorf("urlscan repeated pagination cursor"))
			break
		}
		seenCursor[cursor] = true
	}
	return assets, errors.Join(failures...)
}
