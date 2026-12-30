// URL paging adapted from ProjectDiscovery URLFinder; see third_party/urlfinder.
package otx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type OTX struct {
	*source.BaseSource
	client   *archivehttp.Client
	endpoint string
}

func NewOTX() *OTX {
	return &OTX{BaseSource: source.NewBaseSource("otx"), client: archivehttp.New(), endpoint: "https://otx.alienvault.com"}
}
func (s *OTX) Accepts() []string { return []string{"domain", "ip"} }
func (s *OTX) SetConfig(cfg map[string]any) error {
	s.client.Configure(cfg)
	return s.BaseSource.SetConfig(cfg)
}
func validObject(r *archivehttp.Response) error {
	var v map[string]json.RawMessage
	if json.Unmarshal(r.Body, &v) != nil || v == nil {
		return fmt.Errorf("otx invalid JSON response")
	}
	return nil
}
func (s *OTX) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	root := archivehttp.Host(target)
	headers := http.Header{}
	if s.Key() != "" {
		headers.Set("X-OTX-API-KEY", s.Key())
	}
	kind := "domain"
	if ip := net.ParseIP(root); ip != nil {
		kind = "IPv6"
		if ip.To4() != nil {
			kind = "IPv4"
		}
	}
	base := s.endpoint + "/api/v1/indicators/" + kind + "/" + url.PathEscape(root)
	assets := []*models.Asset{}
	seen := map[string]bool{}
	var failures []error
	response, err := s.client.Get(ctx, base+"/passive_dns", headers, validObject)
	if err == nil {
		var data struct {
			Records []struct {
				Host  string `json:"hostname"`
				IP    string `json:"address"`
				First string `json:"first"`
				Last  string `json:"last"`
			} `json:"passive_dns"`
		}
		if json.Unmarshal(response.Body, &data) != nil {
			return nil, fmt.Errorf("otx invalid passive DNS records")
		}
		for _, row := range data.Records {
			if kind == "domain" && !archivehttp.InScope("https://"+row.Host+"/", root) {
				continue
			}
			key := row.Host + "\x00" + row.IP
			if seen[key] {
				continue
			}
			seen[key] = true
			assets = append(assets, models.NewAsset().WithHost(row.Host).WithDomain(row.Host).WithIP(row.IP).WithSource(s.Name()).WithTags("otx", "pdns").WithRaw("first", row.First).WithRaw("last", row.Last))
			if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
				return assets, nil
			}
		}
	} else if response == nil || (response.Status != 403 && response.Status != 401) {
		failures = append(failures, fmt.Errorf("otx passive DNS: %w", err))
	}
	pages := map[string]bool{}
	for page := 1; ; page++ {
		response, err = s.client.Get(ctx, base+"/url_list?limit=100&page="+strconv.Itoa(page), headers, validObject)
		if err != nil {
			failures = append(failures, fmt.Errorf("otx URL page %d: %w", page, err))
			break
		}
		var data struct {
			URLs []struct {
				URL  string `json:"url"`
				Date string `json:"date"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		var shape map[string]json.RawMessage
		json.Unmarshal(response.Body, &shape)
		if _, ok := shape["url_list"]; !ok {
			failures = append(failures, fmt.Errorf("otx URL list missing"))
			break
		}
		if json.Unmarshal(response.Body, &data) != nil {
			failures = append(failures, fmt.Errorf("otx invalid URL list"))
			break
		}
		signature := fmt.Sprintf("%x", sha256.Sum256(response.Body))
		if pages[signature] && len(data.URLs) > 0 {
			failures = append(failures, fmt.Errorf("otx repeated URL page"))
			break
		}
		pages[signature] = true
		for _, row := range data.URLs {
			if !archivehttp.InScope(row.URL, root) || seen[row.URL] {
				continue
			}
			a := archivehttp.Record(row.URL, s.Name(), "", "", "", 0)
			if a == nil {
				continue
			}
			seen[row.URL] = true
			a.WithRaw("provider_record_time", row.Date)
			assets = append(assets, a)
			if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
				return assets, errors.Join(failures...)
			}
		}
		if !data.HasNext {
			break
		}
		if len(data.URLs) == 0 {
			failures = append(failures, fmt.Errorf("otx empty page claimed more records"))
			break
		}
	}
	return assets, errors.Join(failures...)
}
