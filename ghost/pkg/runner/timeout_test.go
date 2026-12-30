package runner

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type blockingSource struct {
	*source.BaseSource
}

type partialTimeoutSource struct{ *source.BaseSource }

type deadlineProbeSource struct {
	*source.BaseSource
	hasDeadline bool
}

func (s *deadlineProbeSource) Accepts() []string { return []string{"domain"} }
func (s *deadlineProbeSource) Search(ctx context.Context, _ string, _ ...source.SearchOption) ([]*models.Asset, error) {
	_, s.hasDeadline = ctx.Deadline()
	return nil, nil
}

func TestPaginatedSourcesZeroTimeoutDoesNotAddDefaultDeadline(t *testing.T) {
	for _, name := range []string{"wayback", "wayback_params", "commoncrawl", "urlscan", "otx", "zerozone_mobile", "zerozone_extra", "zerozone_domain", "zerozone_code"} {
		for _, timeout := range []int{0, 1} {
			src := &deadlineProbeSource{BaseSource: source.NewBaseSource(name)}
			r := NewRunner(&Config{EnabledSources: []string{name}, MaxConcurrency: 1, PerSourceTimeout: timeout}, map[string]source.Source{name: src})
			if _, err := r.Run(context.Background(), "example.test"); err != nil {
				t.Fatal(err)
			}
			if src.hasDeadline != (timeout > 0) {
				t.Fatalf("timeout=%d hasDeadline=%v", timeout, src.hasDeadline)
			}
		}
	}
}

func (s *partialTimeoutSource) Accepts() []string { return []string{"domain"} }
func (s *partialTimeoutSource) Search(ctx context.Context, _ string, _ ...source.SearchOption) ([]*models.Asset, error) {
	<-ctx.Done()
	return []*models.Asset{{Host: "known.example.test"}}, nil
}

func TestTimeoutAfterPartialDataCannotBeReportedAsSuccess(t *testing.T) {
	src := &partialTimeoutSource{BaseSource: source.NewBaseSource("partial")}
	var done SourceEvent
	r := NewRunner(&Config{EnabledSources: []string{"partial"}, MaxConcurrency: 1, PerSourceTimeout: 1,
		OnEvent: func(event SourceEvent) {
			if event.Phase == "done" {
				done = event
			}
		},
	}, map[string]source.Source{"partial": src})
	assets, err := r.Run(context.Background(), "example.test")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline did not propagate: %v", err)
	}
	if len(assets) != 1 || assets[0].Host != "known.example.test" {
		t.Fatalf("partial data discarded: %+v", assets)
	}
	if done.Status != "timeout" || done.Count != 1 {
		t.Fatalf("partial timeout misreported: %+v", done)
	}
}

func (s *blockingSource) Accepts() []string { return []string{"domain"} }

func (s *blockingSource) Search(ctx context.Context, _ string, _ ...source.SearchOption) ([]*models.Asset, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestPerSourceTimeoutIsClassifiedBeforeChildCancel(t *testing.T) {
	// This source returns context.DeadlineExceeded. The runner must preserve the
	// timeout classification even though it cancels the child context for cleanup
	// immediately after Search returns.
	src := &blockingSource{BaseSource: source.NewBaseSource("blocking")}
	var events []SourceEvent
	r := NewRunner(&Config{
		EnabledSources:   []string{"blocking"},
		MaxConcurrency:   1,
		PerSourceTimeout: 1,
		OnEvent:          func(ev SourceEvent) { events = append(events, ev) },
	}, map[string]source.Source{"blocking": src})

	_, err := r.Run(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if len(events) != 2 || events[1].Status != "timeout" || !events[1].Retryable {
		t.Fatalf("unexpected source events: %+v", events)
	}
}
