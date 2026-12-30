package httpx

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFingerprintMatchingHonorsCancellationAndPreservesNormalMatches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := []byte(strings.Repeat("body", 1<<19))
	started := time.Now()
	if got := matchFingerprintsContext(ctx, http.Header{}, body, "", ""); len(got) != 0 {
		t.Fatal("cancelled fingerprint work ran")
	}
	if time.Since(started) > time.Second {
		t.Fatal("cancelled fingerprint work remained expensive")
	}
	header := http.Header{"Server": []string{"nginx"}}
	plain := []byte("<html>fixture</html>")
	want := matchFingerprints(header, plain, "", "")
	got := matchFingerprintsContext(context.Background(), header, plain, "", "")
	if strings.Join(want, ",") != strings.Join(got, ",") || len(got) == 0 {
		t.Fatalf("normal fingerprint matches changed: %v %v", want, got)
	}
}
