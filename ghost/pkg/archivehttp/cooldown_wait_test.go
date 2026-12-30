package archivehttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotWaitRechecksCooldownBeforeSending(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte("snapshot"))
	}))
	defer srv.Close()
	g := &gate{next: time.Now().Add(50 * time.Millisecond)}
	gates.Store(srv.Listener.Addr().String(), g)
	defer gates.Delete(srv.Listener.Addr().String())
	c := New()
	c.CacheDir, c.Interval, c.WaitForCooldown = t.TempDir(), 0, true
	done := make(chan error, 1)
	go func() { _, err := c.Get(context.Background(), srv.URL, nil, nil); done <- err }()
	// A request already waiting for a rate slot must observe a cooldown
	// announced by another in-flight request before using that slot.
	time.Sleep(15 * time.Millisecond)
	g.mu.Lock()
	g.cooldown = time.Now().Add(180 * time.Millisecond)
	g.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("request ignored the updated provider cooldown")
	}
	select {
	case err := <-done:
		if err != nil || calls.Load() != 1 {
			t.Fatalf("snapshot did not resume: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("snapshot remained blocked after cooldown")
	}
}

func TestSnapshotCooldownWaitingIsCancellable(t *testing.T) {
	g := &gate{cooldown: time.Now().Add(time.Hour)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.acquire(ctx, 0, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel was ignored: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := g.acquire(ctx, 0, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline was ignored: %v", err)
	}
}
