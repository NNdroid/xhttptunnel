package tunnel

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type idleCloseProbe struct {
	closed atomic.Int32
}

func (p *idleCloseProbe) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("probe transport")
}

func (p *idleCloseProbe) CloseIdleConnections() {
	p.closed.Add(1)
}

func TestTransportCachePrunesOnlyUnleasedIdleEntries(t *testing.T) {
	transportMu.Lock()
	oldCache, oldLastUsed, oldRefs := transportCache, transportLastUsed, transportRefs
	transportCache = make(map[string]http.RoundTripper)
	transportLastUsed = make(map[string]time.Time)
	transportRefs = make(map[string]int)
	transportMu.Unlock()
	defer func() {
		transportMu.Lock()
		transportCache, transportLastUsed, transportRefs = oldCache, oldLastUsed, oldRefs
		transportMu.Unlock()
	}()

	probe := &idleCloseProbe{}
	const key = "h1|example.test:443|example.test||http/1.1|test-key|"
	transportMu.Lock()
	transportCache[key] = probe
	transportLastUsed[key] = time.Now().Add(-2 * transportCacheIdleTTL)
	transportRefs[key] = 1
	pruneTransportCacheLocked(time.Now())
	if transportCache[key] != probe {
		transportMu.Unlock()
		t.Fatal("pruned transport while a session still held a lease")
	}
	if got := probe.closed.Load(); got != 0 {
		transportMu.Unlock()
		t.Fatalf("CloseIdleConnections called for leased transport: %d", got)
	}

	transportRefs[key] = 0
	pruneTransportCacheLocked(time.Now())
	_, exists := transportCache[key]
	_, hasLastUsed := transportLastUsed[key]
	_, hasRefs := transportRefs[key]
	transportMu.Unlock()

	if exists || hasLastUsed || hasRefs {
		t.Fatal("idle unleased transport metadata was not removed")
	}
	if got := probe.closed.Load(); got != 1 {
		t.Fatalf("CloseIdleConnections calls = %d, want 1", got)
	}
}

func TestTransportLeaseReleaseIsIdempotent(t *testing.T) {
	transportMu.Lock()
	oldCache, oldLastUsed, oldRefs := transportCache, transportLastUsed, transportRefs
	transportCache = make(map[string]http.RoundTripper)
	transportLastUsed = make(map[string]time.Time)
	transportRefs = make(map[string]int)
	transportMu.Unlock()
	defer func() {
		transportMu.Lock()
		transportCache, transportLastUsed, transportRefs = oldCache, oldLastUsed, oldRefs
		transportMu.Unlock()
	}()

	cfg := &DialConfig{ALPN: "h1", TransportKey: "lease-test"}
	rt, release := selectTransportForSession("http/1.1", cfg, []string{"http/1.1"}, true, "127.0.0.1:443")
	if rt == nil || release == nil {
		t.Fatal("failed to create transport lease")
	}
	key := transportCacheKey("http/1.1", cfg, []string{"http/1.1"}, "127.0.0.1:443")
	transportMu.Lock()
	if got := transportRefs[key]; got != 1 {
		transportMu.Unlock()
		t.Fatalf("transport refs = %d, want 1", got)
	}
	transportMu.Unlock()

	release()
	release()
	transportMu.Lock()
	got := transportRefs[key]
	transportMu.Unlock()
	if got != 0 {
		t.Fatalf("transport refs after repeated release = %d, want 0", got)
	}
}
