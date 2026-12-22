package tunnel

import (
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type idleCloseProbe struct {
	closed atomic.Int32
}

type fullCloseProbe struct {
	closed     atomic.Int32
	idleClosed atomic.Int32
}

func (p *fullCloseProbe) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("probe transport")
}

func (p *fullCloseProbe) Close() error {
	p.closed.Add(1)
	return nil
}

func (p *fullCloseProbe) CloseIdleConnections() {
	p.idleClosed.Add(1)
}

func (p *idleCloseProbe) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("probe transport")
}

func (p *idleCloseProbe) CloseIdleConnections() {
	p.closed.Add(1)
}

func TestTransportCachePrefersFullCloseForClosableTransport(t *testing.T) {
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

	probe := &fullCloseProbe{}
	const key = "h3|close-probe"
	transportMu.Lock()
	transportCache[key] = probe
	transportLastUsed[key] = time.Now().Add(-2 * transportCacheIdleTTL)
	transportRefs[key] = 0
	pruneTransportCacheLocked(time.Now())
	_, cached := transportCache[key]
	transportMu.Unlock()

	if cached {
		t.Fatal("expired closable transport remained cached")
	}
	if got := probe.closed.Load(); got != 1 {
		t.Fatalf("Close calls = %d, want 1", got)
	}
	if got := probe.idleClosed.Load(); got != 0 {
		t.Fatalf("CloseIdleConnections calls = %d, want 0 when full Close is available", got)
	}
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

func TestHTTP3TransportCacheWaitsForLastLease(t *testing.T) {
	transportMu.Lock()
	oldCache, oldLastUsed, oldRefs := transportCache, transportLastUsed, transportRefs
	transportCache = make(map[string]http.RoundTripper)
	transportLastUsed = make(map[string]time.Time)
	transportRefs = make(map[string]int)
	transportMu.Unlock()
	defer func() {
		transportMu.Lock()
		for _, rt := range transportCache {
			if h3, ok := rt.(*http3.Transport); ok {
				_ = h3.Close()
			}
		}
		transportCache, transportLastUsed, transportRefs = oldCache, oldLastUsed, oldRefs
		transportMu.Unlock()
	}()

	cfg := &DialConfig{SNI: "cdn.example.test", ALPN: "h3", TransportKey: "h3-lease-test"}
	protos := buildNextProtos(cfg.ALPN)
	rt, release := selectTransportForSession("h3", cfg, protos, true, "127.0.0.1:443")
	if rt == nil || release == nil {
		t.Fatal("failed to create HTTP/3 transport lease")
	}
	key := transportCacheKey("h3", cfg, protos, "127.0.0.1:443")

	transportMu.Lock()
	transportLastUsed[key] = time.Now().Add(-2 * transportCacheIdleTTL)
	pruneTransportCacheLocked(time.Now())
	stillCached := transportCache[key] == rt
	transportMu.Unlock()
	if !stillCached {
		t.Fatal("HTTP/3 transport was evicted while a session held a lease")
	}

	release()
	transportMu.Lock()
	transportLastUsed[key] = time.Now().Add(-2 * transportCacheIdleTTL)
	pruneTransportCacheLocked(time.Now())
	_, stillCached = transportCache[key]
	transportMu.Unlock()
	if stillCached {
		t.Fatal("HTTP/3 transport remained cached after its last lease and idle expiry")
	}
}

func TestTransportLeaseIsAtomicWithCapacityPruning(t *testing.T) {
	transportMu.Lock()
	oldCache, oldLastUsed, oldRefs := transportCache, transportLastUsed, transportRefs
	transportCache = make(map[string]http.RoundTripper)
	transportLastUsed = make(map[string]time.Time)
	transportRefs = make(map[string]int)
	transportMu.Unlock()
	defer func() {
		transportMu.Lock()
		for _, rt := range transportCache {
			if h3, ok := rt.(*http3.Transport); ok {
				_ = h3.Close()
			}
		}
		transportCache, transportLastUsed, transportRefs = oldCache, oldLastUsed, oldRefs
		transportMu.Unlock()
	}()

	// Fill the cache with idle candidates. Acquiring the next transport must
	// increment its lease before any concurrent capacity prune can see it.
	transportMu.Lock()
	for i := 0; i < transportCacheMaxEntries; i++ {
		key := fmt.Sprintf("idle-%03d", i)
		transportCache[key] = &idleCloseProbe{}
		transportLastUsed[key] = time.Now().Add(-time.Duration(i+1) * time.Second)
		transportRefs[key] = 0
	}
	transportMu.Unlock()

	cfg := &DialConfig{ALPN: "h1", TransportKey: "atomic-lease-test"}
	rt, release := selectTransportForSession("http/1.1", cfg, []string{"http/1.1"}, true, "127.0.0.1:443")
	if rt == nil || release == nil {
		t.Fatal("failed to acquire transport lease")
	}
	key := transportCacheKey("http/1.1", cfg, []string{"http/1.1"}, "127.0.0.1:443")

	transportMu.Lock()
	if got := transportRefs[key]; got != 1 {
		transportMu.Unlock()
		t.Fatalf("new transport refs = %d, want 1", got)
	}
	pruneTransportCacheLocked(time.Now())
	got := transportCache[key]
	refs := transportRefs[key]
	transportMu.Unlock()
	if got != rt || refs != 1 {
		t.Fatal("capacity pruning evicted a transport with an active lease")
	}
	release()
}
