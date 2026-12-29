package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

const (
	// clientRequestTimeout bounds a single poll request, including reading its
	// response body. It is the ceiling for a server that does not advertise
	// its own long-poll timeout; a server that does gets a tighter, derived
	// bound instead (see pollRequestTimeout).
	clientRequestTimeout = 90 * time.Second
	// pollTimeoutGrace is added to the server's advertised long-poll timeout
	// to get the client's own request deadline. The grace covers the round
	// trip the poll itself spends on the wire, plus the jitter a CDN adds on
	// top. Without it a healthy poll on a slow link would be cut off by the
	// client's own deadline, which is the failure this whole mechanism
	// exists to avoid.
	pollTimeoutGrace = 15 * time.Second
	// pollTimeoutGraceCap bounds the grace, so a server that advertises a
	// very long poll does not turn the client's deadline into an unbounded
	// wait of its own.
	pollTimeoutGraceCap = 30 * time.Second
	// pollRestartBackoffCap is the longest the poll pump waits between
	// recovery rounds.
	pollRestartBackoffCap = 30 * time.Second
	// pollFailureRetryInterval is the pause between two failed polls. It is
	// the cost of a failure that did not have to wait out the deadline.
	pollFailureRetryInterval = 300 * time.Millisecond
	// pollFailureBudget is how long a worker keeps retrying one connection
	// before concluding that the connection itself is gone. It has to be at
	// least one failure long, because a single failure can cost the whole
	// deadline when the path is slow, and it has to be several failures long
	// on a fast path, because giving up on a connection and building a new
	// one costs a handshake — and a worker that gives up too eagerly turns a
	// flaky link into a reconnect storm.
	//
	// It is a target rather than a hard bound. The minimum number of
	// attempts overrides it when a single failure is more expensive than the
	// budget, which is the case for a server that does not advertise its
	// window: the fallback deadline is a minute and a half, so three
	// attempts cost four and a half minutes whatever the budget says. That
	// is the price of not giving up on the first slow response.
	pollFailureBudget = 3 * time.Minute
	// pollFailureThresholdMin and pollFailureThresholdMax bracket the count
	// derived from the budget, so an unknown window still gets a sane number
	// and a very short window does not produce a threshold of one.
	pollFailureThresholdMin = 3
	pollFailureThresholdMax = 20
	// pollBodyBudgetFloor is the shortest a poll body may take to arrive.
	// Below this a body in transit is indistinguishable from a stalled one,
	// and the transfer of a quarter of a megabyte on a slow link needs more
	// than a moment.
	pollBodyBudgetFloor = 30 * time.Second
	// protoCacheTTL keeps a negotiated protocol per endpoint. Without it every
	// tunnel connection pays for its own QUIC probe plus TLS handshake.
	protoCacheTTL = 5 * time.Minute
	// protoCacheMaxEntries bounds memory when callers rotate endpoint or routing keys.
	protoCacheMaxEntries = 256
	// h3ProbeTimeout bounds the QUIC handshake probe.
	h3ProbeTimeout = 1800 * time.Millisecond
	// dialTimeout bounds establishing the underlying TCP connection.
	dialTimeout = 10 * time.Second
	// sharedMaxIdleConns caps idle keep-alive sockets for one shared transport.
	sharedMaxIdleConns = 512
	// transportCacheIdleTTL retains unreferenced transports briefly so nearby
	// short-lived sessions can reuse their warm connection pools.
	transportCacheIdleTTL = 10 * time.Minute
	// transportCacheMaxEntries bounds idle cache growth when endpoints or
	// injected routing keys rotate frequently.
	transportCacheMaxEntries = 128

	// minPumpWorkers is the number of polling workers every session keeps
	// alive. One of them holds the long poll that carries downlink traffic;
	// the other parks on the write buffer so uplink data is sent the instant
	// it arrives instead of waiting for that long poll to come back. Only the
	// long poll costs a request against the CDN.
	minPumpWorkers = 2
	// maxPumpWorkers caps concurrent polls for one busy session. It is the
	// default ceiling; ClientConfig.MaxPollWorkers raises it for
	// bandwidth-delay products that 8 × chunk_size cannot cover.
	maxPumpWorkers = 8
	// maxPollWorkersLimit bounds an explicit MaxPollWorkers setting. Each
	// worker is one in-flight POST against the CDN, so the ceiling keeps a
	// misconfiguration from turning one session into a request storm.
	maxPollWorkersLimit = 32
	// maxIdlePollers bounds the downlink prefetch pipeline independently of
	// the uplink sender, avoiding an idle request storm on every session.
	maxIdlePollers = 2
)

func pollWorkerLimit(n int) int {
	switch {
	case n <= 0:
		return maxPumpWorkers
	case n < minPumpWorkers:
		return minPumpWorkers
	case n > maxPollWorkersLimit:
		return maxPollWorkersLimit
	default:
		return n
	}
}

// ValidatePollWorkers checks a max_poll_workers setting without constructing
// a Client or Server. 0 selects the default; explicit values are accepted in
// the range the engine would clamp to.
func ValidatePollWorkers(n int) error {
	if n == 0 {
		return nil
	}
	if n < minPumpWorkers || n > maxPollWorkersLimit {
		return fmt.Errorf("max_poll_workers must be 0 or %d-%d", minPumpWorkers, maxPollWorkersLimit)
	}
	return nil
}

const (
	// defaultMaxClientConns caps concurrent local connections per client
	// when ClientConfig.MaxConns is unset.
	defaultMaxClientConns = 2000

	// defaultClientIdleTimeout is how long a local TCP connection may stay
	// silent before it is dropped. Refreshed on every successful read;
	// configurable via ClientConfig.IdleTimeout.
	defaultClientIdleTimeout = 15 * time.Minute
)

// pollRestartBackoff is the wait before the poll pump starts a fresh round
// after the previous one died. It grows exponentially and is capped, and it
// carries equal jitter: the delay is drawn from the upper half of the
// interval, so it is never shorter than half the nominal value and never
// longer than the full one.
func pollRestartBackoff(restarts int) time.Duration {
	base := 2 * time.Second
	for i := 1; i < restarts && base < pollRestartBackoffCap; i++ {
		base *= 2
	}
	if base > pollRestartBackoffCap {
		base = pollRestartBackoffCap
	}
	half := base / 2
	return half + time.Duration(mrand.Int63n(int64(base-half)+1))
}

// pollCloseFlushTimeout gives a queued close record enough time to be sent
// using the server-advertised poll window.
func pollCloseFlushTimeout(serverWait time.Duration) time.Duration {
	if serverWait <= 0 || serverWait > 60*time.Second {
		serverWait = longPollTimeout
	}
	return serverWait + time.Second
}

func pollRequestTimeout(serverWait time.Duration) time.Duration {
	if serverWait <= 0 {
		return clientRequestTimeout
	}
	grace := pollTimeoutGrace
	if grace > pollTimeoutGraceCap {
		grace = pollTimeoutGraceCap
	}
	deadline := serverWait + grace
	if deadline > clientRequestTimeout {
		return clientRequestTimeout
	}
	return deadline
}

// pollFailureThreshold converts the retry time budget into a bounded number
// of consecutive failed Poll completions. A long request timeout must not
// reduce the budget to one or two transient failures.
func pollFailureThreshold(requestTimeout time.Duration) int {
	if requestTimeout <= 0 {
		requestTimeout = clientRequestTimeout
	}
	threshold := int((pollFailureBudget + requestTimeout - 1) / requestTimeout)
	if threshold < pollFailureThresholdMin {
		return pollFailureThresholdMin
	}
	if threshold > pollFailureThresholdMax {
		return pollFailureThresholdMax
	}
	return threshold
}

var (
	// transportCache shares transports per endpoint. Entries are retained while
	// sessions hold leases and are reaped after a bounded idle period.
	transportMu       sync.Mutex
	transportCache    = map[string]http.RoundTripper{}
	transportLastUsed = map[string]time.Time{}
	transportRefs     = map[string]int{}

	// protoCache memoises the protocol negotiated for an endpoint. Package
	// level for the same reason as transportCache.
	protoMu    sync.Mutex
	protoCache = map[string]protoEntry{}

	// customTransportSerial gives clients with injected network dialers an
	// isolated transport cache namespace unless the embedder supplies an
	// explicit TransportKey. Reusing a transport created for another Android
	// Network / bound interface would route traffic through the wrong network.
	customTransportSerial atomic.Uint64

	// protoInflight collapses concurrent protocol probes for the same endpoint.
	protoInflight inflightGroup
)

type protoEntry struct {
	protocol string
	expiry   time.Time
}

// pruneProtoCacheLocked removes expired entries and bounds the cache by
// evicting the entries closest to expiry. Callers must hold protoMu.
func pruneProtoCacheLocked(now time.Time) {
	for key, entry := range protoCache {
		if !now.Before(entry.expiry) {
			delete(protoCache, key)
		}
	}
	for len(protoCache) > protoCacheMaxEntries {
		oldestKey := ""
		var oldestExpiry time.Time
		for key, entry := range protoCache {
			if oldestKey == "" || entry.expiry.Before(oldestExpiry) {
				oldestKey, oldestExpiry = key, entry.expiry
			}
		}
		delete(protoCache, oldestKey)
	}
}

// inflightGroup is a minimal per-key singleflight: the first caller for a key
// runs fn, later callers wait for and reuse its result instead of repeating
// the work. It exists so this package does not have to pull in
// golang.org/x/sync for one call site.
type inflightGroup struct {
	mu sync.Mutex
	m  map[string]*inflightCall
}

type inflightCall struct {
	done     chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	waiters  int
	finished bool
	val      interface{}
	err      error
}

// Do runs fn once per key while at least one caller is interested in the
// result. Each caller can stop waiting independently. The shared work keeps
// the first caller's context values (not its cancellation or deadline), and
// is cancelled when its last waiter leaves.
func (g *inflightGroup) Do(ctx context.Context, key string, fn func(context.Context) (interface{}, error)) (interface{}, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*inflightCall)
	}
	c, ok := g.m[key]
	leader := !ok
	if leader {
		workCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		c = &inflightCall{done: make(chan struct{}), ctx: workCtx, cancel: cancel, waiters: 1}
		g.m[key] = c
	} else {
		c.waiters++
	}
	g.mu.Unlock()

	if leader {
		go g.run(key, c, fn)
	}

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		// Prefer a result that completed concurrently with cancellation.
		select {
		case <-c.done:
			return c.val, c.err
		default:
		}
		g.release(key, c)
		return nil, ctx.Err()
	}
}

func (g *inflightGroup) run(key string, c *inflightCall, fn func(context.Context) (interface{}, error)) {
	// A protocol probe can perform a QUIC probe, a TCP dial, and a TLS
	// handshake. Bound the shared work independently of any one waiter's
	// deadline so a short-lived waiter cannot poison the other callers.
	workCtx, cancel := context.WithTimeout(c.ctx, h3ProbeTimeout+2*dialTimeout)
	defer cancel()
	c.val, c.err = fn(workCtx)

	g.mu.Lock()
	c.finished = true
	if g.m[key] == c {
		delete(g.m, key)
	}
	close(c.done)
	g.mu.Unlock()
	c.cancel()
}

func (g *inflightGroup) release(key string, c *inflightCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c.finished {
		return
	}
	c.waiters--
	if c.waiters == 0 {
		if g.m[key] == c {
			delete(g.m, key)
		}
		c.cancel()
	}
}

func buildNextProtos(alpn string) []string {
	alpn = strings.ToLower(strings.TrimSpace(alpn))
	switch alpn {
	case "h1", "http/1.1":
		return []string{"http/1.1"}
	case "h2":
		return []string{"h2", "http/1.1"}
	case "h3":
		return []string{"h3", "h2", "http/1.1"}
	default: // auto
		return []string{"h3", "h2", "http/1.1"}
	}
}

func probeHTTP3(ctx context.Context, hostPort, sni string, timeout time.Duration, fingerprint string, dial QUICDialFunc, lg *zap.Logger) (bool, error) {
	logger := lg
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tlsConf := &tls.Config{
		InsecureSkipVerify:    fingerprint != "", // explicit pin replaces CA verification
		ServerName:            sni,
		NextProtos:            []string{"h3"},
		VerifyPeerCertificate: verifyFingerprint(fingerprint),
	}

	qconf := &quic.Config{}

	logger.Debug("🔎 probeHTTP3 starting QUIC handshake probe", zap.String("hostport", hostPort), zap.String("sni", sni), zap.Duration("timeout", timeout))

	type result struct {
		sess *quic.Conn
		err  error
	}

	ch := make(chan result, 1)
	go func() {
		var sess *quic.Conn
		var err error
		if dial != nil {
			sess, err = dial(cctx, hostPort, tlsConf, qconf)
		} else {
			sess, err = quic.DialAddr(cctx, hostPort, tlsConf, qconf)
		}
		if cctx.Err() != nil && sess != nil {
			_ = sess.CloseWithError(0, "probe timeout")
			return
		}
		ch <- result{sess: sess, err: err}
	}()

	select {
	case <-cctx.Done():
		logger.Debug("🔎 probeHTTP3 timed out / cancelled", zap.String("hostport", hostPort), zap.Error(cctx.Err()))
		return false, cctx.Err()
	case res := <-ch:
		if res.err != nil {
			logger.Debug("🔎 probeHTTP3 handshake failed", zap.String("hostport", hostPort), zap.Error(res.err))
			return false, res.err
		}
		if cerr := res.sess.CloseWithError(0, "probe done"); cerr != nil {
			logger.Debug("🔎 probeHTTP3: CloseWithError returned", zap.Error(cerr))
		}
		logger.Debug("🔎 probeHTTP3 handshake succeeded, QUIC/HTTP3 supported", zap.String("hostport", hostPort))
		return true, nil
	}
}

// detectProtocol resolves which HTTP version a tunnel should speak. The result
// is cached per endpoint: working it out costs a QUIC handshake plus a TCP/TLS
// handshake, and paying that on every single tunnel connection is what made
// short-lived connections crawl behind a CDN.
func detectProtocol(ctx context.Context, cfg *DialConfig, nextProtos []string, isTLS bool, hostPort string) (string, error) {
	logger := cfg.lg()
	if !isTLS {
		// ALPN is a TLS extension. For cleartext origins, "auto" must not
		// infer h2c merely because the TLS preference list contains h2:
		// most HTTP reverse proxies speak HTTP/1.1 unless h2c is explicit.
		if strings.EqualFold(strings.TrimSpace(cfg.ALPN), "h2") {
			return "h2", nil
		}
		return "http/1.1", nil
	}

	key := strings.Join(nextProtos, ",") + "|" + hostPort + "|" + cfg.SNI + "|" + cfg.CertificateFingerprint + "|" + cfg.TransportKey

	protoMu.Lock()
	now := time.Now()
	pruneProtoCacheLocked(now)
	if e, ok := protoCache[key]; ok && now.Before(e.expiry) {
		protoMu.Unlock()
		logger.Debug("[Sniffer] ♻️ reusing cached protocol probe result", zap.String("hostport", hostPort), zap.String("protocol", e.protocol))
		return e.protocol, nil
	}
	protoMu.Unlock()

	// Cache miss: collapse concurrent misses for this endpoint into one probe.
	// Otherwise N dials arriving together each pay for a QUIC handshake plus a
	// TCP/TLS handshake, which is exactly the cold-start stampede the cache was
	// meant to prevent.
	v, err := protoInflight.Do(ctx, key, func(probeCtx context.Context) (interface{}, error) {
		protoMu.Lock()
		now := time.Now()
		pruneProtoCacheLocked(now)
		if e, ok := protoCache[key]; ok && now.Before(e.expiry) {
			protoMu.Unlock()
			return e.protocol, nil
		}
		protoMu.Unlock()
		return sniffProtocol(probeCtx, cfg, nextProtos, hostPort)
	})
	if err != nil {
		return "", err
	}
	protocol, _ := v.(string)

	protoMu.Lock()
	protoCache[key] = protoEntry{protocol: protocol, expiry: time.Now().Add(protoCacheTTL)}
	pruneProtoCacheLocked(time.Now())
	protoMu.Unlock()
	return protocol, nil
}

// sniffProtocol performs the one-off QUIC probe and TLS handshake used to pick
// a protocol. The probe socket is closed afterwards: the shared pool dials its
// own connections, and dedicating one socket per session is exactly the fan-out
// this design has to avoid.
func sniffProtocol(ctx context.Context, cfg *DialConfig, nextProtos []string, hostPort string) (string, error) {
	logger := cfg.lg()
	alpnPref := strings.ToLower(strings.TrimSpace(cfg.ALPN))
	if alpnPref == "h3" || alpnPref == "auto" {
		logger.Debug("🔎 attempting QUIC/HTTP3 probe", zap.String("hostport", hostPort), zap.String("sni", cfg.SNI))
		ok, perr := probeHTTP3(ctx, hostPort, cfg.SNI, h3ProbeTimeout, cfg.CertificateFingerprint, cfg.QUICDial, logger)
		if ok && perr == nil {
			logger.Debug("✅ QUIC/HTTP3 probe succeeded, using HTTP/3", zap.String("host", hostPort))
			return "h3", nil
		}
		logger.Debug("⚠️ QUIC/HTTP3 probe failed, falling back to TCP/TLS probe", zap.String("host", hostPort), zap.Error(perr))
	}

	var conn net.Conn
	var err error
	if cfg.DialContext != nil {
		conn, err = cfg.DialContext(ctx, "tcp", hostPort)
	} else {
		conn, err = (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		return "", err
	}
	defer conn.Close()

	utlsConfig := &utls.Config{ServerName: cfg.SNI, InsecureSkipVerify: cfg.CertificateFingerprint != "", NextProtos: nextProtos, VerifyPeerCertificate: verifyFingerprint(cfg.CertificateFingerprint)}
	tlsConn := utls.UClient(conn, utlsConfig, utls.HelloChrome_Auto)
	if err := tlsConn.BuildHandshakeState(); err != nil {
		return "", fmt.Errorf("utls build handshake state failed: %w", err)
	}
	for _, ext := range tlsConn.Extensions {
		if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = nextProtos
			break
		}
	}
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, dialTimeout)
	defer cancelHandshake()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		return "", err
	}

	protocol := tlsConn.ConnectionState().NegotiatedProtocol
	if protocol == "" {
		if slices.Contains(nextProtos, "h2") {
			protocol = "h2"
		} else {
			protocol = "http/1.1"
		}
	}
	logger.Debug("[Sniffer] ✅ TLS probe completed", zap.String("ALPN", protocol), zap.String("SNI", cfg.SNI))
	return protocol, nil
}

// dialParams carries everything needed to open a connection to one endpoint.
// Sessions sharing a transport share these parameters, which is what makes
// their pooled connections interchangeable.
type dialParams struct {
	hostPort    string
	sni         string
	fingerprint string
	nextProtos  []string
	isTLS       bool
	log         *zap.Logger
	dialContext func(context.Context, string, string) (net.Conn, error)
	// brutal applies TCP Brutal to the freshly connected socket, or nil when
	// this client does not configure it. nil means the dial path is exactly
	// what it was before brutal existed.
	brutal func(net.Conn)
}

func (p *dialParams) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	logger := p.log
	var c net.Conn
	var err error
	if p.dialContext != nil {
		c, err = p.dialContext(ctx, "tcp", p.hostPort)
	} else {
		c, err = (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", p.hostPort)
	}
	if err != nil {
		logger.Error("❌ [Dialer] failed to establish underlying connection", zap.Error(err))
		return nil, err
	}
	// Brutal belongs on the socket, not on the HTTP leg, so it is applied to
	// the bare TCP connection before TLS runs on top of it: the first
	// handshake byte is already rate-limited. It is deliberately here rather
	// than in a net.Dialer Control hook, which would only reach one of the two
	// dial paths — an embedder's injected DialContext bypasses it.
	if p.brutal != nil {
		p.brutal(c)
	}
	if !p.isTLS {
		return c, nil
	}

	utlsConfig := &utls.Config{ServerName: p.sni, InsecureSkipVerify: p.fingerprint != "", NextProtos: p.nextProtos, VerifyPeerCertificate: verifyFingerprint(p.fingerprint)}
	tlsC := utls.UClient(c, utlsConfig, utls.HelloChrome_Auto)
	if err := tlsC.BuildHandshakeState(); err != nil {
		c.Close()
		return nil, fmt.Errorf("utls build handshake state failed: %w", err)
	}
	for _, ext := range tlsC.Extensions {
		if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
			alpnExt.AlpnProtocols = p.nextProtos
			break
		}
	}
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, dialTimeout)
	defer cancelHandshake()
	if err := tlsC.HandshakeContext(handshakeCtx); err != nil {
		logger.Error("❌ [Dialer] TLS handshake failed", zap.Error(err))
		c.Close()
		return nil, err
	}
	return tlsC, nil
}

// selectTransport returns the RoundTripper for a session.
//
// Every transport is shared per endpoint. In particular, a shared HTTP/3
// transport multiplexes all sessions over a warm QUIC connection; creating a
// new transport per local connection wastes a UDP socket and a full QUIC/TLS
// handshake on every dial.
func transportCacheKey(protocol string, cfg *DialConfig, nextProtos []string, hostPort string) string {
	idlePoolKey := ""
	if protocol == "http/1.1" {
		idlePoolKey = strconv.Itoa(cfg.MaxIdleConnsPerHost)
	}
	return protocol + "|" + hostPort + "|" + cfg.SNI + "|" + cfg.CertificateFingerprint + "|" + strings.Join(nextProtos, ",") + "|" + cfg.TransportKey + "|" + idlePoolKey
}

// pruneTransportCacheLocked removes only entries that have been idle and
// unreferenced for the full retention window. HTTP transports close only idle
// sockets; HTTP/3 is closed only after the last session lease is released.
func removeTransportCacheEntryLocked(key string) {
	rt := transportCache[key]
	delete(transportCache, key)
	delete(transportLastUsed, key)
	delete(transportRefs, key)
	// Prefer a full Close when the transport exposes one. In particular,
	// http3.Transport also implements CloseIdleConnections, but that method
	// only retires idle QUIC connections and leaves the Transport's owned
	// resources (including its UDP socket) alive.
	if closer, ok := rt.(interface{ Close() error }); ok {
		_ = closer.Close()
	} else if idle, ok := rt.(interface{ CloseIdleConnections() }); ok {
		idle.CloseIdleConnections()
	}
}

func pruneExpiredTransportCacheLocked(now time.Time) {
	for key := range transportCache {
		if transportRefs[key] == 0 && now.Sub(transportLastUsed[key]) >= transportCacheIdleTTL {
			removeTransportCacheEntryLocked(key)
		}
	}
}

func pruneTransportCacheLocked(now time.Time) {
	pruneExpiredTransportCacheLocked(now)
	// Bound idle entries even during workloads that continuously rotate
	// endpoint or custom routing keys faster than the TTL. Active leases are
	// never candidates, so the bound may temporarily be exceeded only when
	// every cached transport is serving a live session.
	for len(transportCache) > transportCacheMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for key := range transportCache {
			if transportRefs[key] != 0 {
				continue
			}
			lastUsed := transportLastUsed[key]
			if oldestKey == "" || lastUsed.Before(oldest) {
				oldestKey, oldest = key, lastUsed
			}
		}
		if oldestKey == "" {
			break
		}
		removeTransportCacheEntryLocked(oldestKey)
	}
}

// selectTransportForSession acquires a lease that keeps a shared transport
// alive for the complete lifetime of the v6 session.
func selectTransportForSession(protocol string, cfg *DialConfig, nextProtos []string, isTLS bool, hostPort string) (http.RoundTripper, func()) {
	key := transportCacheKey(protocol, cfg, nextProtos, hostPort)

	// Cache lookup/creation and lease acquisition are one atomic operation.
	// In particular, never return an unleased transport between dropping the
	// cache lock and incrementing its refcount: a concurrent capacity prune
	// could otherwise close the transport before this session starts using it.
	transportMu.Lock()
	now := time.Now()
	pruneExpiredTransportCacheLocked(now)
	rt, ok := transportCache[key]
	if !ok {
		rt = buildTransport(protocol, cfg, nextProtos, isTLS, hostPort)
		transportCache[key] = rt
		transportLastUsed[key] = now
		transportRefs[key] = 0
	}
	transportRefs[key]++
	transportLastUsed[key] = now
	pruneTransportCacheLocked(now)
	transportMu.Unlock()

	var once sync.Once
	return rt, func() {
		once.Do(func() {
			transportMu.Lock()
			if transportRefs[key] > 0 {
				transportRefs[key]--
			}
			transportLastUsed[key] = time.Now()
			pruneTransportCacheLocked(time.Now())
			transportMu.Unlock()
		})
	}
}

// buildTransport constructs the per-endpoint RoundTripper for a negotiated
// protocol. Called at most once per endpoint key (see selectTransport).
func buildTransport(protocol string, cfg *DialConfig, nextProtos []string, isTLS bool, hostPort string) http.RoundTripper {
	logger := cfg.lg()
	if protocol == "h3" {
		logger.Debug("🚀 [Dialer] preparing HTTP/3 (QUIC) transport")
		return &http3.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify:    cfg.CertificateFingerprint != "",
				ServerName:            cfg.SNI,
				NextProtos:            []string{"h3"},
				VerifyPeerCertificate: verifyFingerprint(cfg.CertificateFingerprint),
			},
			QUICConfig: &quic.Config{
				// KeepAlivePeriod must stay below MaxIdleTimeout: pings keep a
				// healthy path alive while MaxIdleTimeout bounds how long a
				// silently-dead one (server restarted on the same port — its
				// socket close sends no QUIC closure frame) is trusted before
				// the next request errors out and the transport re-dials.
				KeepAlivePeriod: 12 * time.Second,
				MaxIdleTimeout:  35 * time.Second,
				// Flow control: quic-go's defaults start the receive windows
				// small and grow them by auto-tuning, which spends the first
				// seconds of every high-bandwidth transfer below the path's
				// capacity. Start at the scale the tunnel's own reliable-buffer
				// window already assumes.
				InitialStreamReceiveWindow:     quicInitialStreamReceiveWindow,
				MaxStreamReceiveWindow:         quicMaxStreamReceiveWindow,
				InitialConnectionReceiveWindow: quicInitialConnectionReceiveWindow,
				MaxConnectionReceiveWindow:     quicMaxConnectionReceiveWindow,
			},
			Dial: cfg.QUICDial,
		}
	}

	p := &dialParams{
		hostPort:    hostPort,
		sni:         cfg.SNI,
		fingerprint: cfg.CertificateFingerprint,
		nextProtos:  nextProtos,
		isTLS:       isTLS,
		log:         cfg.lg(),
		dialContext: cfg.DialContext,
		brutal:      newBrutalApplier(cfg),
	}

	if protocol == "h2" {
		logger.Debug("🚀 [Dialer] preparing HTTP/2 transport")
		return &http2.Transport{
			AllowHTTP:        true,
			ReadIdleTimeout:  15 * time.Second,
			PingTimeout:      10 * time.Second,
			WriteByteTimeout: 15 * time.Second,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return p.dial(ctx, network, addr)
			},
		}
	}

	logger.Debug("🚀 [Dialer] preparing HTTP/1.1 transport")
	idle := cfg.MaxIdleConnsPerHost
	if idle <= 0 {
		idle = sharedMaxIdleConns
	}
	t1 := &http.Transport{
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        idle,
		MaxIdleConnsPerHost: idle,
		DisableKeepAlives:   false,
		IdleConnTimeout:     90 * time.Second,
	}
	t1.DialTLSContext = p.dial
	t1.DialContext = p.dial
	return t1
}

func serverEndpoint(u *url.URL, path string) (isTLS bool, hostPort, reqURL string) {
	isTLS = u.Scheme == "https"
	port := u.Port()
	if port == "" {
		if isTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostPort = net.JoinHostPort(u.Hostname(), port)
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	reqURL = fmt.Sprintf("%s://%s%s", scheme, hostPort, path)
	return
}

// DialXHTTP opens a v6 Noise/AEAD tunnel to targetAddr over serverURL.
func DialXHTTP(ctx context.Context, serverURL *url.URL, cfg *DialConfig, targetAddr, network string) (net.Conn, error) {
	return DialV6XHTTP(ctx, serverURL, cfg, targetAddr, network)
}

// idleRefresher keeps the local socket's idle deadline alive while data flows
// out to the client.
//
// The deadline exists to reap connections that have gone quiet in BOTH
// directions, but it was only ever extended by the read loop. During a long
// download the local client sends nothing, so the read loop sits blocked while
// the deadline runs down and kills a perfectly healthy tunnel the moment it
// expires. Wrapping the downlink writer extends it on real traffic instead.
// A connection silent in both directions still times out — the reap is intact.
type idleRefresher struct {
	net.Conn
	idle time.Duration
}

func (c *idleRefresher) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(p)
}

// halfCloseSource is the tunnel conn the downlink relay reads from. Before
// the local application half-closes, reads are unbounded: the tunnel's own
// recovery machinery owns liveness, and an idle-but-healthy session must not
// be reaped for silence. Once the uplink saw a local EOF — the application
// said "nothing more to send" — every read re-arms the idle deadline
// instead, so a peer that never answers still reaps the session after
// IdleTimeout rather than parking it forever. A slow-but-healthy response is
// never cut: the deadline moves with every read that made progress.
type halfCloseSource struct {
	conn net.Conn
	idle time.Duration
	half *atomic.Bool
}

func (r *halfCloseSource) Read(p []byte) (int, error) {
	if r.half.Load() {
		_ = r.conn.SetReadDeadline(time.Now().Add(r.idle))
	}
	return r.conn.Read(p)
}

// DialConfig is the low-level per-session client configuration consumed by
// [DialXHTTP]. Most embedders should use [ClientConfig] and [Client] instead;
// this type remains for custom wiring on top of the raw protocol.
type QUICDialFunc func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error)

type DialConfig struct {
	// WindowSizeMB sets the reliable send window (0 = 8 MiB, explicit 1-64).
	WindowSizeMB int
	// Path is the Split-HTTP endpoint path on the server (e.g. "/stream").
	Path string
	// SNI overrides the TLS SNI (ClientConfig.SNI in the SDK path).
	SNI string
	// Host overrides the HTTP Host header (ClientConfig.Host in the SDK path).
	Host string
	// Password is the pre-shared key (ClientConfig.PSK in the SDK path).
	// ProtocolVersion 0 uses the legacy token format; version 6 requires a
	// canonical encoding of exactly 32 random PSK bytes and never sends the key.
	Password string
	// ProtocolVersion selects the wire protocol. Zero keeps the legacy path;
	// 6 selects the strict Noise/AEAD Poll or Stream path with no legacy fallback.
	ProtocolVersion int
	// ALPN selects the transport protocol: "h3", "h2", "h1" or "auto"
	// (ClientConfig.ALPN in the SDK path).
	ALPN string
	// CertificateFingerprint pins the server certificate
	// (ClientConfig.Fingerprint in the SDK path).
	CertificateFingerprint string
	// DialContext optionally supplies the TCP socket used for h1/h2 transports.
	// Embedders use it for interface binding and Android VpnService protection.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// QUICDial optionally supplies the QUIC connection used by h3 transports.
	QUICDial QUICDialFunc
	// TransportKey identifies the routing policy behind the injected dialers.
	// Equal non-empty keys may share cached transports.
	TransportKey string
	// ChunkSizeKB caps each upstream HTTP request body for this session.
	// Zero uses the package default configured by SetChunkSizeKB.
	ChunkSizeKB int
	// MaxConcurrentPollRequests caps concurrent v6 Poll HTTP requests per
	// session. 0 selects the default (8); explicit values are 1-32, and 1
	// disables concurrency. The server must admit the negotiated value.
	MaxConcurrentPollRequests int
	// MaxPollWorkers is the legacy Poll concurrency setting and deprecated v6
	// fallback. MaxConcurrentPollRequests overrides it for v6 when nonzero.
	MaxPollWorkers int
	// MaxIdleConnsPerHost overrides the shared HTTP/1.1 transport's idle
	// keep-alive socket pool per endpoint. 0 selects the default (512).
	// Sessions share one transport per endpoint, so a value below the
	// concurrent-request peak causes connection churn and TLS handshakes.
	MaxIdleConnsPerHost int
	// StreamMode selects the transport: "" or "auto" uses the normal
	// negotiation/default, "poll" forces long polling, and "stream" forces
	// continuous streaming. In protocol v6, Stream is an authenticated,
	// one-shot GET/POST pair with no reconnect/resume. See README.

	// log is the per-client logger, wired from ClientConfig.Logger (or the
	// package default). Unexported: embedders configure it via ClientConfig.
	log *zap.Logger

	// events is the per-client event hub, wired from SetEventHandler.
	// Unexported: embedders configure it via Client.SetEventHandler.
	events *eventHub

	// StreamMode selects the downlink transport: "" or "auto" runs the
	// three-layer negotiation (capability header + TTFB path probe + stall
	// watchdog, cached per endpoint), "poll" forces the legacy long-poll
	// mode, "stream" forces the streaming downlink. See README.
	StreamMode string
	// sessionConfig is the authenticated, immutable result of the pre-session
	// exchange. It is set on a per-dial copy of DialConfig, never on the shared
	// Client configuration.
	sessionConfig *negotiatedSessionConfig
	// Brutal configures TCP Brutal on this client's TCP tunnel sockets, and
	// with it the bandwidth exchange that lets each side advertise how fast
	// it can ingest. ClientConfig.Brutal in the SDK path.
	Brutal BrutalConfig

	// bwRateFn returns the ingest capacity the peer advertised in the last
	// bandwidth exchange, in bytes/s. Zero means no exchange has succeeded
	// yet. Unexported: it is wired by NewClient from the client's own state,
	// and a hand-built config leaves it nil, which reads as zero.
	bwRateFn func() uint64

	// brutalWarns deduplicates the per-socket failure messages across every
	// pooled connection this client opens. One gate per config, so a missing
	// kernel module is reported once rather than once per connection.
	brutalWarns *warnGate
}

// bwRate reports the rate negotiated with the peer, if any. It is the value
// the dial path merges against the configured ceiling.
func (c *DialConfig) bwRate() uint64 {
	if c.bwRateFn == nil {
		return 0
	}
	return c.bwRateFn()
}

// lg returns the per-client logger, falling back to the package default when
// the config was built by hand without one (tests, low-level wiring).
func (c *DialConfig) lg() *zap.Logger {
	if c.log != nil {
		return c.log
	}
	return loggerPkg()
}

// ClientConfig configures a [Client]. At minimum set ServerURL and PSK;
// everything else has a sensible default.
type ClientConfig struct {
	// WindowSizeMB sets each session's reliable send window in MiB.
	// 0 preserves the 8 MiB default; valid explicit sizes are 1-64.
	WindowSizeMB int
	// ServerURL is the xhttptunnel server endpoint, e.g.
	// "https://cdn.example.com:8443/stream".
	ServerURL string
	// PSK is the pre-shared key. Required for every protocol version.
	// ProtocolVersion 0 uses the legacy HMAC request authentication; version 6
	// requires exactly 32 random bytes encoded as 64 hex or canonical unpadded
	// Base64URL, and never sends the key or falls back to the legacy protocol.
	PSK string
	// ProtocolVersion selects the wire protocol. Zero keeps the legacy
	// compatibility path; 6 selects Noise/AEAD v6 and requires a canonical
	// encoding of exactly 32 random PSK bytes. StreamMode selects Poll or the
	// authenticated one-shot GET/POST Stream transport.
	ProtocolVersion int
	// SNI overrides the TLS SNI. Empty derives it from ServerURL's host.
	SNI string
	// Host overrides the HTTP Host header. Empty derives it from ServerURL.
	Host string
	// ALPN selects the transport protocol: "h3", "h2", "h1" or "auto"
	// (default) which probes HTTP/3 and falls back gracefully.
	ALPN string
	// StreamMode selects the transport: "" or "auto" (default) uses normal
	// negotiation/default selection, "poll" forces long polling, and "stream"
	// forces continuous streaming. Protocol v6 Stream uses an authenticated,
	// one-shot GET/POST pair with no reconnect/resume. Invalid values are
	// rejected by NewClient.
	StreamMode string
	// Fingerprint is the expected server certificate SHA-256 fingerprint for
	// pinning (required for self-signed certificates). When empty, the client
	// verifies the normal CA chain and SNI hostname, suitable for CDN edges.
	Fingerprint string
	// Target is where ListenAndServe forwards local connections when the
	// embedding program does not dial per-connection through DialContext.
	// Required in that mode (an empty target fails at dial time); ignored
	// when every connection is opened via DialContext. Accepts "host:port"
	// for TCP listeners; UDP listeners forward to the same host:port over
	// UDP.
	Target string
	// MaxConns caps concurrent local connections/sessions. 0 selects the
	// default (2000).
	MaxConns int
	// IdleTimeout drops a local TCP connection after this much silence. 0
	// selects the default (15 minutes). Applies to connections accepted by
	// ListenAndServe; sessions opened via DialContext are owned by their
	// caller and have no idle timeout.
	IdleTimeout time.Duration
	// Dump hex-dumps traffic on the local forwarder connections to stdout
	// (debugging only). The HTTP poll/stream leg itself is not dumped.
	Dump bool
	// Logger is the per-instance logger: every log line this client emits goes
	// here, independently of other clients in the process. Nil inherits the
	// package logger (see SetLogger). This no longer swaps the global logger.
	Logger *zap.Logger
	// DialContext and QUICDial let embedders control the underlying sockets.
	// They are optional; nil preserves the normal system dialers.
	DialContext func(context.Context, string, string) (net.Conn, error)
	QUICDial    QUICDialFunc
	// TransportKey allows clients with the same injected routing policy to
	// share cached HTTP transports. Empty isolates each injected client.
	TransportKey string
	// ChunkSizeKB caps each upstream HTTP request body for this client.
	// Zero uses the package default configured by SetChunkSizeKB.
	ChunkSizeKB int
	// MaxConcurrentPollRequests caps concurrent v6 Poll HTTP requests per
	// session. 0 selects the default (8); explicit values are 1-32. Set to 1
	// to disable concurrency. The server must admit the negotiated value.
	MaxConcurrentPollRequests int
	// MaxPollWorkers is the legacy Poll concurrency setting and deprecated v6
	// fallback. MaxConcurrentPollRequests overrides it for v6 when nonzero.
	MaxPollWorkers int
	// MaxIdleConnsPerHost overrides the shared HTTP/1.1 transport's idle
	// keep-alive socket pool per endpoint (0 = default 512). See
	// DialConfig.MaxIdleConnsPerHost.
	MaxIdleConnsPerHost int
	// Padding sets the frame padding rule for traffic this process emits, in
	// the syntax documented on SetPadding ("400-600", "23:120-200,400:400-600",
	// "off"). Empty leaves the process policy alone, and restating the rule in
	// force is a no-op. Padding is process-wide egress policy rather than a
	// per-client setting: a rule that differs from one already in force — set
	// by another client or server, or by SetPadding — fails here instead of
	// silently reshaping that instance's traffic. Invalid rules are rejected by
	// NewClient.
	Padding string
	// Brutal configures TCP Brutal on the client's TCP tunnel sockets.
	// Invalid combinations are rejected by NewClient. HTTP/3 sessions run over
	// QUIC/UDP, which brutal does not cap, so the setting has no effect on
	// them; the bandwidth exchange is skipped for a pure-h3 client.
	Brutal BrutalConfig
}

// Client is an embeddable xhttptunnel client.
//
// The primary primitive is [Client.DialContext]: it returns a net.Conn whose
// bytes travel through the Split-HTTP tunnel to addr on the server side, so
// it drops into anything that accepts a dial function — most notably
// http.Transport's DialContext for routing an entire HTTP client through the
// tunnel.
//
// [Client.ListenAndServe] alternatively runs the same local TCP/UDP
// forwarder the xhttptunnel CLI runs, forwarding every accepted local
// connection to ClientConfig.Target.
type Client struct {
	serverURL   *url.URL
	dialCfg     *DialConfig
	target      string
	maxConns    int
	idleTimeout time.Duration
	dump        bool
	log         *zap.Logger

	// dialCount is the number of live tunnel sessions, shared by
	// ListenAndServe forwarder sessions and programmatic dials, so one
	// MaxConns budget covers both.
	dialCount atomic.Int64

	// events delivers typed lifecycle/session events to the embedder.
	events *eventHub

	mu       sync.Mutex
	closers  []io.Closer
	closed   bool
	stopOnce sync.Once
}

// NewClient validates cfg and prepares the client. It does not open any
// network connection; transports are established lazily on the first dial.
func NewClient(cfg ClientConfig) (*Client, error) {
	if _, err := windowBytes(cfg.WindowSizeMB); err != nil {
		return nil, err
	}
	if err := ValidateChunkSizeKB(cfg.ChunkSizeKB); err != nil {
		return nil, err
	}
	// No open mode: the tunnel is authenticated, and the header names are
	// derived from the PSK, so an empty one would leave nothing to derive from
	// and nothing to authenticate against.
	if cfg.PSK == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
	}
	if cfg.ProtocolVersion != 0 && cfg.ProtocolVersion != 6 {
		return nil, fmt.Errorf("tunnel: unsupported ProtocolVersion %d (v6 only)", cfg.ProtocolVersion)
	}
	if _, err := decodePSK(cfg.PSK); err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(cfg.StreamMode)) {
	case "", "auto", "poll", "stream":
	default:
		// Fail loudly: a typo here would silently disable (or force) the
		// streaming downlink with no other symptom.
		return nil, fmt.Errorf("tunnel: invalid StreamMode %q (want \"\", \"auto\", \"poll\" or \"stream\")", cfg.StreamMode)
	}
	if err := cfg.Brutal.Validate("client"); err != nil {
		return nil, err
	}
	if err := ValidatePollWorkers(cfg.MaxPollWorkers); err != nil {
		return nil, err
	}
	if err := ValidateConcurrentPollRequests(cfg.MaxConcurrentPollRequests); err != nil {
		return nil, err
	}
	if err := installDeclaredPadding("client", cfg.Padding); err != nil {
		return nil, err
	}
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("tunnel: ServerURL is required")
	}
	serverURL, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("tunnel: parse server URL %q: %w", cfg.ServerURL, err)
	}
	if serverURL.Scheme != "http" && serverURL.Scheme != "https" {
		return nil, fmt.Errorf("tunnel: server URL must use http:// or https://, got %q", cfg.ServerURL)
	}

	sni := serverURL.Hostname()
	if cfg.SNI != "" {
		sni = cfg.SNI
	}
	host := serverURL.Host
	if cfg.Host != "" {
		host = cfg.Host
	}
	alpn := cfg.ALPN
	if alpn == "" {
		alpn = "auto"
	}
	maxConns := cfg.MaxConns
	if maxConns <= 0 {
		maxConns = defaultMaxClientConns
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultClientIdleTimeout
	}
	transportKey := strings.TrimSpace(cfg.TransportKey)
	if transportKey == "" && (cfg.DialContext != nil || cfg.QUICDial != nil) {
		transportKey = fmt.Sprintf("custom-%d", customTransportSerial.Add(1))
	}

	c := &Client{
		serverURL:   serverURL,
		target:      cfg.Target,
		maxConns:    maxConns,
		idleTimeout: idleTimeout,
		dump:        cfg.Dump,
		events:      newEventHub(nil),
		log:         cfg.Logger,
	}
	c.dialCfg = &DialConfig{
		WindowSizeMB:              cfg.WindowSizeMB,
		Password:                  cfg.PSK,
		ProtocolVersion:           cfg.ProtocolVersion,
		Path:                      serverURL.Path,
		SNI:                       sni,
		Host:                      host,
		ALPN:                      alpn,
		CertificateFingerprint:    cfg.Fingerprint,
		DialContext:               cfg.DialContext,
		QUICDial:                  cfg.QUICDial,
		TransportKey:              transportKey,
		ChunkSizeKB:               cfg.ChunkSizeKB,
		MaxConcurrentPollRequests: cfg.MaxConcurrentPollRequests,
		MaxPollWorkers:            cfg.MaxPollWorkers,
		MaxIdleConnsPerHost:       cfg.MaxIdleConnsPerHost,
		StreamMode:                cfg.StreamMode,
		Brutal:                    cfg.Brutal,
		brutalWarns:               newWarnGate(),
		events:                    c.events,
		log:                       cfg.Logger,
	}

	if cfg.Brutal.Enabled && !brutalAvailable() {
		// brutal's syscalls are Linux-only, so on any other platform the
		// per-connection hook is never installed at all. Say so once at startup
		// instead of once per pooled connection.
		c.lg().Warn("⚠️ [TCP] TCP Brutal is configured but it is only available on Linux; the tunnel runs without it")
	}

	logger.Debug("🔧 client configuration initialised", zap.String("SNI", sni), zap.String("Host", host), zap.String("Target", cfg.Target), zap.String("ALPN", alpn), zap.String("CertificateFingerprint", cfg.Fingerprint))

	return c, nil
}

// OpenV6Session establishes an authenticated v6 Noise/AEAD session without
// entering the legacy Poll or Stream handlers. It exposes low-level record
// operations; callers wanting a byte-stream net.Conn should use DialV6Context.
func (c *Client) OpenV6Session(ctx context.Context, network, target string) (*V6Session, error) {
	if ctx == nil {
		return nil, fmt.Errorf("tunnel: v6 session requires a context")
	}
	if c.isClosed() {
		return nil, fmt.Errorf("tunnel: client is closed")
	}
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("tunnel: unsupported v6 network %q", network)
	}
	if err := validateV6Target(target); err != nil {
		return nil, err
	}
	for {
		n := c.dialCount.Add(1)
		if n <= int64(c.maxConns) {
			break
		}
		c.dialCount.Add(-1)
		return nil, fmt.Errorf("tunnel: %w (limit %d)", ErrSessionLimit, c.maxConns)
	}
	var releaseTransport func()
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			if releaseTransport != nil {
				releaseTransport()
			}
			c.dialCount.Add(-1)
		})
	}
	failed := true
	defer func() {
		if failed {
			release()
		}
	}()

	cfg := c.dialCfg
	isTLS, hostPort, _ := serverEndpoint(c.serverURL, cfg.Path)
	nextProtos := buildNextProtos(cfg.ALPN)
	protocol, err := detectProtocol(ctx, cfg, nextProtos, isTLS, hostPort)
	if err != nil {
		return nil, err
	}
	var rt http.RoundTripper
	rt, releaseTransport = selectTransportForSession(protocol, cfg, nextProtos, isTLS, hostPort)
	if rt == nil {
		return nil, fmt.Errorf("tunnel: could not create or lease HTTP transport for v6 session")
	}
	origin := c.serverURL.Scheme + "://" + c.serverURL.Host
	offer, err := v6ClientSessionOffer(cfg)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Transport: rt, Timeout: clientRequestTimeout}
	recordLayer, negotiated, sessionID, err := performV6NoiseHandshakeHTTPWithHost(
		ctx, httpClient, origin, cfg.Path, cfg.Password, target, network, offer, cfg.Host,
	)
	if err != nil {
		return nil, err
	}
	session := newV6ClientSession(recordLayer, negotiated, sessionID, target, network, httpClient, origin, cfg.Path, cfg.Host, release)
	psk, err := decodePSK(cfg.Password)
	if err != nil {
		session.CloseLocal()
		return nil, err
	}
	session.routeKey = deriveV6RouteKey(psk)
	if c.isClosed() {
		failed = false
		_ = session.Close()
		return nil, fmt.Errorf("tunnel: client closed while v6 session was opening")
	}
	failed = false
	return session, nil
}

// DialV6Context opens a v6-only Noise/AEAD tunnel and returns a raw net.Conn.
// It never falls back to the legacy HMAC Poll or Stream paths. The configured
// PSK must be a canonical 32-byte random key encoding accepted by decodePSK.
// The returned connection owns the v6 session and releases its MaxConns slot
// when it is closed or the peer closes the authenticated session.
func (c *Client) DialV6Context(ctx context.Context, network, addr string) (net.Conn, error) {
	session, err := c.OpenV6Session(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	local := stringAddr("tunnel-local")
	remote := stringAddr(c.serverURL.Host)
	if session.Info().Mode == "stream" {
		conn, err := newV6StreamXHTTPConn(ctx, session, local, remote, c.lg())
		if err != nil {
			// The Stream constructor normally closes the session itself. Keep
			// this idempotent fallback for failures that happen before setup.
			session.CloseLocal()
			return nil, err
		}
		return conn, nil
	}
	return newV6PollXHTTPConn(ctx, session, local, remote, c.lg()), nil
}

// DialV6UDP opens a v6-only UDP tunnel. The returned conn carries the same
// length-prefixed datagram contract as DialUDP; use WriteUDPFrame and
// ReadUDPFrameInto rather than treating it as a datagram socket.
func (c *Client) DialV6UDP(ctx context.Context, addr string) (net.Conn, error) {
	return c.DialV6Context(ctx, "udp", addr)
}

// DialContext opens a tunnelled stream to addr on the server side. network
// must be "tcp" (a byte stream) or "udp" (datagram framing — prefer DialUDP,
// which makes the framing contract explicit).
//
// The signature matches net.Dialer's, so the client plugs into
// http.Transport.DialContext, gRPC and database drivers directly. Sessions
// opened here count against ClientConfig.MaxConns; when the limit is reached
// the dial fails with [ErrSessionLimit] instead of being queued.
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := c.dialTracked(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	// Hand ownership to the caller: when they close the conn the session
	// slot is released through the wrapped Close.
	return conn, nil
}

// DialUDP opens a tunnelled UDP session to addr. The returned conn is NOT a
// UDP socket: it carries length-prefixed datagram frames that must be written
// and read with WriteUDPFrame / ReadUDPFrameInto (a bare Write of a datagram
// would be interpreted as a frame header). TCP-style consumers cannot use it,
// which is why UDP gets a dedicated entry point instead of hiding behind the
// net.Dialer-shaped DialContext.
func (c *Client) DialUDP(ctx context.Context, addr string) (net.Conn, error) {
	return c.dialTracked(ctx, "udp", addr)
}

// ActiveDials reports the number of sessions currently open through
// DialContext/DialUDP (and the per-connection sessions of ListenAndServe).
func (c *Client) ActiveDials() int {
	return int(c.dialCount.Load())
}

// SetEventHandler installs a handler for typed tunnel lifecycle events
// (TunnelEstablished, Reconnecting, TunnelDied, TargetDenied). Events are
// dispatched on a dedicated goroutine with panic recovery, so a handler can
// never block or crash the tunnel's data path; delivery is best-effort (an
// event is dropped if the dispatch buffer is full). Call it before the first
// dial — a handler set later still receives queued events, but early events
// (the first TunnelEstablished) may already have drained.
func (c *Client) SetEventHandler(h func(Event)) {
	if c.events != nil {
		c.events.start(h)
	}
}

// emitClient delivers ev through the client's event hub (no-op when the hub
// is absent, i.e. low-level DialXHTTP users).
func (c *Client) emitClient(ev Event) {
	if c.events != nil {
		c.events.emit(ev)
	}
}

// dialTracked dials a tunnel session under the MaxConns budget. The returned
// conn's Close releases the slot. ListenAndServe shares the same counter, so
// forwarder sessions and programmatic dials together honour one limit.
// lg returns the instance logger, falling back to the package logger when
// no per-instance one was configured.
func (c *Client) lg() *zap.Logger {
	if c.log != nil {
		return c.log
	}
	return logger
}

func (c *Client) dialTracked(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "udp":
	default:
		return nil, fmt.Errorf("tunnel: unsupported network %q (want tcp or udp)", network)
	}
	for {
		n := c.dialCount.Add(1)
		if n <= int64(c.maxConns) {
			break
		}
		c.dialCount.Add(-1)
		return nil, fmt.Errorf("tunnel: %w (limit %d)", ErrSessionLimit, c.maxConns)
	}
	conn, err := DialXHTTP(ctx, c.serverURL, c.dialCfg, addr, network)
	if err != nil {
		c.dialCount.Add(-1)
		return nil, err
	}
	tracked := &trackedConn{Conn: conn, client: c}
	// Release the MaxConns slot and emit TunnelDied the moment the tunnel dies
	// on its own (peer closed / transport failure), not only when the caller
	// closes it.
	if doneable, ok := conn.(interface{ Done() <-chan struct{} }); ok {
		sessionID := ""
		if xc, ok := conn.(*XHTTPConn); ok && xc.vc != nil {
			sessionID = xc.vc.sessionID
		}
		go func() {
			<-doneable.Done()
			tracked.releaseSlot()
			// Done is shared by local teardown, authenticated peer Close and
			// transport failure. Use the virtual connection's first-writer-wins
			// close origin rather than racing the watcher against Conn.Close().
			origin := uint32(closeOriginUnknown)
			if xc, ok := conn.(*XHTTPConn); ok && xc.vc != nil {
				origin = xc.vc.CloseOrigin()
			}
			if origin == closeOriginLocal {
				return
			}
			reason := "closed"
			detail := ""
			if origin == closeOriginPeer {
				reason = "peer closed"
			} else if origin == closeOriginTransport {
				reason = "error"
			}
			if errable, ok := conn.(interface{ Err() error }); ok {
				if cerr := errable.Err(); cerr != nil {
					if errors.Is(cerr, errServerSessionGone) {
						reason = "server session recreated"
					} else {
						reason = "error"
					}
					detail = cerr.Error()
				}
			}
			c.emitClient(TunnelDied{
				SessionID: sessionID,
				Target:    addr,
				Network:   network,
				Reason:    reason,
				Detail:    detail,
			})
		}()
	}
	return tracked, nil
}

// trackedConn releases its MaxConns slot exactly once — either when the
// caller closes the session or when the underlying tunnel dies, whichever
// happens first.
type trackedConn struct {
	net.Conn
	client  *Client
	release sync.Once
}

func (t *trackedConn) releaseSlot() {
	t.release.Do(func() { t.client.dialCount.Add(-1) })
}

func (t *trackedConn) Close() error {
	err := t.Conn.Close()
	t.releaseSlot()
	return err
}

// registerCloser tracks a listener so Close() can tear it down.
func (c *Client) registerCloser(cl io.Closer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = cl.Close()
		return
	}
	c.closers = append(c.closers, cl)
}

func (c *Client) unregisterCloser(cl io.Closer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, v := range c.closers {
		if v == cl {
			c.closers = append(c.closers[:i], c.closers[i+1:]...)
			return
		}
	}
}

// Close shuts down every listener started by ListenAndServe. Sessions dialled
// through DialContext are owned by their caller and are not affected. Safe to
// call more than once.
func (c *Client) Close() error {
	var err error
	c.stopOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		closers := c.closers
		c.closers = nil
		c.mu.Unlock()
		for _, cl := range closers {
			if e := cl.Close(); e != nil && err == nil {
				err = e
			}
		}
		// Stop the event dispatch goroutine: without this, any client that
		// registered a handler via SetEventHandler leaks its dispatcher
		// (blocked on range h.ch) for the rest of the process lifetime.
		c.events.close()
	})
	return err
}

func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// ListenAndServe runs the local forwarder: listenAddr accepts the scheme
// prefixes "tcp://" (default), "udp://" or a bare "host:port". It blocks
// until ctx is cancelled, the listener fails irrecoverably, or [Client.Close]
// is called. TCP mode forwards each accepted connection to Target over the
// tunnel; UDP mode multiplexes local peers onto per-peer tunnel sessions.
func (c *Client) ListenAndServe(ctx context.Context, listenAddr string) error {
	if !strings.Contains(listenAddr, "://") {
		listenAddr = "tcp://" + listenAddr
	}
	u, err := url.Parse(listenAddr)
	if err != nil {
		return fmt.Errorf("tunnel: parse listen address %q: %w", listenAddr, err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	switch u.Scheme {
	case "tcp":
		return c.serveTCP(ctx, u.Host)
	case "udp":
		return c.serveUDP(ctx, u.Host)
	default:
		return fmt.Errorf("tunnel: unsupported listen scheme %q (want tcp:// or udp://)", u.Scheme)
	}
}

func (c *Client) serveTCP(ctx context.Context, hostPort string) error {
	logger := c.lg()
	ln, err := net.Listen("tcp", hostPort)
	if err != nil {
		return fmt.Errorf("tunnel: TCP listen %s: %w", hostPort, err)
	}
	c.registerCloser(ln)
	defer c.unregisterCloser(ln)

	logger.Info("🚀 Client started successfully", zap.String("addr", hostPort), zap.String("ALPN", c.dialCfg.ALPN))
	go func() {
		<-ctx.Done()
		logger.Info("🛑 shutdown signal received, closing the client TCP listener...")
		ln.Close()
	}()

	var activeTCPConns int32
	var acceptFailures int

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || c.isClosed() {
				return nil
			}
			// A persistent accept failure — fd exhaustion, a ulimit — must
			// not spin the CPU: back off before retrying, reset on success.
			acceptFailures++
			logger.Error("❌ failed to Accept a local connection", zap.Error(err), zap.Int("consecutive_failures", acceptFailures))
			if !sleepCtx(ctx, time.Duration(min(acceptFailures, 10))*100*time.Millisecond) {
				return nil
			}
			continue
		}
		acceptFailures = 0

		if atomic.LoadInt32(&activeTCPConns) >= int32(c.maxConns) {
			logger.Warn("❌ [TCP] refused local connection: reached max concurrent connections", zap.Int("limit", c.maxConns), zap.String("client", conn.RemoteAddr().String()))
			conn.Close()
			continue
		}
		atomic.AddInt32(&activeTCPConns, 1)

		go func() {
			defer atomic.AddInt32(&activeTCPConns, -1)
			defer conn.Close()
			connID := generateRandomHex(4)
			logger.Debug("🔌 [TCP] accepted a local client connection", zap.String("id", connID), zap.String("client", conn.RemoteAddr().String()))

			logger.Debug("⏳ [TCP] dialing the remote XHTTP tunnel...", zap.String("id", connID), zap.String("server", c.serverURL.Host))
			xc, err := c.dialTracked(ctx, "tcp", c.target)
			if err != nil {
				logger.Error("❌ [TCP] XHTTP tunnel dial failed", zap.String("id", connID), zap.Error(err))
				return
			}
			defer xc.Close()
			logger.Debug("✅ [TCP] XHTTP tunnel dial succeeded", zap.String("id", connID))

			var clientConn net.Conn = conn
			if c.dump {
				clientConn = &DumpConn{Conn: conn, Prefix: "Client Local - " + connID}
			}

			clientConn.SetDeadline(time.Now().Add(c.idleTimeout))

			var closeOnce sync.Once
			closeBoth := func() {
				closeOnce.Do(func() {
					_ = clientConn.Close()
					_ = xc.Close()
				})
			}
			defer closeBoth()

			// halfClosed is set by the uplink relay when the local application
			// half-closes; the downlink's halfCloseSource reads it to switch
			// from unbounded reads to idle-budgeted ones.
			var halfClosed atomic.Bool

			go func() {
				// A pooled 64 KB buffer rather than a per-connection 32 KB
				// allocation: fewer ring writes and frame headers per byte on
				// the uplink, at memory the pool bounds by concurrency.
				upBufPtr := relayBufPool.Get().(*[]byte)
				defer relayBufPool.Put(upBufPtr)
				buf := *upBufPtr
				// Local error variable: the downlink below owns the
				// outer `err`, and both run concurrently.
				var upErr error
				var written int64
				for {
					nr, er := clientConn.Read(buf)
					if nr > 0 {
						clientConn.SetDeadline(time.Now().Add(c.idleTimeout))
						nw, ew := xc.Write(buf[:nr])
						if nw > 0 {
							written += int64(nw)
						}
						if ew != nil {
							upErr = ew
							break
						}
					}
					if er != nil {
						upErr = er
						break
					}
				}

				// A local EOF is the application's half-close — "nothing more
				// to send" — not the end of the tunnel. Stop relaying and let
				// the downlink keep running: the server bridge holds the
				// target open, so the peer's response still reaches the local
				// reader, and the session ends when the target closes (the
				// close marker) or when the idle budget halfCloseSource
				// re-arms runs out on a silent peer. An application that
				// closes outright surfaces the same way here, but its full
				// close then shows up as a write error on the downlink and
				// tears the session down through closeBoth there. Any other
				// uplink error means one side is broken: tear the session
				// down now.
				if upErr != nil && !errors.Is(upErr, io.EOF) {
					logger.Debug("⚠️ [TCP] uplink relay (local->server) ended abnormally", zap.String("id", connID), zap.Int64("bytes", written), zap.Error(upErr))
					closeBoth()
					return
				}
				halfClosed.Store(true)
				logger.Debug("🛑 [TCP] uplink relay (local->server) half-closed, downlink stays open", zap.String("id", connID), zap.Int64("bytes", written))
			}()

			downBufPtr := relayBufPool.Get().(*[]byte)
			downN, downErr := io.CopyBuffer(
				&idleRefresher{Conn: clientConn, idle: c.idleTimeout},
				&halfCloseSource{conn: xc, idle: c.idleTimeout, half: &halfClosed},
				*downBufPtr,
			)
			relayBufPool.Put(downBufPtr)
			if downErr != nil && downErr != io.EOF {
				logger.Debug("⚠️ [TCP] downlink relay (server->local) ended abnormally", zap.String("id", connID), zap.Int64("bytes", downN), zap.Error(downErr))
			} else {
				logger.Debug("🛑 [TCP] downlink relay (server->local) ended normally", zap.String("id", connID), zap.Int64("bytes", downN))
			}
			closeBoth()
			logger.Debug("💀 [TCP] local session cleaned up", zap.String("id", connID))
		}()
	}
}

func (c *Client) serveUDP(ctx context.Context, hostPort string) error {
	logger := c.lg()
	pc, err := net.ListenPacket("udp", hostPort)
	if err != nil {
		return fmt.Errorf("tunnel: UDP listen %s: %w", hostPort, err)
	}
	c.registerCloser(pc)
	defer c.unregisterCloser(pc)

	if c.dump {
		pc = &DumpPacketConn{
			PacketConn: pc,
			Prefix:     "Client Local[UDP]",
		}
	}

	logger.Info("🚀 Client(UDP) started successfully", zap.String("addr", hostPort))
	go func() {
		<-ctx.Done()
		logger.Info("🛑 shutdown signal received, closing the client UDP listener...")
		pc.Close()
	}()

	type udpSession struct {
		// lastActive must be atomic.Int64, not int64: on 32-bit targets a
		// plain int64 reached via atomic.LoadInt64/StoreInt64 traps with
		// "unaligned 64-bit atomic operation". atomic.Int64 is always
		// 8-byte aligned. (The struct is heap-allocated, so placing it first
		// would also work, but the atomic type is self-enforcing.)
		lastActive atomic.Int64
		conn       net.Conn
	}
	sessionMap := make(map[string]*udpSession)
	var mu sync.Mutex

	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				mu.Lock()
				for addr, sess := range sessionMap {
					if time.Since(time.Unix(sess.lastActive.Load(), 0)) > c.idleTimeout {
						logger.Debug("🧹 [UDP] reclaiming a long-idle local UDP session", zap.String("client", addr))
						sess.conn.Close()
						delete(sessionMap, addr)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, maxUDPFrameSize)

	for {
		n, cAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || c.isClosed() {
				return nil
			}
			logger.Error("❌ [UDP] local read failed", zap.Error(err))
			continue
		}

		key := cAddr.String()

		mu.Lock()
		sess, exists := sessionMap[key]
		full := len(sessionMap) >= c.maxConns
		mu.Unlock()

		if !exists {
			if full {
				logger.Warn("❌ [UDP] refused local session: reached max concurrent connections", zap.Int("limit", c.maxConns), zap.String("client", key))
				continue
			}

			connID := generateRandomHex(4)
			logger.Debug("🔌 [UDP] new local client detected, establishing tunnel", zap.String("id", connID), zap.String("client", key))

			// Dial outside the lock: DialXHTTP can block for seconds on
			// the network, and holding mu meanwhile would stall the
			// reaper and every other local UDP client with it.
			xc, dialErr := c.dialTracked(ctx, "udp", c.target)
			if dialErr != nil {
				logger.Error("❌ [UDP] XHTTP tunnel dial failed", zap.String("id", connID), zap.Error(dialErr))
				continue
			}
			logger.Debug("✅ [UDP] XHTTP tunnel dial succeeded", zap.String("id", connID))

			mu.Lock()
			if racing, ok := sessionMap[key]; ok {
				// Another datagram from the same client won the race
				// while we were dialling; its tunnel is the one to use.
				mu.Unlock()
				xc.Close()
				sess = racing
			} else if len(sessionMap) >= c.maxConns {
				mu.Unlock()
				xc.Close()
				logger.Warn("❌ [UDP] refused local session: reached max concurrent connections", zap.Int("limit", c.maxConns), zap.String("client", key))
				continue
			} else {
				sess = &udpSession{conn: xc}
				sess.lastActive.Store(time.Now().Unix())
				sessionMap[key] = sess
				mu.Unlock()

				go func(addr net.Addr, session *udpSession, id string) {
					defer session.conn.Close()
					defer func() {
						mu.Lock()
						delete(sessionMap, addr.String())
						mu.Unlock()
						logger.Debug("💀 [UDP] local session cleaned up", zap.String("id", id), zap.String("client", addr.String()))
					}()

					dBuf := make([]byte, maxUDPFrameSize)
					for {
						l, err := ReadUDPFrameInto(session.conn, dBuf)
						if err != nil {
							if err != io.EOF && !strings.Contains(err.Error(), "closed network connection") {
								logger.Debug("⚠️ [UDP] failed to read downlink frame", zap.String("id", id), zap.Error(err))
							} else {
								logger.Debug("🛑 [UDP] downlink listener ended (EOF/closed)", zap.String("id", id))
							}
							return
						}
						session.lastActive.Store(time.Now().Unix())
						if _, werr := pc.WriteTo(dBuf[:l], addr); werr != nil {
							logger.Debug("⚠️ [UDP] failed to write downlink datagram", zap.String("id", id), zap.String("client", addr.String()), zap.Error(werr))
						}
					}
				}(cAddr, sess, connID)
			}
		}

		sess.lastActive.Store(time.Now().Unix())
		if err := WriteUDPFrame(sess.conn, buf[:n]); err != nil {
			logger.Debug("⚠️ [UDP] failed to write uplink frame", zap.String("client", key), zap.Error(err))
		}
	}
}
