package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	// h3ProbeTimeout bounds the QUIC handshake probe.
	h3ProbeTimeout = 1800 * time.Millisecond
	// dialTimeout bounds establishing the underlying TCP connection.
	dialTimeout = 10 * time.Second
	// bwExchangeTimeout bounds one bandwidth exchange attempt. It is a fraction
	// of a poll: the exchange must never become the slow path, and it does not
	// carry tunnel data, so it is free to fail and retry next interval.
	bwExchangeTimeout = 5 * time.Second
	// sharedMaxIdleConns caps idle keep-alive sockets for one shared transport.
	sharedMaxIdleConns = 512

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

// reducedChunkSize halves a rejected poll body while retaining the protocol's
// 16KB minimum. Values are bytes.
func reducedChunkSize(current int) int {
	const minimum = 16 * 1000
	if current <= minimum {
		return current
	}
	next := current / 2
	if next < minimum {
		return minimum
	}
	return next
}

// pollWorkerLimit resolves the per-session poll-worker ceiling: 0 selects the
// default, and an explicit value is clamped into the sane range. Hand-built
// DialConfigs bypass NewClient's validation, so the clamp is what keeps a
// bad value out of scaleUp even then.

// idlePollerLimit returns the number of idle downlink prefetch requests.
// One worker is always kept available to send newly-arrived uplink data.
func idlePollerLimit(maxWorkers int) int {
	if maxWorkers <= minPumpWorkers {
		return 1
	}
	limit := maxWorkers - 1
	if limit > maxIdlePollers {
		limit = maxIdlePollers
	}
	return limit
}

// reserveIdlePoller atomically reserves one of the bounded idle-poll slots.
func reserveIdlePoller(count *int32, limit int) bool {
	for {
		current := atomic.LoadInt32(count)
		if current >= int32(limit) {
			return false
		}
		if atomic.CompareAndSwapInt32(count, current, current+1) {
			return true
		}
	}
}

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

// cancelOnCloseBody releases a request context's deadline timer when the
// response body is closed. A poll's body is consumed on several paths — read
// in full, read partially and abandoned, or never read because the status was
// not what the caller wanted — and each of them has to give the timer back.
// Tying the release to the body means there is one place that does it.
type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelOnCloseBody) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(c.cancel)
	return err
}

// deadlineBody is a response body that runs on its own deadline, separate
// from the one that governs how long the client waits for the response
// headers.
//
// The two are different questions. "Is the path alive?" is answered by the
// headers, and the answer has to come quickly — a dead path must not look
// alive for the length of a request timeout. "Is the body arriving?" is a
// throughput question, and its answer depends on how much there is to
// receive and how fast the link carries it: a poll body can be a quarter of
// a megabyte, which on a slow link is tens of seconds of perfectly healthy
// transfer.
//
// One deadline for both would have to be the larger of the two, and the
// larger one is exactly the one that hides a dead path. So the header wait
// gets the tight deadline and the body gets one scaled to the body.
//
// The budget is enforced by closing the body when it runs out, which is what
// an http response body does when its transport goes away: a read that is
// blocked on the body unblocks and reports the failure.
type deadlineBody struct {
	io.ReadCloser
	timer  *time.Timer
	once   sync.Once
	closed chan struct{}
}

func newDeadlineBody(body io.ReadCloser, budget time.Duration) *deadlineBody {
	d := &deadlineBody{ReadCloser: body, closed: make(chan struct{})}
	d.timer = time.AfterFunc(budget, func() {
		d.once.Do(func() { close(d.closed) })
		// Closing the underlying body is what unblocks a read that is
		// waiting for bytes that are not coming.
		_ = body.Close()
	})
	return d
}

func (d *deadlineBody) Read(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, errPollBodyTimeout
	default:
	}
	return d.ReadCloser.Read(p)
}

func (d *deadlineBody) Close() error {
	d.timer.Stop()
	d.once.Do(func() { close(d.closed) })
	return d.ReadCloser.Close()
}

// errPollBodyTimeout is what a body read reports when its own budget ran out
// before the bytes arrived.
var errPollBodyTimeout = errors.New("tunnel: the poll body did not arrive in time")

// pollBodyBudget is how long a poll response body may take to arrive.
//
// It is the header deadline plus the time the biggest possible body needs on
// the slowest link worth supporting. The floor matters: a body that is
// arriving steadily is a healthy link, and cutting it off mid-transfer would
// turn a slow-but-working path into a stalled one — which is the opposite of
// what the tight header deadline is for.
func pollBodyBudget(headerDeadline time.Duration) time.Duration {
	// A quarter of a megabyte at 16 KiB/s: a link slow enough that this
	// dominates still gets its body.
	const slowestLink = 16 * 1024
	biggestBody := currentMaxSendBufSize()
	transfer := time.Duration(biggestBody/slowestLink) * time.Second
	budget := headerDeadline + transfer
	if budget < pollBodyBudgetFloor {
		budget = pollBodyBudgetFloor
	}
	if budget > clientRequestTimeout {
		budget = clientRequestTimeout
	}
	return budget
}

// pollFailureThreshold is how many consecutive poll failures a worker
// tolerates before it gives up on the connection and asks the pump to build a
// new one.
//
// The number is scaled by how long a failure costs, because the thing it
// really expresses is a duration: "keep retrying this connection for a while
// before concluding it is dead". Expressed as a bare count it meant whatever
// the request timeout happened to be — twenty-one failures at ninety seconds
// each was half an hour, and at twenty seconds each it is seven minutes,
// which is a different decision made by the same number.
//
// The budget is what the worker is allowed to spend. A single failure that
// costs more than the whole budget still counts as one, because there is no
// smaller decision to make: the connection has to be abandoned either way,
// and the count only says how many chances it gets.
func pollFailureThreshold(serverWaitNanos int64) int32 {
	deadline := pollRequestTimeout(time.Duration(serverWaitNanos))
	// One failure costs the deadline; the rest are the quick retries that
	// follow it. Count the deadline as one and the retries as another.
	perFailure := deadline + pollFailureRetryInterval
	if perFailure <= 0 {
		return pollFailureThresholdMin
	}
	n := int32(pollFailureBudget / perFailure)
	if n < pollFailureThresholdMin {
		// Even one failure can exceed the budget, or the budget can only
		// afford a couple. Let it have the minimum number of attempts:
		// giving up on the first error would turn a single slow response
		// into a reconnect storm.
		n = pollFailureThresholdMin
	}
	if n > pollFailureThresholdMax {
		n = pollFailureThresholdMax
	}
	return n
}

// retryAfterDelay reads a Retry-After header and turns it into a delay.
//
// The header has two forms: a number of seconds, and an HTTP date. Both
// appear in the wild — Cloudflare sends the date form, most proxies send the
// seconds form — so both are read.
//
// A value that cannot be parsed, or that asks for a wait longer than the
// ceiling, falls back to the default. The ceiling matters: a hostile or
// confused edge could otherwise park the client for hours, and a wait that
// long says nothing useful that a shorter one would not.
func retryAfterDelay(v string) time.Duration {
	const fallback = time.Second
	const ceiling = 60 * time.Second

	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return fallback
		}
		d := time.Duration(secs) * time.Second
		if d > ceiling {
			d = ceiling
		}
		return d
	}
	if when, err := http.ParseTime(v); err == nil {
		d := time.Until(when)
		if d <= 0 {
			return fallback
		}
		if d > ceiling {
			d = ceiling
		}
		return d
	}
	return fallback
}

// pollRestartBackoff is the wait before the poll pump starts a fresh round
// after the previous one died. It grows exponentially and is capped, and it
// carries equal jitter: the delay is drawn from the upper half of the
// interval, so it is never shorter than half the nominal value and never
// longer than the full one.
//
// The jitter is the point. Without it the sequence is deterministic, so every
// client that lost the same link comes back at the same instants — the edge
// sees a stampede exactly when it is least able to absorb one, which is
// right after the outage that caused it. The stream path has had this since it
// was written; the poll path did not, and the poll path is the one that
// tends to fail in bulk (a dropped uplink takes every session at once).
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

// pollRequestTimeout turns the server's advertised long-poll window into the
// client's own deadline for one poll.
//
// The reasoning is about what the two numbers mean. A poll that comes back
// empty is the server saying "I had nothing for you, and I held the request
// for my whole window". A poll that never comes back is a path that is gone.
// Both look identical to a client with no idea how long the server was
// willing to wait, so the client has to pick one timeout for both — and any
// value that covers the first also covers the second.
//
// Telling the client the window separates them. The deadline becomes the
// window plus a grace for the round trip, so a healthy poll always fits and a
// dead path fails in seconds rather than after the fixed ceiling.
//
// A window of zero means the server did not say, which is the case for an
// older origin or a hop that stripped the header. Then the client keeps its
// own conservative bound: a wrong guess here costs latency, not correctness.
// pollCloseFlushTimeout gives a queued close frame enough time to be sent
// using the server-advertised poll window. Older servers and intermediaries
// that strip the hint retain the historical default. The protocol caps the
// advertised server wait at 60 seconds.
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
		// The ceiling still holds: the client must not wait longer than it
		// ever did, whatever the server claims.
		return clientRequestTimeout
	}
	return deadline
}

// serverPollWaitFromHeader reads the server's advertised long-poll window.
// A missing or nonsensical value means "not advertised", not "zero".
func serverPollWaitFromHeader(v string) time.Duration {
	if v == "" {
		return 0
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 {
		return 0
	}
	// Anything beyond 60 seconds exceeds the protocol's maximum advertised
	// long-poll window and leaves no safe margin for the request deadline.
	if secs > 60 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

var (
	// transportCache holds one HTTP/1.1 or h2 transport per endpoint. Sessions
	// share it so they reuse a single connection pool instead of each holding
	// up to workerCount sockets, which is what exhausted file descriptors and
	// hammered CDNs with connection churn. The cache is intentionally
	// package-level: transports are keyed per endpoint and sharing them
	// across Client instances in one process is safe and desirable.
	transportMu    sync.Mutex
	transportCache = map[string]http.RoundTripper{}

	// protoCache memoises the protocol negotiated for an endpoint. Package
	// level for the same reason as transportCache.
	protoMu    sync.Mutex
	protoCache = map[string]protoEntry{}

	// customTransportSerial gives clients with injected network dialers an
	// isolated transport cache namespace unless the embedder supplies an
	// explicit TransportKey. Reusing a transport created for another Android
	// Network / bound interface would route traffic through the wrong network.
	customTransportSerial atomic.Uint64

	// protoInflight / transportInflight collapse concurrent cache misses for
	// the same endpoint into one piece of work. Without them a cold cache (or
	// one that expired a second ago) lets N concurrent dials each pay for a
	// QUIC probe plus a TCP/TLS handshake, and lets N transports be built for
	// one endpoint with all but the last one silently discarded — its pooled
	// connections then sit idle until IdleConnTimeout instead of being reused.
	protoInflight     inflightGroup
	transportInflight inflightGroup
)

type protoEntry struct {
	protocol string
	expiry   time.Time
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
	done sync.WaitGroup
	val  interface{}
	err  error
}

// Do runs fn at most once per key at a time. fn MUST be safe to skip: a
// caller that finds the value already cached while waiting should return that
// value instead of redoing the work.
func (g *inflightGroup) Do(key string, fn func() (interface{}, error)) (interface{}, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*inflightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.done.Wait()
		return c.val, c.err
	}
	c := &inflightCall{}
	c.done.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()

	g.mu.Lock()
	// Only remove our own entry: a later caller may already have registered a
	// fresh one after we finished.
	if g.m[key] == c {
		delete(g.m, key)
	}
	g.mu.Unlock()
	c.done.Done()
	return c.val, c.err
}

// pooledBody hands a send-buffer back to the pool exactly once, when the
// transport is finished with it.
//
// Recycling right after RoundTrip returns is unsafe. net/http documents that a
// RoundTripper "must always close the body, including on errors, but depending
// on the implementation may do so in a separate goroutine even after RoundTrip
// returns" — and both h2 and h3 take that option (h3 writes the request body
// from its own goroutine). A buffer recycled early can be claimed and rewritten
// by another worker while it is still being streamed, which silently corrupts
// the upload and leaks one session's bytes into another.
type pooledBody struct {
	*bytes.Reader
	buf  *[]byte
	once sync.Once
}

func newPooledBody(p []byte, buf *[]byte) *pooledBody {
	return &pooledBody{Reader: bytes.NewReader(p), buf: buf}
}

func (b *pooledBody) Close() error {
	b.once.Do(func() { safelyPutSendBuf(b.buf) })
	return nil
}

// pollHandle carries the cancel func of one in-flight empty GET so the closer
// can abort it instead of waiting out the server's longPollTimeout.
type pollHandle struct {
	cancel context.CancelFunc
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
	if e, ok := protoCache[key]; ok && time.Now().Before(e.expiry) {
		protoMu.Unlock()
		logger.Debug("[Sniffer] ♻️ reusing cached protocol probe result", zap.String("hostport", hostPort), zap.String("protocol", e.protocol))
		return e.protocol, nil
	}
	protoMu.Unlock()

	// Cache miss: collapse concurrent misses for this endpoint into one probe.
	// Otherwise N dials arriving together each pay for a QUIC handshake plus a
	// TCP/TLS handshake, which is exactly the cold-start stampede the cache was
	// meant to prevent.
	v, err := protoInflight.Do(key, func() (interface{}, error) {
		protoMu.Lock()
		if e, ok := protoCache[key]; ok && time.Now().Before(e.expiry) {
			protoMu.Unlock()
			return e.protocol, nil
		}
		protoMu.Unlock()
		return sniffProtocol(ctx, cfg, nextProtos, hostPort)
	})
	if err != nil {
		return "", err
	}
	protocol, _ := v.(string)

	protoMu.Lock()
	protoCache[key] = protoEntry{protocol: protocol, expiry: time.Now().Add(protoCacheTTL)}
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
func selectTransport(protocol string, cfg *DialConfig, nextProtos []string, isTLS bool, hostPort string) (http.RoundTripper, bool) {
	logger := cfg.lg()
	idlePoolKey := ""
	if protocol == "http/1.1" {
		idlePoolKey = strconv.Itoa(cfg.MaxIdleConnsPerHost)
	}
	key := protocol + "|" + hostPort + "|" + cfg.SNI + "|" + cfg.CertificateFingerprint + "|" + strings.Join(nextProtos, ",") + "|" + cfg.TransportKey + "|" + idlePoolKey

	transportMu.Lock()
	if rt, ok := transportCache[key]; ok {
		transportMu.Unlock()
		logger.Debug("♻️ [Dialer] reusing shared Transport", zap.String("protocol", protocol), zap.String("hostport", hostPort))
		return rt, false
	}
	transportMu.Unlock()

	// Cache miss: build the transport once per endpoint even when many dials
	// arrive together. Building two and keeping the second would orphan the
	// first one's connection pool until IdleConnTimeout expired.
	v, err := transportInflight.Do(key, func() (interface{}, error) {
		transportMu.Lock()
		if rt, ok := transportCache[key]; ok {
			transportMu.Unlock()
			return rt, nil
		}
		transportMu.Unlock()

		rt := buildTransport(protocol, cfg, nextProtos, isTLS, hostPort)

		transportMu.Lock()
		if existing, ok := transportCache[key]; ok {
			// Lost a race with another builder: keep the winner so there is
			// exactly one pool per endpoint.
			transportMu.Unlock()
			return existing, nil
		}
		transportCache[key] = rt
		transportMu.Unlock()
		return rt, nil
	})
	if err != nil {
		return nil, false
	}
	rt, _ := v.(http.RoundTripper)
	return rt, false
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
				KeepAlivePeriod: 10 * time.Second,
				MaxIdleTimeout:  15 * time.Second,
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
			AllowHTTP: true,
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

func DialXHTTP(ctx context.Context, serverURL *url.URL, cfg *DialConfig, targetAddr, network string) (net.Conn, error) {
	if cfg != nil && cfg.ProtocolVersion == 6 {
		return DialV6XHTTP(ctx, serverURL, cfg, targetAddr, network)
	}
	// Strict mode at the low-level entry point too, matching NewClient: a
	// password-less dial would send unsigned requests that the strict server
	// refuses one by one, silently producing a tunnel that can never
	// establish.
	if cfg.Password == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
	}
	if err := ValidateChunkSizeKB(cfg.ChunkSizeKB); err != nil {
		return nil, err
	}
	window, err := windowBytes(cfg.WindowSizeMB)
	if err != nil {
		return nil, err
	}
	logger := cfg.lg()
	isTLS, hostPort, reqURL := serverEndpoint(serverURL, cfg.Path)
	// Deliberately NOT writing cfg.Path here. cfg is shared by every session
	// spawned from this client, so mutating it from concurrent dials is a
	// data race — and pointless, since NewClient already seeds Path from the
	// server URL. reqURL above reads cfg.Path, which is that same value.
	nextProtos := buildNextProtos(cfg.ALPN)

	protocol, err := detectProtocol(ctx, cfg, nextProtos, isTLS, hostPort)
	if err != nil {
		return nil, err
	}

	// The connection pool is shared, so a session no longer owns one specific
	// socket and there is no meaningful per-session local address to report.
	localAddr := stringAddr("tunnel-local")
	remoteAddr := stringAddr(hostPort)

	sessionID := generateRandomHex(16)
	namer := deriveHeaderNamer(cfg.Password, sessionID)

	rt, ownTransport := selectTransport(protocol, cfg, nextProtos, isTLS, hostPort)

	modeKey := cfg.streamModeKey(protocol, hostPort)
	streamEnabled := cfg.streamDownlinkEnabled(modeKey)
	negotiationCfg := cfg
	if (strings.EqualFold(strings.TrimSpace(cfg.StreamMode), "") || strings.EqualFold(strings.TrimSpace(cfg.StreamMode), "auto")) && !streamEnabled {
		// A cached path downgrade is already a transport decision. Do not tell
		// the server that stream is preferred when this dial will start in poll.
		dialCopy := *cfg
		dialCopy.StreamMode = "poll"
		negotiationCfg = &dialCopy
	}

	// Negotiate once per session before either transport can allocate a
	// server-side Session. The exchange uses a dedicated child path, so an
	// older server falls through to its camouflage/404 path without creating a
	// phantom session; absent a capability answer, legacy parameters remain in
	// force. Never mutate cfg: Client instances share it across concurrent dials.
	dialCfg := cfg
	sessionChunkSize := currentMaxSendBufSize()
	if cfg.ChunkSizeKB != 0 {
		sessionChunkSize = chunkSizeBytes(cfg.ChunkSizeKB)
	}
	if negotiated, supported, nerr := negotiateSessionConfigHTTP(ctx, &http.Client{
		Transport: rt, Timeout: sessionConfigNegotiationTimeout + time.Second,
	}, reqURL, negotiationCfg, sessionID, targetAddr, network, namer); nerr != nil {
		return nil, nerr
	} else if supported {
		dialCopy := *cfg
		dialCopy.sessionConfig = &negotiated
		dialCopy.WindowSizeMB = int(negotiated.WindowSizeBytes >> 20)
		dialCopy.ChunkSizeKB = negotiated.ChunkSizeBytes / 1000
		dialCopy.MaxConcurrentPollRequests = negotiated.MaxPollWorkers
		dialCopy.MaxPollWorkers = negotiated.MaxPollWorkers
		dialCfg = &dialCopy
		window = int(negotiated.WindowSizeBytes)
		sessionChunkSize = negotiated.ChunkSizeBytes
	}

	// Stream mode: one persistent GET carrying the downlink plus long POSTs
	// carrying the uplink. Falls back to the poll pump below when the
	// negotiation concludes the path cannot stream (see stream_client.go).
	if streamEnabled && (dialCfg.sessionConfig == nil || dialCfg.sessionConfig.Mode == "stream") {
		uploadChunk := currentMaxSendBufSize()
		uploadChunk = sessionChunkSize
		conn, serr := dialStreamMode(ctx, modeKey, streamDialArgs{
			ctx: ctx, cfg: dialCfg, rt: rt, ownTransport: ownTransport,
			client: &http.Client{Transport: rt},
			reqURL: reqURL, sessionID: sessionID, key: modeKey,
			targetAddr: targetAddr, network: network,
			localAddr: localAddr, remoteAddr: remoteAddr,
			uploadChunk: uploadChunk, logger: logger,
			events: cfg.events, namer: namer,
		})
		if serr == nil {
			return conn, nil
		}
		// An inconclusive probe (the budget ran out during connection setup)
		// is not a path verdict, but it still means this session cannot stream
		// right now: poll, without touching the cache. The pump already logged
		// that decision, so nothing to add here.
		if !errors.Is(serr, errStreamUnavailable) && !errors.Is(serr, errProbeInconclusive) {
			return nil, serr
		}
		if strings.EqualFold(strings.TrimSpace(cfg.StreamMode), "stream") {
			return nil, serr
		}
		if errors.Is(serr, errStreamUnavailable) {
			logger.Warn("⚠️ [Stream] streaming downlink unavailable on this path, this session falls back to long polling",
				zap.String("session", sessionID), zap.Error(serr))
		}
	}

	client := &http.Client{Transport: rt, Timeout: clientRequestTimeout}
	virtualConn := newMeekVirtualConn(sessionID, localAddr, remoteAddr, logger)
	virtualConn.namer = namer
	virtualConn.writeBuf = newReliableBuffer(window)
	virtualConn.setReceiveWindow(window)
	uploadChunkSize := currentMaxSendBufSize()
	uploadChunkSize = sessionChunkSize
	var uploadChunkSizeAtomic atomic.Int64
	uploadChunkSizeAtomic.Store(int64(uploadChunkSize))
	// The per-session poll-worker ceiling. workers × chunk is the uplink's
	// bandwidth-delay product in poll mode, so a high-BDP path needs this
	// raised together with the server's max_poll_workers, which admits them.
	maxWorkers := pollWorkerLimit(dialCfg.MaxPollWorkers)

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	pumpDone := make(chan struct{})
	// pollSlots tracks every parked empty poll. A downlink prefetch pipeline
	// may have several requests in flight; Close must cancel all of them.
	var pollMu sync.Mutex
	var pollSlots []*pollHandle
	// Shared with the closer so its flush grace follows the peer's configured
	// long-poll window rather than a compile-time default.
	var serverPollWait atomic.Int64
	// restartCount counts the recovery rounds this pump has been through. It
	// lives outside the goroutine so the death event below can report it.
	var restartCount atomic.Int32
	logger.Debug("🚀 starting client HTTP data pump", zap.String("session", sessionID), zap.String("target", targetAddr), zap.String("transport", fmt.Sprintf("%T", rt)))

	go func() {
		defer close(pumpDone)
		defer pumpCancel()
		defer virtualConn.Close()
		defer logger.Debug("💀 client HTTP data pump stopped", zap.String("session", sessionID))
		// A pump that stops for a reason other than a local close is a tunnel
		// that died, and the operator has to be able to see it. The close
		// error, when there is one, carries the cause; a pump that gave up on
		// its own says so explicitly.
		//
		// A refusal reports itself where it happens, with the reason the
		// server gave, so this must not report it a second time in generic
		// terms.
		var reported atomic.Bool
		defer func() {
			if virtualConn.closePending() || reported.Load() {
				return
			}
			reason := "error"
			detail := ""
			if cerr := virtualConn.getCloseErr(); cerr != nil {
				detail = cerr.Error()
			} else if restartCount.Load() > 0 {
				reason = "max retries"
			}
			cfg.events.emit(TunnelDied{
				SessionID: sessionID,
				Target:    targetAddr,
				Network:   network,
				Reason:    reason,
				Detail:    detail,
			})
		}()

		// atomic.Uint64, never a bare uint64: the worker goroutines read it and
		// this pump updates it from the response path, and the CAS below runs
		// outside windowMu (which guards dispatchSeq, not this). The wrapper
		// carries the compiler's align64 marker, so it stays 8-byte aligned
		// wherever it lands — on a 32-bit target (386/arm) a bare uint64 reached
		// through the free atomic functions traps the moment its offset is not a
		// multiple of 8.
		var ackedByServer atomic.Uint64
		var dispatchSeq uint64
		var windowMu sync.Mutex
		var triggerRetry int32
		var emptyPollers int32
		// Whether the transport pads is not a decision this goroutine keeps:
		// it lives in virtualConn.padInTransport, which the frame layer also
		// reads. See the two places below for why there is only one copy.

		// serverPollWait is how long the server says it parks an idle poll.
		// It arrives on the first response and then stays put: the window is
		// a property of the server's configuration, not of the moment. It is
		// what turns "the request timed out" into "the path is gone", which
		// is the difference between recovering in seconds and recovering in
		// minutes.
		for !virtualConn.isClosed() && !virtualConn.closePending() {
			round := int(restartCount.Load())
			if round > 0 {
				// The backoff is jittered. A deterministic sequence means every
				// client that lost the same link at the same moment comes back
				// at the same moments too, and the edge sees a synchronised
				// stampede instead of a trickle. The stream path already
				// jitters; this path was the one that did not.
				backoff := pollRestartBackoff(round)
				logger.Warn("⚠️ [Pump] severe network error, data pump exited, will auto-restart after exponential backoff",
					zap.String("session", sessionID),
					zap.Int("restarts", round),
					zap.Duration("backoff", backoff),
				)
				cfg.events.emit(Reconnecting{
					SessionID: sessionID,
					Nth:       round,
					Reason:    "poll transport failed",
				})
				select {
				case <-time.After(backoff):
				case <-pumpCtx.Done():
				}
			}
			if virtualConn.isClosed() || virtualConn.closePending() || pumpCtx.Err() != nil {
				break
			}

			var consecutiveErrors int32
			roundCtx, roundCancel := context.WithCancel(pumpCtx)
			var wg sync.WaitGroup

			// active is the live worker count, nextWorkerID the id handed to
			// the next one. spawn() is only ever called from inside a worker,
			// so the WaitGroup counter is never zero while it runs and the
			// Add/Wait race the docs warn about cannot happen.
			var active int32
			var nextWorkerID int32
			var prefetchActive atomic.Bool
			var spawn func(prefetch bool) bool

			// scaleUp keeps enough senders in flight to drain the backlog
			// without pinning idle long polls against the CDN. It runs at the
			// top of every iteration so a burst that lands while the only
			// awake worker is parked in a long poll still gets senders within
			// one loop, instead of up to longPollTimeout later.
			var scaleUp func()

			worker := func(id int, prefetch bool) {
				defer wg.Done()
				defer atomic.AddInt32(&active, -1)
				if prefetch {
					defer prefetchActive.Store(false)
				}
				defer func() {
					if id < minPumpWorkers {
						// A permanent worker owns the round's liveness. If it exits,
						// cancel sibling requests and wake workers parked on the
						// write buffer so the whole pump can restart together.
						roundCancel()
						virtualConn.writeBuf.broadcast()
					}
				}()
				for !virtualConn.isClosed() && roundCtx.Err() == nil {
					scaleUp()
					windowMu.Lock()
					currentAck := ackedByServer.Load()
					if dispatchSeq < currentAck {
						dispatchSeq = currentAck
					}
					upData, currentSeq, upBufPtr := virtualConn.writeBuf.GetSlice(currentAck, dispatchSeq, int(uploadChunkSizeAtomic.Load()))
					if len(upData) == 0 {
						// Shutting down and nothing left to hand over:
						// leave instead of parking on a long poll.
						if virtualConn.closePending() {
							windowMu.Unlock()
							break
						}
						// Elastic workers drain uplink backlog or maintain the bounded
						// downlink prefetch pipeline; they retire when its slots are full.
						// The two permanent workers share one empty-poll slot: when one
						// is waiting on the peer, the other stays available for uplink.
						// Elastic/prefetch workers may use a second slot for bulk downlink.
						idleLimit := 1
						if id >= minPumpWorkers {
							idleLimit = idlePollerLimit(maxWorkers)
						}
						if id >= minPumpWorkers && atomic.LoadInt32(&emptyPollers) >= int32(idleLimit) {
							windowMu.Unlock()
							return
						}
						if !reserveIdlePoller(&emptyPollers, idleLimit) {
							windowMu.Unlock()
							virtualConn.writeBuf.wait()
							continue
						}
						dispatchSeq = currentSeq
					} else {
						dispatchSeq = currentSeq + uint64(len(upData))
					}
					windowMu.Unlock()

					// Every request this session sends is a POST, idle ones
					// included. A GET used to be how an idle poll said it had
					// nothing to send, and it was readable from a long way off:
					// the method differed, the body was empty, and no padding
					// rule can smooth a request that has no body to pad. The
					// one shape that remains is the POST, and an idle one
					// carries a body of nothing but pad.
					method := http.MethodPost
					var bodyReader io.Reader
					// upPad is the length of the pad this body carries, and
					// it is signed with the request: the reader is told where
					// the frames start, and it is told in the one place a hop
					// cannot change it without the request being refused.
					upPad := 0
					// body is the exact slice the request will carry, so the
					// signature can cover it.
					var body []byte
					bodyLen := 0
					if len(upData) > 0 {
						body = upData
						// The session's one answer to "does the transport
						// pad?". The frame layer reads the same flag to decide
						// whether to leave its pad field at zero, so the body's
						// pad and the frames inside it cannot disagree — a
						// second copy could briefly produce a body with neither
						// pad, or a padded body full of padded frames.
						//
						// False is the conservative start: a body padded for a
						// peer that does not look for the pad lands in its
						// receive ring as payload. The first echoing response
						// flips it.
						if virtualConn.padInTransport.Load() {
							padded, pad, padErr := padPollBody(upData)
							if padErr != nil {
								// Padding is best-effort: a broken entropy source
								// must not take the tunnel down with it.
								logger.Warn("⚠️ [Pump] could not draw poll padding, sending this body bare", zap.Error(padErr))
							} else {
								body, upPad = padded, pad
							}
						}
						// The transport owns the body until it closes the
						// body — see pooledBody. Never recycle the send
						// buffer by hand; a padded copy is collected with it.
						bodyReader = newPooledBody(body, upBufPtr)
					} else if virtualConn.padInTransport.Load() {
						// An idle poll carries a body of nothing but pad, the
						// same reason the empty response it waits on does:
						// "nothing to send" and "here are 20 bytes" are then
						// the same size, and the method never says which.
						if padded, pad, padErr := padPollBody(nil); padErr != nil {
							logger.Warn("⚠️ [Pump] could not draw poll padding, sending this body bare", zap.Error(padErr))
						} else {
							body, upPad = padded, pad
						}
					}
					bodyLen = len(body)
					if len(upData) == 0 {
						// Signed either way, including when it is empty, so a
						// hop that gives an idle poll a body is as detectable
						// as one that empties a busy one.
						//
						// NoBody rather than a reader over zero bytes: a
						// reader over nothing is how net/http ends up with an
						// outgoing length it cannot name, and it then sends the
						// request chunked — no Content-Length at all, which a
						// signed request is refused for, because a signature
						// over a body of unstated length says nothing.
						if body == nil {
							body, bodyReader = []byte{}, http.NoBody
						} else {
							bodyReader = bytes.NewReader(body)
						}
					}

					// Idle polls run on a child context the closer can abort:
					// the server parks them for the full longPollTimeout when
					// no downlink exists, and the only thing they carry is
					// padding, so aborting one at close time is lossless. A
					// poll with data stays on roundCtx: its body carries uplink
					// bytes the server may already have consumed, so it has to
					// be allowed to finish.
					reqCtx := roundCtx
					var handle *pollHandle
					if len(upData) == 0 {
						var cancelReq context.CancelFunc
						reqCtx, cancelReq = context.WithCancel(roundCtx)
						handle = &pollHandle{cancel: cancelReq}
						pollMu.Lock()
						pollSlots = append(pollSlots, handle)
						pollMu.Unlock()
						if virtualConn.closePending() {
							cancelReq()
						}
					}

					// Give the request a deadline derived from what the server
					// says it does, rather than the fixed ceiling. A healthy
					// poll comes back within the server's own long-poll
					// window; a link that a NAT dropped silently never does,
					// and the difference between the two is exactly what the
					// window tells us. Waiting out the fixed ceiling instead
					// means a dead path looks alive for a minute and a half,
					// and the recovery machinery never gets to run.
					//
					// The deadline covers the wait for the response headers
					// only. The body that follows gets its own, longer one,
					// because a body in transit is a healthy link and cutting
					// it off would turn a slow path into a stalled one.
					//
					// The two are separated by a timer that the request's own
					// trace stops: the deadline is armed when the request goes
					// out, and disarmed the moment the first response byte
					// arrives. The body's own deadline is armed at that point
					// instead, on a context of its own so that the two do not
					// share a clock.
					//
					// The timeout lives on the request context, not on the
					// http.Client: the client is shared, and one session's
					// idea of the server's window must not change another's.
					//
					// The cancel is called explicitly rather than deferred:
					// this is a loop, and a defer here would pile up one
					// timer per iteration until the worker itself exits.
					reqDeadline := pollRequestTimeout(time.Duration(serverPollWait.Load()))
					var cancelDeadline context.CancelFunc
					var releaseHeaderDeadline func()
					if reqDeadline > 0 {
						// A cancellable context plus a timer of its own, rather
						// than context.WithTimeout: the deadline has to be
						// revocable the moment the response headers arrive,
						// because the body that follows needs a different and
						// longer one. A context deadline cannot be extended.
						//
						// stopDeadline disarms the timer without cancelling
						// the context, which is what lets the body keep
						// reading on a context that is no longer under the
						// header deadline.
						var reqCancel context.CancelFunc
						var timer *time.Timer
						reqCtx, reqCancel = context.WithCancel(reqCtx)
						timer = time.AfterFunc(reqDeadline, reqCancel)
						stopDeadline := func() { timer.Stop() }
						cancelDeadline = func() {
							stopDeadline()
							reqCancel()
						}
						// Releasing the header deadline without killing the
						// context is a separate act, and the body path needs
						// it.
						releaseHeaderDeadline = stopDeadline
					}

					req, _ := http.NewRequestWithContext(reqCtx, method, reqURL, bodyReader)

					namer := virtualConn.namer
					if bodyLen > 0 {
						req.ContentLength = int64(bodyLen)
					} else {
						q := req.URL.Query()
						q.Set("t", strconv.FormatInt(time.Now().UnixNano(), 36))
						req.URL.RawQuery = q.Encode()
					}
					// In derived mode the session id is the salt the header names
					// are derived from, so it rides the URL rather than a header
					// the server cannot read before it derives them.
					if namer.sessionIDInURL {
						q := req.URL.Query()
						q.Set(saltParam, sessionID)
						req.URL.RawQuery = q.Encode()
					}

					req.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
					req.Header.Set("Pragma", "no-cache")
					req.Header.Set("Accept", "*/*")
					req.Header.Set("Accept-Encoding", "identity")
					// No Connection header: it is a connection-specific field that
					// RFC 7540 forbids over HTTP/2, and Go's h2 transport strips it
					// on egress anyway. A strict CDN/WAF would reject a request that
					// carries it on an h2 stream.
					if cfg.Host != "" {
						req.Host = cfg.Host
					} else if cfg.SNI != "" {
						req.Host = cfg.SNI
					}
					req.Header.Set("User-Agent", clientUserAgent)
					req.Header.Set(namer.name(slotProto), strconv.Itoa(offeredProtoVersion))
					req.Header.Set(namer.name(slotTarget), targetAddr)
					req.Header.Set(namer.name(slotNetwork), network)
					if !namer.sessionIDInURL {
						req.Header.Set(namer.name(slotSessionID), sessionID)
					}

					virtualConn.readCond.L.Lock()
					myAck := virtualConn.nextReadSeq
					virtualConn.readCond.L.Unlock()

					// The counters and the body are signed as one, so they are
					// written as one: a hop that changes either is then refused
					// instead of being believed. The pad is inside the body, so
					// it is covered with it. The returned nonce is what the
					// response will be signed under.
					//
					// The PSK itself is never sent, only its HMAC over a
					// per-request nonce. The nonce is what makes replay
					// impossible, so a failure here is fatal rather than
					// retryable — retrying would just keep drawing from the
					// same broken entropy source and mint predictable nonces.
					reqNonce, authErr := signRequest(req, cfg.Password, requestAuth{
						sessionID: sessionID,
						network:   network,
						target:    targetAddr,
						method:    method,
						proto:     offeredProtoVersion,
						caps:      sessionPadCapability(dialCfg),
						seq:       strconv.FormatUint(currentSeq, 10),
						ack:       strconv.FormatUint(myAck, 10),
						// A poll body is bounded, so it is signed whole —
						// including when there is nothing in it.
						bodyKind: bodyKindPoll,
						pad:      strconv.Itoa(upPad),
						body:     body,
					}, namer)
					if authErr != nil {
						logger.Error("❌ [Pump] could not draw a nonce, closing the tunnel",
							zap.String("session", sessionID),
							zap.Error(authErr),
						)
						if cancelDeadline != nil {
							cancelDeadline()
						}
						virtualConn.setCloseErr(fmt.Errorf("tunnel: could not generate a nonce: %w", authErr))
						virtualConn.Close()
						pumpCancel()
						return
					}
					if confirmErr := setSessionConfigConfirmation(req, dialCfg, sessionID, namer); confirmErr != nil {
						logger.Error("❌ [Pump] could not confirm negotiated session config", zap.String("session", sessionID), zap.Error(confirmErr))
						if cancelDeadline != nil {
							cancelDeadline()
						}
						virtualConn.setCloseErr(confirmErr)
						virtualConn.Close()
						pumpCancel()
						return
					}
					if len(upData) > 0 {
						req.Header.Set("Content-Type", "application/octet-stream")
					}
					if atomic.CompareAndSwapInt32(&triggerRetry, 1, 0) {
						req.Header.Set(namer.name(slotRetry), "1")
					}

					// Hot path: this runs once per poll. Checking the level
					// first keeps the zap.Field slice from being allocated
					// (and formatted) on every round when debug is off.
					if ce := logger.Check(zap.DebugLevel, "📤 [Pump] issuing HTTP poll request"); ce != nil {
						ce.Write(
							zap.String("session", sessionID),
							zap.Uint64("Client_Seq", currentSeq),
							zap.Uint64("Client_Ack", myAck),
							zap.Int("Up_Bytes", len(upData)),
							zap.Int("worker", id),
						)
					}

					resp, err := client.Do(req)

					if handle != nil {
						// Clear the slot so the closer stops tracking this poll,
						// but do NOT cancel yet: the response body is consumed
						// below, and cancelling the request context kills the
						// stream mid-body. handle.cancel() runs after each
						// resp.Body.Close() instead.
						pollMu.Lock()
						for i, parked := range pollSlots {
							if parked == handle {
								copy(pollSlots[i:], pollSlots[i+1:])
								pollSlots[len(pollSlots)-1] = nil
								pollSlots = pollSlots[:len(pollSlots)-1]
								break
							}
						}
						pollMu.Unlock()
					}

					// The response headers are in, so the question "is the path
					// alive?" is answered and the header deadline has done its
					// job. What is left is a body in transit, which is a
					// different question with a different answer: it depends
					// on how much there is to receive and how fast the link
					// carries it, and a quarter of a megabyte on a slow link
					// is tens of seconds of perfectly healthy transfer.
					//
					// So the body moves onto a context of its own, with a
					// budget scaled to the biggest body the peer can send. The
					// header deadline is released at the same time: keeping
					// it would cut the body off at exactly the moment the
					// path proved it was working.
					if cancelDeadline != nil {
						if resp != nil && resp.Body != nil {
							// Stop the header timer first, so it cannot fire
							// against a body that is already being read. The
							// request context stays alive: it is what the
							// body reads through.
							if releaseHeaderDeadline != nil {
								releaseHeaderDeadline()
							}
							body := newDeadlineBody(resp.Body, pollBodyBudget(reqDeadline))
							resp.Body = &cancelOnCloseBody{ReadCloser: body, cancel: cancelDeadline}
							cancelDeadline = nil
						} else {
							cancelDeadline()
						}
					}

					if len(upData) == 0 {
						atomic.AddInt32(&emptyPollers, -1)
						// Must take the lock: a bare cond.Broadcast() can be
						// missed by a waiter sitting between its predicate
						// check and Wait(), which strands it until the next
						// write or the long poll returns.
						virtualConn.writeBuf.broadcast()
					}

					if err != nil {
						if handle != nil {
							// The request is over and there is no response body
							// to consume, so release the idle-poll request
							// context now. Every path that does have a body
							// cancels it after the body is closed; skipping the
							// cancel here would leave one child of roundCtx
							// behind per failed poll, and a link that fails in
							// bursts would accumulate them for the pump's
							// lifetime.
							handle.cancel()
						}
						if roundCtx.Err() != nil {
							logger.Debug("🛑 [Pump] context cancelled, worker exiting", zap.Int("worker", id))
							break
						}
						// An empty poll aborted by the closer is not a network
						// failure: the pump is shutting down, so stop instead of
						// retrying and parking another 5s long poll.
						if handle != nil && (virtualConn.closePending() || virtualConn.isClosed()) {
							logger.Debug("🛑 [Pump] aborting empty poll on close, worker exiting", zap.Int("worker", id))
							break
						}
						logger.Debug("⚠️ [Pump] HTTP poll failed, will retry", zap.String("session", sessionID), zap.Error(err))
						windowMu.Lock()
						dispatchSeq = ackedByServer.Load()
						windowMu.Unlock()
						atomic.StoreInt32(&triggerRetry, 1)
						// The threshold is a count of consecutive failures, and a
						// count only means something next to how long a failure
						// takes. With the deadline now derived from the server's
						// window, a failure costs seconds rather than a minute and
						// a half, so twenty-one of them is a couple of minutes of
						// retrying the same dead connection before the pump gives
						// up on it and builds a new one. The count is scaled with
						// the deadline so the wall-clock time it represents stays
						// roughly the same whatever the path costs.
						if atomic.AddInt32(&consecutiveErrors, 1) > pollFailureThreshold(serverPollWait.Load()) {
							logger.Warn("❌ [Pump] too many consecutive errors, worker exiting to trigger a data pump restart", zap.Int("worker", id))
							break
						}
						// Interruptible: a teardown during the backoff must not
						// leave the worker parked for the full interval.
						if !sleepCtx(roundCtx, 300*time.Millisecond) {
							break
						}
						continue
					}

					// The server's long-poll window, learned from the response.
					// Once known, the next request's deadline is derived from it
					// instead of the fixed ceiling, which is what lets a dead
					// path be noticed in seconds rather than in a minute and a
					// half. A hop that strips the header only costs the old
					// behaviour, so this is safe to take as a hint.
					if wait := serverPollWaitFromHeader(resp.Header.Get(virtualConn.namer.name(slotPollTimeout))); wait > 0 {
						serverPollWait.Store(int64(wait))
					}

					// The counters of a response travel masked under the key
					// that signed the request, and the bytes themselves are
					// signed under its nonce. Both are recovered here, before
					// anything downstream acts on either.
					respWire := counters{
						seq: resp.Header.Get(virtualConn.namer.name(slotSeq)),
						ack: resp.Header.Get(virtualConn.namer.name(slotAck)),
						pad: resp.Header.Get(virtualConn.namer.name(slotPad)),
					}
					wireSeq, wireAck, downPad, padErr := decodeCounters(responseMaskFor(cfg.Password, reqNonce), respWire)
					if padErr != nil {
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						if handle != nil {
							handle.cancel()
						}
						virtualConn.setCloseErr(padErr)
						virtualConn.Close()
						pumpCancel()
						return
					}

					var sAck uint64
					if sAckStr := respWire.ack; sAckStr != "" && resp.StatusCode == http.StatusOK {
						sAck = wireAck
						if !virtualConn.writeBuf.validAck(sAck) {
							resp.Body.Close()
							virtualConn.setCloseErr(errors.New("tunnel: invalid peer acknowledgement"))
							virtualConn.Close()
							pumpCancel()
							return
						}
						for {
							old := ackedByServer.Load()
							if sAck <= old || ackedByServer.CompareAndSwap(old, sAck) {
								break
							}
						}
					} else if resp.StatusCode == http.StatusOK {
						// A 200 without X-Ack means an intermediary dropped the
						// header; the uplink window cannot drain without it. The
						// next poll that carries X-Ack recovers, so this is a
						// diagnostic, not a retry trigger.
						logger.Warn("⚠️ [Pump] 200 response missing X-Ack header (likely stripped by a CDN/proxy), uplink acknowledgement stalled", zap.String("session", sessionID))
					}

					if resp.StatusCode != http.StatusOK {
						downBuf := bytesBufPool.Get().(*bytes.Buffer)
						downBuf.Reset()
						downBuf.ReadFrom(io.LimitReader(resp.Body, 4096))
						bodyErr := downBuf.Bytes()
						resp.Body.Close()
						if handle != nil {
							handle.cancel()
						}

						// An edge-generated response carries no trustworthy X-Ack.
						// Rewind to the last acknowledgement before retrying, otherwise
						// a rejected POST has already advanced dispatchSeq and its
						// upload bytes are silently skipped forever. Replaying from the
						// peer's ACK is safe: the server drops duplicate sequence data.
						windowMu.Lock()
						dispatchSeq = ackedByServer.Load()
						windowMu.Unlock()
						atomic.StoreInt32(&triggerRetry, 1)

						// A 413 is an explicit body-size limit from an intermediary. Retry the
						// rejected sequence with a smaller per-session chunk rather than
						// restarting forever with the same request size.
						if resp.StatusCode == http.StatusRequestEntityTooLarge {
							current := int(uploadChunkSizeAtomic.Load())
							next := reducedChunkSize(current)
							if next < current {
								uploadChunkSizeAtomic.Store(int64(next))
								windowMu.Lock()
								dispatchSeq = currentSeq
								windowMu.Unlock()
								bytesBufPool.Put(downBuf)
								logger.Warn("⚠️ [Pump] intermediary rejected request body with HTTP 413; reducing chunk size and retrying",
									zap.Int("previous_chunk_bytes", current),
									zap.Int("next_chunk_bytes", next),
								)
								atomic.StoreInt32(&consecutiveErrors, 0)
								if !sleepCtx(roundCtx, 100*time.Millisecond) {
									break
								}
								continue
							}
						}

						// Credential and policy rejections will not fix themselves on a
						// retry. The 403 belongs here too: the allowlist runs before a
						// session is registered, so there is nothing to poll and every
						// retry hits the same refusal. 426 belongs here as well: a
						// min_proto_version refusal is fleet policy, not a transient
						// edge state, so the client reports it and stops rather than
						// retrying into the same refusal forever. 429 and 504 below
						// stay recoverable because those are transient edge states.
						//
						// Closing the virtual conn is what actually stops the pump: a
						// bare worker return only exits this goroutine, and the loop
						// below respawns the whole worker set and the refusal comes
						// straight back (up to 7 restarts, up to 30s of backoff each).
						if resp.StatusCode == http.StatusProxyAuthRequired ||
							resp.StatusCode == http.StatusUnauthorized ||
							resp.StatusCode == http.StatusForbidden ||
							resp.StatusCode == http.StatusUpgradeRequired {
							if cfg.events != nil {
								reported.Store(true)
								if resp.StatusCode == http.StatusForbidden {
									cfg.events.emit(TargetDenied{SessionID: sessionID, Target: targetAddr, Network: network})
									cfg.events.emit(TunnelDied{SessionID: sessionID, Target: targetAddr, Network: network, Reason: "target denied", Detail: string(bodyErr)})
								} else if resp.StatusCode == http.StatusUpgradeRequired {
									cfg.events.emit(TunnelDied{SessionID: sessionID, Target: targetAddr, Network: network, Reason: "protocol version rejected", Detail: string(bodyErr)})
								} else {
									cfg.events.emit(TunnelDied{SessionID: sessionID, Target: targetAddr, Network: network, Reason: "auth rejected", Detail: string(bodyErr)})
								}
							}
							logger.Warn("❌ [Pump] server refused the request, closing the tunnel",
								zap.String("session", sessionID),
								zap.Int("status", resp.StatusCode),
								zap.String("error_body", string(bodyErr)),
							)
							virtualConn.setCloseErr(fmt.Errorf("tunnel: server refused the request (HTTP %d)", resp.StatusCode))
							virtualConn.Close()
							pumpCancel()
							bytesBufPool.Put(downBuf)
							return
						}

						// 504 (Gateway Timeout) / 524 (Cloudflare Timeout) are normal
						// long-poll timeouts — go straight to the next poll round.
						if resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode == 524 {
							logger.Debug("⏱️ [Pump] CDN/gateway poll timeout, starting the next poll immediately",
								zap.String("session", sessionID),
								zap.Int("status", resp.StatusCode),
							)
							// A normal long-poll timeout is not a failure: start
							// the next round with a clean count, the way the
							// recoverable edge states always have.
							atomic.StoreInt32(&consecutiveErrors, 0)
							bytesBufPool.Put(downBuf)
							continue
						}

						// 429 Too Many Requests: hit a CDN/WAF rate limit, back off briefly.
						if resp.StatusCode == http.StatusTooManyRequests {
							// A rate limiter that says when to come back is worth
							// listening to. Cloudflare and most CDNs answer a 429
							// with Retry-After, and retrying in a second when the
							// edge asked for a minute is how a client turns one
							// rate limit into a sustained one: the retries are
							// what keep the limiter angry.
							retryAfter := retryAfterDelay(resp.Header.Get("Retry-After"))
							logger.Warn("⚠️ [Pump] hit CDN/WAF rate limit (429 Too Many Requests), backing off...",
								zap.String("session", sessionID),
								zap.Duration("backoff", retryAfter),
							)
							// A 429 is an edge-generated response that consumed none of
							// the upload bytes, so rewind to the sequence of the request
							// that was rejected, not to the peer ACK. The ACK can lag
							// behind when a sibling worker's POST is still in flight,
							// and rewinding to it would replay an earlier POST and
							// leave this one's bytes un-resent. The server drops
							// duplicate sequence data, so replaying this POST is safe.
							windowMu.Lock()
							dispatchSeq = currentSeq
							windowMu.Unlock()
							bytesBufPool.Put(downBuf)
							// An edge rate limit is recoverable by design — the
							// Retry-After above is the recovery — so it does not
							// count toward the failure budget.
							atomic.StoreInt32(&consecutiveErrors, 0)
							if !sleepCtx(roundCtx, retryAfter) {
								break
							}
							continue
						}

						logger.Error("❌ [Pump] received an unexpected HTTP status code",
							zap.String("session", sessionID),
							zap.Int("status", resp.StatusCode),
							zap.String("error_body", string(bodyErr)),
						)

						bytesBufPool.Put(downBuf)
						// A persistent unexpected status is a decision about the
						// path, not a transient edge state — a chunk_size_kb the
						// two ends disagree on, or an intermediary that rewrites
						// the request, refuses every retry the same way. Count it
						// toward the same failure budget a transport error gets,
						// so the pump falls back to its capped restart backoff
						// instead of hammering the edge at a fixed one request
						// per second forever.
						if atomic.AddInt32(&consecutiveErrors, 1) > pollFailureThreshold(serverPollWait.Load()) {
							logger.Warn("❌ [Pump] too many unexpected status responses, worker exiting to trigger a data pump restart",
								zap.Int("worker", id),
								zap.Int("status", resp.StatusCode),
							)
							break
						}
						if !sleepCtx(roundCtx, 1*time.Second) {
							break
						}
						continue
					}

					sSeqStr := respWire.seq
					if sSeqStr == "" {
						// A 200 without X-Seq cannot be placed in the reassembly
						// stream: feeding it at seq 0 would be silently dropped as a
						// stale retransmission once the read cursor has advanced, so
						// the tunnel would deadlock while the server looks healthy.
						// Treat it like an untrusted edge response — drain the body,
						// rewind to the last ack and ask the server to re-dispatch.
						logger.Warn("⚠️ [Pump] 200 response missing X-Seq header (likely stripped by a CDN/proxy), rewinding and retrying", zap.String("session", sessionID))
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						if handle != nil {
							handle.cancel()
						}
						windowMu.Lock()
						dispatchSeq = ackedByServer.Load()
						windowMu.Unlock()
						atomic.StoreInt32(&triggerRetry, 1)
						if !sleepCtx(roundCtx, 300*time.Millisecond) {
							break
						}
						continue
					}

					// A fully processed 200 with its sequence field intact is
					// the only thing that proves the path healthy, so it is
					// the only thing that resets the failure count here. The
					// recoverable edge states (429, 504/524) reset it in their
					// own branches; everything else — transport errors,
					// unexpected statuses, bodies that never arrived — lets it
					// accumulate, so a persistently broken path escalates into
					// the pump's capped restart backoff instead of retrying at
					// full speed forever.
					atomic.StoreInt32(&consecutiveErrors, 0)
					sSeq := wireSeq

					// The server answers in kind. Echoing the capability means
					// it drops a leading pad from a request body, so this side
					// may now prefix its own bodies and the frame layer can
					// stop padding: the body's pad shapes the wire object, and
					// two pads on one object would overshoot the band.
					//
					// One flag moves both halves in one step: the frame layer
					// and the body padding above read padInTransport, so a body
					// can never be built from frames whose pad state disagrees
					// with its own.
					//
					// Stored per response rather than latched on the first
					// echo: a session can outlive the node that answered it,
					// and a fleet mid-upgrade mixes builds. A peer that stops
					// advertising the capability goes back to frame-level
					// padding, which every peer can read — the alternative is
					// prefixing bodies with a pad that peer feeds to its
					// reassembly as payload.
					echoed := hasCapValue(resp.Header.Get(virtualConn.namer.name(slotCaps)), CapPadBody)
					if was := virtualConn.padInTransport.Swap(echoed); echoed != was {
						if echoed {
							logger.Debug("🧩 [Pump] server reads a padded poll body; frame-level padding handed to the transport", zap.String("session", sessionID))
						} else {
							logger.Debug("🧩 [Pump] server stopped advertising a padded poll body; padding back in the frame layer", zap.String("session", sessionID))
						}
					}
					// A CDN/WAF that ignores Accept-Encoding: identity and
					// no-transform will gzip/brotli the octet-stream body anyway.
					// The sequence numbers still advance, so the tunnel looks alive
					// in the logs, but the frame stream is now compressed garbage —
					// the classic "direct works, behind-CDN connects then breaks"
					// signature. Surface it instead of silently corrupting.
					if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
						logger.Warn("⚠️ [Pump] the CDN/proxy content-encoded the tunnel response, the frame stream will be corrupted (disable compression for this path at the CDN)",
							zap.String("session", sessionID),
							zap.String("content_encoding", ce),
						)
					}

					readSize := sessionChunkSize
					if chunk := int(uploadChunkSizeAtomic.Load()); chunk > readSize {
						readSize = chunk
					}
					bufPtr := getSendBuf(readSize + framePaddingBudget)
					readChunk := *bufPtr
					var totalDownBytes int
					var errBody error
					downSeq := sSeq

					// The downlink is the half a tunnelled application
					// receives, so a response this side signed for is read
					// whole and checked before a byte of it can reach the ring.
					// Anything else streams as it arrives, which is what an
					// unsigned peer gets.
					respBodyLen := int(resp.ContentLength)
					tampered := ""
					if reqNonce != "" {
						switch {
						// A signed response made a statement about its pad
						// and the signature vouches for that statement, not
						// for a pad of zero. A missing header is a hop that
						// dropped it, and reading it as "there is no pad"
						// would hand the padding to the reassembly.
						case resp.Header.Get(virtualConn.namer.name(slotPad)) == "":
							tampered = "response arrived without a pad length to check its signature against"
						// A response of unknown length cannot have its bytes
						// checked against a digest of them. A CDN that answers
						// in chunks leaves Content-Length off, and slicing the
						// read buffer by -1 would be a panic rather than a
						// refusal — so say so first.
						case respBodyLen < 0:
							tampered = "response arrived without a length to check its signature against"
						case respBodyLen > len(readChunk):
							tampered = "response is longer than its signature permits"
						}
					}
					if tampered == "" && reqNonce != "" {
						n, readErr := io.ReadFull(resp.Body, readChunk[:respBodyLen])
						if readErr != nil && !errors.Is(readErr, io.EOF) {
							errBody = readErr
						}
						if errBody == nil && tampered == "" {
							digest := sha256.Sum256(readChunk[:n])
							if !respMACMatches(cfg.Password, reqNonce, respWire, resp.Header.Get(virtualConn.namer.name(slotAuthRespMAC)), &digest) {
								tampered = "response does not match its signature"
							}
						}
						if errBody == nil && tampered == "" {
							// The leading pad is not payload: the length the
							// signature vouched for says where it ends, so it
							// is dropped before the first frame byte and the
							// sequence still starts at sSeq.
							frames, splitErr := splitPollBody(readChunk[:n], downPad)
							if splitErr != nil {
								errBody = splitErr
							} else {
								_, errBody = virtualConn.PutReadDataContext(roundCtx, downSeq, frames)
								totalDownBytes = len(frames)
							}
						}
					} else if tampered == "" {
						// The body's leading pad is not payload and must not
						// reach the reassembly stream: it is dropped before
						// the first frame byte, and the sequence starts at
						// sSeq as before.
						frameReader, skipErr := skipPollPad(resp.Body, downPad)
						if skipErr != nil {
							resp.Body.Close()
							if handle != nil {
								handle.cancel()
							}
							safelyPutSendBuf(bufPtr)
							logger.Warn("⚠️ [Pump] could not skip the response's leading padding, triggering a safe retransmit", zap.Error(skipErr))
							windowMu.Lock()
							dispatchSeq = ackedByServer.Load()
							windowMu.Unlock()
							atomic.StoreInt32(&triggerRetry, 1)
							if !sleepCtx(roundCtx, 300*time.Millisecond) {
								break
							}
							continue
						}

						for {
							n, err := frameReader.Read(readChunk)
							if n > 0 {
								_, errBody = virtualConn.PutReadDataContext(roundCtx, downSeq, readChunk[:n])
								if errBody != nil {
									break
								}
								downSeq += uint64(n)
								totalDownBytes += n
							}
							if err != nil {
								if err != io.EOF {
									errBody = err
								}
								break
							}
						}
					}
					resp.Body.Close()
					if handle != nil {
						handle.cancel()
					}
					safelyPutSendBuf(bufPtr)

					// A signed response that fails its own signature is not a
					// transient edge state, so it does not get the retry the
					// unsigned path falls back on: the hop between the two
					// ends is rewriting traffic, and the session is closed
					// rather than reassembled from bytes they disagree on.
					if tampered != "" {
						logger.Warn("❌ [Pump] "+tampered+", closing the tunnel", zap.String("session", sessionID))
						virtualConn.setCloseErr(errResponseBodyTampered)
						virtualConn.Close()
						pumpCancel()
						return
					}

					if errBody != nil {
						logger.Warn("⚠️ [Pump] failed to read downlink body or it ended unexpectedly, triggering a safe retransmit", zap.Error(errBody))

						windowMu.Lock()
						dispatchSeq = ackedByServer.Load()
						windowMu.Unlock()
						atomic.StoreInt32(&triggerRetry, 1)
						if !sleepCtx(roundCtx, 300*time.Millisecond) {
							break
						}
						continue
					}

					if ce := logger.Check(zap.DebugLevel, "📥 [Pump] received HTTP poll response"); ce != nil {
						ce.Write(
							zap.String("session", sessionID),
							zap.Uint64("Server_Seq", sSeq),
							zap.Uint64("Server_Ack", sAck),
							zap.Int("Down_Bytes", totalDownBytes),
						)
					}

					if totalDownBytes == 0 && sSeqStr != "" {
						virtualConn.PutReadData(sSeq, nil)
					}

					// A prefetch worker is speculative: if the peer has no
					// downlink data ready, retire it and leave the permanent
					// poller in place. This avoids keeping extra empty POSTs
					// alive during ordinary small-packet traffic.
					if prefetch && len(upData) == 0 && totalDownBytes == 0 {
						return
					}

					// The permanent poller opens one speculative sibling only
					// after a substantial downlink response. Small echo/control
					// traffic stays single-poll; bulk downloads get RTT overlap.
					if id == 0 && totalDownBytes > 0 && errBody == nil {
						threshold := int(uploadChunkSizeAtomic.Load())
						if threshold < 64*1024 {
							threshold = 64 * 1024
						}
						if totalDownBytes >= threshold && prefetchActive.CompareAndSwap(false, true) {
							if !spawn(true) {
								prefetchActive.Store(false)
							}
						}
					}

					// Graceful shutdown: once everything buffered has been
					// handed to the peer there is nothing left for this
					// worker to do, so stop instead of opening a new poll.
					if virtualConn.closePending() {
						windowMu.Lock()
						pending := virtualConn.writeBuf.undispatched(dispatchSeq)
						windowMu.Unlock()
						if pending == 0 {
							break
						}
					}

					if len(upData) == 0 && totalDownBytes == 0 && virtualConn.writeBuf.Len() == 0 {
						// Idle anti-spin pause. Interruptible so a closing
						// session does not wait out the full 100ms.
						if !sleepCtx(roundCtx, 100*time.Millisecond) {
							break
						}
					}
				}
			}

			spawn = func(prefetch bool) bool {
				for {
					current := atomic.LoadInt32(&active)
					if current >= int32(maxWorkers) {
						return false
					}
					if atomic.CompareAndSwapInt32(&active, current, current+1) {
						break
					}
				}
				id := int(atomic.AddInt32(&nextWorkerID, 1)) - 1
				wg.Add(1)
				go worker(id, prefetch)
				return true
			}

			scaleUp = func() {
				windowMu.Lock()
				pending := virtualConn.writeBuf.undispatched(dispatchSeq)
				windowMu.Unlock()

				want := int32(minPumpWorkers)
				chunkSize := int(uploadChunkSizeAtomic.Load())
				if chunkSize > 0 && pending > chunkSize {
					want += int32(pending / chunkSize)
				}
				if want > int32(maxWorkers) {
					want = int32(maxWorkers)
				}
				for atomic.LoadInt32(&active) < want &&
					!virtualConn.isClosed() && !virtualConn.closePending() {
					if !spawn(false) {
						break
					}
				}
			}

			// Start only the two permanent workers: one keeps uplink latency low,
			// the other holds a single idle downlink poll. A second downlink
			// poll is spawned only after a response carries a large payload.
			for i := 0; i < minPumpWorkers; i++ {
				if !spawn(false) {
					break
				}
			}

			wg.Wait()
			roundCancel()
			restartCount.Add(1)
		}

		// All current transports are shared. Keep the ownership guard so a
		// future per-session transport can still clean itself up without ever
		// closing a pooled HTTP/1.1, H2, or H3 connection.
		if ownTransport {
			if rt3, ok := rt.(*http3.Transport); ok {
				logger.Debug("🧹 [Dialer] closing HTTP/3 Transport", zap.String("session", sessionID))
				rt3.Close()
			}
		}
	}()

	closer := func() error {
		// Ask the pump to ship whatever is still queued — most importantly the
		// EOF/close frame — instead of tearing the session down immediately and
		// silently discarding it. The server would otherwise hold the target
		// connection open until the idle cleaner noticed, 120s later.
		virtualConn.requestClose()

		// Abort any parked empty long poll before waiting on pumpDone: the
		// server holds it for the full longPollTimeout (5s) when there is no
		// downlink, and it carries nothing, so waiting it out stalls every
		// Close by exactly that long. The close frame rides a POST instead.
		pollMu.Lock()
		handles := append([]*pollHandle(nil), pollSlots...)
		pollMu.Unlock()
		for _, handle := range handles {
			handle.cancel()
		}

		if virtualConn.writeBuf.Len() == 0 {
			pumpCancel()
		} else {
			select {
			case <-pumpDone:
			case <-time.After(pollCloseFlushTimeout(time.Duration(serverPollWait.Load()))):
				logger.Debug("⏱️ [Pump] close-frame flush timed out, force-cancelling the data pump", zap.String("session", sessionID))
				pumpCancel()
			}
		}
		return virtualConn.Close()
	}

	return newXHTTPConn(virtualConn, virtualConn, closer, virtualConn.local, virtualConn.remote, virtualConn), nil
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
	// MaxPollWorkers caps the concurrent poll requests one session keeps in
	// flight in long-poll (non-streaming) mode. 0 selects the default (8);
	// explicit values are clamped to 2-32. Each worker is one in-flight POST
	// against the CDN, so the ceiling times the chunk size is the per-session
	// uplink's bandwidth-delay product; raise it together with the server's
	// max_poll_workers, which admits them.
	// MaxConcurrentPollRequests sets the maximum number of v6 Poll HTTP requests
	// that may be in flight for one session. 0 selects the default (8);
	// explicit values are 1-32, with 1 selecting serial Poll operation.
	// The server's MaxConcurrentPollRequests must admit the negotiated value.
	MaxConcurrentPollRequests int
	// MaxPollWorkers is the deprecated compatibility alias for
	// MaxConcurrentPollRequests. Do not set both.
	// MaxConcurrentPollRequests sets the maximum number of v6 Poll HTTP requests
	// in flight per session. 0 selects the default (8); explicit values are
	// 1-32. Set to 1 to disable concurrent Poll requests. See DialConfig.
	MaxConcurrentPollRequests int
	// MaxPollWorkers is the deprecated compatibility alias. Do not set both.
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
	// MaxPollWorkers caps the concurrent poll requests one session keeps in
	// flight in long-poll mode (0 = default 8, clamped 2-32). See
	// DialConfig.MaxPollWorkers; the server's MaxUploadsPerSession must admit
	// what this produces.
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

	// bwNegotiated is the ingest capacity the server advertised in the last
	// successful bandwidth exchange, in bytes/s. Zero means nothing has been
	// negotiated, so the configured rate stands alone.
	bwNegotiated atomic.Uint64
	// bwDone is set once an exchange fails because the server does not
	// implement it. The loop is never retried after that, so a client pointed
	// at an older server spends at most one session on the probe per process.
	bwDone atomic.Bool
	// bwBusy is 1 while one exchange attempt is in flight, so a dial burst
	// cannot fan the probe out into many concurrent requests.
	bwBusy atomic.Int32
	// bwLastAttempt is the Unix second of the last attempt, which throttles
	// the exchange to at most one per bw_interval regardless of dial volume.
	bwLastAttempt atomic.Int64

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
		return nil, fmt.Errorf("tunnel: unsupported ProtocolVersion %d (want 0 or 6)", cfg.ProtocolVersion)
	}
	if cfg.ProtocolVersion == 6 {
		if _, err := decodePSK(cfg.PSK); err != nil {
			return nil, err
		}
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
	if cfg.MaxConcurrentPollRequests != 0 && cfg.MaxPollWorkers != 0 &&
		cfg.MaxConcurrentPollRequests != cfg.MaxPollWorkers {
		return nil, fmt.Errorf("tunnel: MaxConcurrentPollRequests and deprecated MaxPollWorkers disagree")
	}
	if cfg.MaxConcurrentPollRequests != 0 {
		if err := ValidateConcurrentPollRequests(cfg.MaxConcurrentPollRequests); err != nil {
			return nil, err
		}
	} else if err := ValidatePollWorkers(cfg.MaxPollWorkers); err != nil {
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
		WindowSizeMB:           cfg.WindowSizeMB,
		Password:               cfg.PSK,
		ProtocolVersion:        cfg.ProtocolVersion,
		Path:                   serverURL.Path,
		SNI:                    sni,
		Host:                   host,
		ALPN:                   alpn,
		CertificateFingerprint: cfg.Fingerprint,
		DialContext:            cfg.DialContext,
		QUICDial:               cfg.QUICDial,
		TransportKey:           transportKey,
		ChunkSizeKB:            cfg.ChunkSizeKB,
		MaxConcurrentPollRequests: cfg.MaxConcurrentPollRequests,
		MaxPollWorkers:             cfg.MaxPollWorkers,
		MaxIdleConnsPerHost:    cfg.MaxIdleConnsPerHost,
		StreamMode:             cfg.StreamMode,
		Brutal:                 cfg.Brutal,
		bwRateFn:               func() uint64 { return c.bwNegotiated.Load() },
		brutalWarns:            newWarnGate(),
		events:                 c.events,
		log:                    cfg.Logger,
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
	release := func() {
		if releaseTransport != nil {
			releaseTransport()
		}
		c.dialCount.Add(-1)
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
	rt, ownTransport := selectTransport(protocol, cfg, nextProtos, isTLS, hostPort)
	if rt == nil {
		return nil, fmt.Errorf("tunnel: could not create HTTP transport for v6 session")
	}
	if ownTransport {
		if rt3, ok := rt.(*http3.Transport); ok {
			releaseTransport = func() { _ = rt3.Close() }
		}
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
	// A tunnel dial is the moment to refresh a negotiated bandwidth: the
	// client is provably alive and a socket is about to be opened, which is
	// exactly when the value matters. Non-blocking by contract — see
	// maybeBwExchange — so this never adds latency to the dial.
	if c.dialCfg.ProtocolVersion != 6 && c.dialCfg.Brutal.bwCapable() {
		c.maybeBwExchange(ctx)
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
	// Release the MaxConns slot the moment the tunnel dies on its own
	// (peer closed / transport failure), not only when the caller closes it.
	// Without this, a caller that forgets to Close a dead session leaks its
	// slot for the process lifetime and can eventually lock itself out of
	// MaxConns. The release is idempotent via tracked.release.
	if doneable, ok := conn.(interface{ Done() <-chan struct{} }); ok {
		go func() {
			<-doneable.Done()
			tracked.releaseSlot()
		}()
	}
	return tracked, nil
}

// maybeBwExchange starts a bandwidth exchange if one is due, and returns
// immediately. The exchange is a full request round trip and a tunnel dial
// must not wait for it, so it runs on its own goroutine. bw_busy keeps at
// most one attempt in flight, and bw_last_attempt caps the cadence at
// bw_interval no matter how many dials arrive.
//
// This is deliberately a per-dial check rather than a ticker goroutine:
// nothing needs a negotiated rate while the client is idle, so an idle client
// leaks no goroutine and spends no sessions. A client that keeps tunneling
// therefore re-negotiates naturally, at least once per bw_interval.
func (c *Client) maybeBwExchange(ctx context.Context) {
	if c.bwDone.Load() {
		return
	}
	interval := time.Duration(c.dialCfg.Brutal.BWInterval) * time.Second
	if time.Since(time.Unix(c.bwLastAttempt.Load(), 0)) < interval {
		return
	}
	if !c.bwBusy.CompareAndSwap(0, 1) {
		return
	}
	// Re-check after winning the race: a concurrent dial may have started the
	// attempt while this one was deciding.
	if time.Since(time.Unix(c.bwLastAttempt.Load(), 0)) < interval {
		c.bwBusy.Store(0)
		return
	}
	c.bwLastAttempt.Store(time.Now().Unix())
	go func() {
		defer c.bwBusy.Store(0)
		if !c.doBwExchange(ctx) {
			c.bwDone.Store(true)
		}
	}()
}

// doBwExchange runs one bandwidth exchange and applies the result. It
// reports whether the loop should be attempted again: false means the server
// will never answer one and further attempts are pure waste.
//
// The two failure classes are kept apart on purpose. A request that did not
// even complete — server unreachable, timeout, nonce entropy broken — may
// recur, so the loop survives it and retries after bw_interval. A request that
// completed but was not an exchange is permanent: an older server rejects
// TargetBwExchange like any unparseable target, so retrying it can only burn
// sessions.
func (c *Client) doBwExchange(ctx context.Context) bool {
	cfg := c.dialCfg
	logger := c.lg()
	bc := cfg.Brutal

	ctx, cancel := context.WithTimeout(ctx, bwExchangeTimeout)
	defer cancel()
	if c.isClosed() {
		return false
	}

	isTLS, hostPort, reqURL := serverEndpoint(c.serverURL, cfg.Path)
	nextProtos := buildNextProtos(cfg.ALPN)

	protocol, err := detectProtocol(ctx, cfg, nextProtos, isTLS, hostPort)
	if err != nil {
		return true // unreachable: transient
	}
	if protocol == "h3" {
		// HTTP/3 tunnels run over QUIC/UDP and brutal caps TCP sockets, so
		// there is nothing here to negotiate a rate for. Not a failure.
		return true
	}
	rt, _ := selectTransport(protocol, cfg, nextProtos, isTLS, hostPort)
	if rt == nil {
		return true
	}

	sessionID := generateRandomHex(16)
	namer := deriveHeaderNamer(cfg.Password, sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, http.NoBody)
	if err != nil {
		return false
	}
	req.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	// Deliberately not sending a stream request type: the exchange branch on
	// the server runs before stream-mode dispatch, and advertising a type the
	// handler ignores would only be a wasted byte.
	if cfg.Host != "" {
		req.Host = cfg.Host
	} else if cfg.SNI != "" {
		req.Host = cfg.SNI
	}
	req.Header.Set("User-Agent", clientUserAgent)
	if namer.sessionIDInURL {
		q := req.URL.Query()
		q.Set(saltParam, sessionID)
		req.URL.RawQuery = q.Encode()
	}
	if bc.BWAdvertise > 0 {
		req.Header.Set(namer.name(slotBw), strconv.FormatUint(bc.BWAdvertise, 10))
	}
	req.Header.Set(namer.name(slotProto), strconv.Itoa(offeredProtoVersion))
	req.Header.Set(namer.name(slotTarget), TargetBwExchange)
	req.Header.Set(namer.name(slotNetwork), "tcp")
	if !namer.sessionIDInURL {
		req.Header.Set(namer.name(slotSessionID), sessionID)
	}
	// The signed-nonce auth covers the special target with no change: the
	// signature binds the target string, and TargetBwExchange is exactly what
	// the server will read back out of X-Target. It carries no counters and no
	// body, and it says the second one in as many words: a body of nothing has
	// a digest, and it is not the same as no digest at all.
	if _, err := signRequest(req, cfg.Password, requestAuth{
		sessionID: sessionID,
		network:   "tcp",
		target:    TargetBwExchange,
		method:    http.MethodPost,
		proto:     offeredProtoVersion,
		bodyKind:  bodyKindPoll,
		body:      []byte{},
	}, namer); err != nil {
		logger.Error("❌ [BW] could not draw a nonce for the bandwidth exchange", zap.Error(err))
		return false
	}
	req.Header.Set(namer.name(slotTarget), TargetBwExchange)
	req.Header.Set(namer.name(slotNetwork), "tcp")
	if !namer.sessionIDInURL {
		req.Header.Set(namer.name(slotSessionID), sessionID)
	}

	resp, err := (&http.Client{Transport: rt, Timeout: bwExchangeTimeout}).Do(req)
	if err != nil {
		return true // unreachable: transient
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		// A non-200 means the server rejected the special target as an
		// ordinary address, which is what an older server does. Never retry.
		logger.Warn("⚠️ [BW] the server does not support the bandwidth exchange; keeping the configured rate",
			zap.Int("status", resp.StatusCode))
		return false
	}
	if !hasBrutalBwCap(resp.Header.Get(namer.name(slotCaps))) {
		logger.Warn("⚠️ [BW] the server answered an exchange request without advertising the capability; not retrying",
			zap.Int("status", resp.StatusCode))
		return false
	}
	advertised := resp.Header.Get(namer.name(slotBw))
	if advertised == "" {
		// The server implemented the protocol but declined to advertise.
		// Nothing to apply; the exchange itself succeeded.
		return true
	}
	v, ok := parseBwValue(advertised)
	if !ok {
		logger.Warn("⚠️ [BW] ignoring an invalid bandwidth advertisement", zap.String("value", advertised))
		return true
	}
	c.applyBw(v)
	return true
}

// applyBw records a peer's advertised ingest capacity and applies the rate it
// results in. The configured rate stays a ceiling (mergeBrutalRate), so a
// peer can only lower the send rate, never raise it.
//
// Reaching existing sockets is indirect: the transport pools own them. A
// brutal group shares its rate across members, so one setsockopt on any member
// updates them all, and a freshly dialled connection reads bwNegotiated and
// applies the new value — which is what pushes the group. Without a group every
// connection carries its own rate, so the idle ones have to be dropped and
// redialled. Either way the update is best effort: a connection mid-transfer
// keeps the rate it was opened with until it is recycled.
func (c *Client) applyBw(advertised uint64) {
	effective := mergeBrutalRate(c.dialCfg.Brutal.Rate, advertised)
	if effective == 0 {
		return
	}
	if advertised == c.bwNegotiated.Swap(advertised) {
		return // unchanged: nothing to push
	}
	logger := c.lg()
	if ce := logger.Check(zap.InfoLevel, "📶 [BW] applied bandwidth negotiated with the server"); ce != nil {
		ce.Write(
			zap.Uint64("peer_advertised", advertised),
			zap.Uint64("configured_ceiling", c.dialCfg.Brutal.Rate),
			zap.Uint64("effective_rate", effective),
			zap.Uint64("group_id", c.dialCfg.Brutal.GroupID),
		)
	}
	flushIdleTunnelConns()
}

// flushIdleTunnelConns drops the idle keep-alive sockets of every cached
// transport so the next request redials them and picks up the rate that is in
// force. Only idle sockets are closed; a connection carrying a session in
// flight is left exactly as it is.
func flushIdleTunnelConns() {
	transportMu.Lock()
	defer transportMu.Unlock()
	for _, rt := range transportCache {
		if flusher, ok := rt.(interface{ CloseIdleConnections() }); ok {
			flusher.CloseIdleConnections()
		}
	}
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
					if xfc, ok := xc.(*XHTTPConn); ok {
						_ = xfc.WriteCloseFrame()
					}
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
