// Package tunnel exposes the xhttptunnel Split-HTTP/meek transport as an
// embeddable Go library.
//
// The client side is a net.Dialer-style primitive: [Client.DialContext] opens
// a tunnelled stream to a remote service through a xhttptunnel server, so it
// plugs directly into http.Transport, gRPC, database drivers and anything
// else that accepts a dial function. [Client.ListenAndServe] additionally
// provides the same local TCP/UDP forwarder the xhttptunnel CLI runs.
//
// The server side terminates the Split-HTTP protocol and bridges sessions to
// local services. [Server] wraps the low-level [ListenXHTTP] listener with
// the accept/target-bridge loop the CLI runs; passing a non-nil
// [ServerConfig.Handler] replaces that bridge with custom logic.
//
// Low-level building blocks ([DialXHTTP], [ListenXHTTP], [XHTTPConn]) remain
// exported for custom wiring on top of the protocol.
//
// # Logging
//
// The package logs through a single package-level logger that defaults to a
// no-op logger — a library must not write to stderr uninvited. Call
// [SetLogger] (or set Logger on ClientConfig/ServerConfig) to receive the
// debug/audit trail the CLI prints.
package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// Version is stamped into the client User-Agent string. The CLI sets it from
// its linker-injected version; library builds default to "dev". Like
// SetLogger, it is an unsynchronized package global: set it during process
// startup, before any Client or Server is constructed.
var Version = "dev"

// clientUserAgent is the User-Agent every client request (poll, stream GET
// and stream POST) presents. It must stay consistent with the TLS
// fingerprint the dialer advertises (utls.HelloChrome_Auto): the current
// value identifies an Android WebView (Chrome 151), matching the mobile
// camouflage this deployment targets.
const clientUserAgent = "Mozilla/5.0 (Linux; Android 15; SM-A057G Build/AP3A.240905.015.A2; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/151.0.7922.202 Mobile Safari/537.36 w2n/Android"

// Sentinel errors the library returns for programmatically actionable
// conditions. Check with errors.Is; the concrete error may carry more detail.
var (
	// ErrSessionLimit is returned by Client dials (and surfaces as a closed
	// local connection in ListenAndServe) when ClientConfig.MaxConns sessions
	// are already open.
	ErrSessionLimit = errors.New("tunnel session limit reached")
)

// logger is the package-wide sink for all internal logging. It starts as a
// no-op so embedding processes are silent until they opt in via SetLogger.
var logger = zap.NewNop()

// loggerPkg returns the current package-wide logger. Internal helper for
// nil-logger fallbacks in low-level construction paths.
func loggerPkg() *zap.Logger { return logger }

// noteDownPeerAck records the peer's acknowledgement of our downlink stream.
// Used by AcquireDownWriter to rewind the cursor on writer takeover.
func (c *meekVirtualConn) noteDownPeerAck(ack uint64) {
	if !c.writeBuf.validAck(ack) {
		return
	}
	for {
		old := c.downPeerAck.Load()
		if ack <= old {
			return
		}
		if c.downPeerAck.CompareAndSwap(old, ack) {
			c.writeBuf.acknowledge(ack)
			return
		}
	}
}

// consumedUpSeq reports how many uplink bytes the session has fully consumed
// (the next expected uplink sequence). Stream-mode responses echo it in the
// metadata ack so the client's write buffer can release acknowledged bytes.
// The value is read from an atomic mirror updated under readCond.L, so the
// stream downlink dispatch loop does not contend with the uplink ingestion
// path. A slightly stale read is safe: the server handles duplicate
// retransmissions, and the value only advances.
func (c *meekVirtualConn) consumedUpSeq() uint64 {
	return c.upConsumed.Load()
}

// sessionEventHub delivers typed session events on a dedicated goroutine,
// never on the HTTP handler path. Emissions are non-blocking (dropped when
// the buffer is full); a panicking handler is contained by recover.
type sessionEventHub struct {
	mu      sync.Mutex
	ch      chan SessionEvent
	handler SessionEventHandler
	closed  bool
	wg      sync.WaitGroup
}

func newSessionEventHub(handler SessionEventHandler) *sessionEventHub {
	if handler == nil {
		return nil
	}
	h := &sessionEventHub{ch: make(chan SessionEvent, 64), handler: handler}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for ev := range h.ch {
			func() {
				defer func() { _ = recover() }()
				h.handler(ev)
			}()
		}
	}()
	return h
}

// emit queues ev for delivery; never blocks the HTTP handler path. A nil hub
// (no handler configured) makes this a no-op. The mutex pairs with close():
// without it a send racing the channel close would panic.
func (h *sessionEventHub) emit(ev SessionEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	select {
	case h.ch <- ev:
	default:
	}
}

// close stops delivery and lets the dispatcher drain whatever is buffered
// before exiting. Safe to call on a nil hub and repeatedly.
func (h *sessionEventHub) close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	close(h.ch)
}

// strconvParseUint is a small wrapper keeping strconv out of stream_server's
// hot imports while preserving parse-failure-as-zero semantics.
func strconvParseUint(s string) (uint64, error) {
	return strconv.ParseUint(s, 10, 64)
}

// SetLogger installs the package-wide logger used by every tunnel component.
// Passing nil restores the no-op default. The logger is process-wide: a
// ClientConfig/ServerConfig Logger field routes through this as well, so the
// last configuration wins. Call it during startup, before any Client or
// Server is constructed — concurrent SetLogger/reads are not synchronized.
func SetLogger(l *zap.Logger) {
	if l == nil {
		logger = zap.NewNop()
		return
	}
	logger = l
}

// sleepCtx pauses for d, returning early when ctx is done. Every backoff and
// idle pause inside a pump worker must go through this: a bare time.Sleep
// keeps the worker parked for the full interval after the session has already
// been torn down, which delays shutdown and holds a worker slot that the
// data pump is waiting on to scale. It reports whether the full interval
// elapsed (false means ctx finished first).
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// stringAddr is a net.Addr backed by a plain string. It labels the virtual
// endpoints reported by tunnelled connections, which own no real socket.
type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

func generateRandomHex(n int) string {
	b := make([]byte, n)
	// A crypto/rand failure means every identifier this process mints —
	// session ids above all — degenerates into a predictable constant.
	// Failing loudly is the only correct answer, matching the nonce drawing
	// in auth.go.
	if _, err := rand.Read(b); err != nil {
		panic("tunnel: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// ValidateChunkSizeKB rejects values outside the supported wire range.
// Zero selects the package default; non-zero values must be 16-900 KB.
func ValidateChunkSizeKB(kb int) error {
	if kb == 0 {
		return nil
	}
	if kb < 16 || kb > 900 {
		return fmt.Errorf("chunk_size_kb must be 0 or 16-900")
	}
	return nil
}

// SetChunkSizeKB caps the upstream payload carried by one poll request, in
// kilobytes. Values are clamped to [16, 900]. 0 restores the 256KB default.
// ClientConfig.ChunkSizeKB overrides this default for one client.
func SetChunkSizeKB(kb int) {
	maxsendBufSize.Store(int64(chunkSizeBytes(kb)))
}

func chunkSizeBytes(kb int) int {
	if kb <= 0 {
		kb = defaultChunkSize / 1000
	}
	if kb < 16 {
		kb = 16
	}
	if kb > 900 {
		kb = 900
	}
	return kb * 1000
}

const defaultMaxSessions = 2000

// ProtoHeader advertises the wire-protocol generation a request speaks and is
// echoed by the server in every response. Bumping tunnelProtoVersion is the
// single place to change when a frame-format revision lands; clients refuse
// servers that report a newer generation rather than corrupting silently.
const (
	// tunnelProtoVersion names the baseline frame generation advertised in
	// X-Ver. It stays at 1 while the legacy frame format remains supported;
	// authenticated Stream frames are selected independently by generation 4
	// and the explicit response capability.
	tunnelProtoVersion = 1
	// authProtoVersion is the generation that first required the signed
	// nonce. It is what min_proto_version gates on, separately from what a
	// current client offers, so raising offeredProtoVersion below does not
	// quietly reopen the bare-token path for an operator who pinned 2.
	authProtoVersion = 2
	// offeredProtoVersion is the current authentication/capability generation:
	// v5 requires HMAC-SHA256-128 authenticated Stream frames.
	offeredProtoVersion = 5
	// bodyProtoVersion is the generation that carries a body signature and
	// masks the sequence counters. Anything below it is authenticated by
	// credential alone and keeps the old plaintext metadata.
	streamFrameAuthProtoVersion = 5
	bodyProtoVersion            = 3
)

// errProtoTooNew reports a server speaking a protocol generation this client
// predates. Distinct from the "unavailable → fall back" signal because a
// newer wire format must not be polled by an older client.
var errProtoTooNew = errors.New("tunnel: server reports a newer protocol version than this client supports")

// checkServerProto rejects responses that advertise a protocol generation
// newer than tunnelProtoVersion. An absent header is treated as the oldest
// generation (legacy server), so it is always acceptable.
func checkServerProto(h http.Header, namer headerNamer) error {
	v := h.Get(namer.name(slotProto))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= tunnelProtoVersion {
		return nil
	}
	return fmt.Errorf("%w (server %d, client %d)", errProtoTooNew, n, tunnelProtoVersion)
}

// TunnelStats is the monotonic snapshot reported by Server.Stats and the
// optional health endpoint. Counters never reset; ActiveSessions and buffer
// reservations are live gauges.
type TunnelStats struct {
	ActiveSessions      int    `json:"active_sessions"`
	SessionsTotal       uint64 `json:"sessions_total"`
	SessionsRejected    uint64 `json:"sessions_rejected"`
	SessionsKicked      uint64 `json:"sessions_kicked"`
	SessionsReaped      uint64 `json:"sessions_reaped"`
	RequestsTotal       uint64 `json:"requests_total"`
	ProtoVersion        int    `json:"proto_version"`
	BufferReservedBytes int64  `json:"buffer_reserved_bytes"`
	BufferBudgetBytes   int64  `json:"buffer_budget_bytes"`
}

func (st *serverState) snapshot() TunnelStats {
	st.sessionsMu.RLock()
	active := len(st.sessions)
	st.sessionsMu.RUnlock()
	stats := TunnelStats{
		ActiveSessions:   active,
		SessionsTotal:    st.stats.sessionsTotal.Load(),
		SessionsRejected: st.stats.sessionsReject.Load(),
		SessionsKicked:   st.stats.sessionsKicked.Load(),
		SessionsReaped:   st.stats.sessionsReaped.Load(),
		RequestsTotal:    st.stats.requests.Load(),
		ProtoVersion:     tunnelProtoVersion,
	}
	if st.bufferBudget != nil {
		stats.BufferReservedBytes = st.bufferBudget.used.Load()
		stats.BufferBudgetBytes = st.bufferBudget.limit
	}
	return stats
}

// serverState holds the mutable policy and the session registry of one
// server. It exists so several servers can run side by side in one process:
// the low-level ListenXHTTP keeps using defaultServerState (its historical
// process-global behaviour), while Server gives every instance its own state.
type serverState struct {
	windowSize                  int
	maxChunkSizeBytes           int
	longPollTimeout             time.Duration
	bufferBudget                *bufferBudget
	sessionsMu                  sync.RWMutex
	sessions                    map[string]*meekVirtualConn
	// pendingSessionConfigs holds authenticated negotiation results until the
	// first data request creates the corresponding session. Guarded by
	// sessionsMu and bounded/expired on insertion.
	pendingSessionConfigs       map[string]pendingSessionConfig
	pendingV6Sessions           map[string]pendingV6Session
	activeV6Sessions            map[string]*activeV6Session
	v6HandshakeLimiter          *v6HandshakeLimiter
	v6PollActive                chan struct{}
	maxSessions                 int
	// maxPerIP bounds sessions from one client address (0 = unlimited). The
	// global cap alone lets a single PSK holder — or one compromised machine —
	// starve everyone else out of the registry.
	maxPerIP                    int
	// perIP counts live sessions by client IP (host part of remoteAddr).
	perIP                       map[string]int
	// minProto rejects requests whose advertised X-Ver is below this
	// (0 = accept everything, including legacy clients that send no header).
	minProto                    int
	// maxUploadsPerSession caps legacy Poll request handlers per session.
	// maxV6PollRequestsPerSession separately caps authenticated v6 Polls.
	maxUploadsPerSession        int
	maxV6PollRequestsPerSession int
	// nonces absorbs replayed signed requests. It is shared by every handler
	// of this server, which is what makes the replay window a property of the
	// server rather than of one request goroutine.
	nonces                      *nonceWindow
	// stats are monotonic counters surfaced by Server.Stats and the optional
	// health endpoint. Atomic so the read side never takes sessionsMu.
	stats                       struct {
		sessionsTotal  atomic.Uint64
		sessionsReject atomic.Uint64
		sessionsKicked atomic.Uint64
		sessionsReaped atomic.Uint64
		requests       atomic.Uint64
	}
	// healthPath ("" = disabled) serves a JSON snapshot of stats on GET,
	// outside the tunnel path and without authentication — intended for
	// localhost/operator use.
	healthPath                  string
	// events delivers typed session events to the embedder's handler. Nil
	// until Server.SetEventHandler (or a configured EventHandler) starts it.
	events                      *sessionEventHub
	// customLog is the per-server logger from ServerConfig.Logger; nil means
	// "inherit the package logger" (which SetLogger may still replace).
	customLog                   *zap.Logger

	// corsOrigin is what responses answer Access-Control-Allow-Origin with.
	// It is fixed at construction, so the hot path reads a plain string.
	// Empty means the historical "*".
	corsOrigin                  string
	// allowedTargets restricts which forwarding targets a client may request.
	// An entry matches when it equals the target exactly, ends with ":port"
	// (any host on that port), or starts with "host:" (any port on that host).
	// An empty list means every target is allowed. Atomic publication keeps
	// active request handlers safe if an embedding process reloads config.
	allowed                     atomic.Pointer[[]string]

	// trustProxyHeaders controls whether client-supplied proxy headers
	// (CF-Connecting-IP, X-Forwarded-For, X-Real-IP) are honoured when logging
	// the client address. They are trivially spoofable, so this is OFF by
	// default: RemoteAddr is used instead. Turn it on ONLY when the server is
	// reachable exclusively through a trusted reverse proxy / CDN that strips
	// these headers on ingress. Never enable it for direct public exposure.
	trustProxy                  atomic.Bool

	// brutalCfg is this server's TCP Brutal configuration; the zero value is
	// inert. Only the TCP listener is affected, never the HTTP/3 socket.
	brutalCfg                   BrutalConfig
	// brutalWarns deduplicates the per-socket failure messages across every
	// accepted connection.
	brutalWarns                 *warnGate
	// brutalMu guards brutalRates and brutalConns.
	brutalMu                    sync.Mutex
	// brutalRates holds the rate in force per connection group, in bytes/s.
	// A brutal group's state lives in the kernel only while at least one
	// member is open, so a group that empties and is then refilled would
	// otherwise restart at the kernel's defaults; the table is what carries
	// a negotiated value across that gap.
	brutalRates                 map[uint64]uint64
	// brutalConns remembers the newest member of each group so a rate change
	// can be pushed to an existing connection rather than waiting for the
	// next accept. Only the newest matters: applying the parameters to any
	// one member updates the whole group.
	brutalConns                 map[uint64]net.Conn
	// brutalConnIDs is the reverse of brutalConns (conn → group), so a closed
	// connection can be forgotten in O(1) from the ConnState hook instead of
	// a scan that grows with the number of groups ever seen.
	brutalConnIDs               map[net.Conn]uint64

	cleanerOnce                 sync.Once
	stopOnce                    sync.Once
	// stopCleaner terminates the session reaper when closed. The package
	// default state never has it closed: its reaper runs for the lifetime of
	// the process, preserving the historical semantics for ListenXHTTP users.
	stopCleaner                 chan struct{}
}

// lg returns the instance logger, falling back to the package logger when
// no per-instance one was configured.
func (st *serverState) lg() *zap.Logger {
	if st.customLog != nil {
		return st.customLog
	}
	return logger
}

// corsAllowOrigin is the value responses answer Access-Control-Allow-Origin
// with. Empty means the historical wildcard, which is what a browser client
// behind a CDN needs and what every earlier build sent.
func (st *serverState) corsAllowOrigin() string {
	if st.corsOrigin != "" {
		return st.corsOrigin
	}
	return "*"
}

func newServerState(maxSessions int) *serverState {
	if maxSessions <= 0 {
		maxSessions = defaultMaxSessions
	}
	return &serverState{
		sessions:                    make(map[string]*meekVirtualConn),
		pendingSessionConfigs:       make(map[string]pendingSessionConfig),
		pendingV6Sessions:           make(map[string]pendingV6Session),
		activeV6Sessions:            make(map[string]*activeV6Session),
		v6HandshakeLimiter:          newV6HandshakeLimiter(),
		v6PollActive:                make(chan struct{}, v6PollMaxConcurrent),
		perIP:                       make(map[string]int),
		maxSessions:                 maxSessions,
		maxUploadsPerSession:        maxPumpWorkers,
		maxV6PollRequestsPerSession: maxPollWorkersLimit,
		nonces:                      newNonceWindow(),
		brutalRates:                 make(map[uint64]uint64),
		brutalConns:                 make(map[uint64]net.Conn),
		brutalConnIDs:               make(map[net.Conn]uint64),
		stopCleaner:                 make(chan struct{}),
	}
}

// defaultServerState backs the legacy low-level API (ListenXHTTP plus the
// package-level Set* functions below). Its reaper is never stopped — the
// historical process-global behaviour — and nothing in the package calls
// stop() on it.
var defaultServerState = newServerState(0)

// SetAllowedTargets installs the target allowlist used by servers created via
// the low-level ListenXHTTP entry point. Server instances carry their own
// allowlist through ServerConfig.AllowedTargets. An empty list allows all.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func SetAllowedTargets(targets []string) { defaultServerState.setAllowedTargets(targets) }

// AllowedTargets returns the allowlist installed with SetAllowedTargets.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func AllowedTargets() []string { return defaultServerState.currentAllowedTargets() }

// SetTrustProxyHeaders toggles proxy-header trust for servers created via the
// low-level ListenXHTTP entry point. Server instances configure this through
// ServerConfig.TrustProxyHeaders.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func SetTrustProxyHeaders(trust bool) { defaultServerState.trustProxy.Store(trust) }

// TrustProxyHeaders reports the proxy-header trust flag of the default state.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func TrustProxyHeaders() bool { return defaultServerState.trustProxy.Load() }

// TargetAllowed reports whether a client-requested forwarding target may be
// dialed under the default state's allowlist, without protocol information.
// A scheme-restricted entry ("tcp://host:port") can therefore never be
// satisfied here; use TargetAllowedOn when the protocol is known.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func TargetAllowed(target string) bool { return defaultServerState.targetAllowed(target, "") }

// TargetAllowedOn is TargetAllowed with the protocol the client asked for, so
// a "tcp://host:port" entry can be honoured.
// Deprecated: configures the shared low-level ListenXHTTP state; use
// ServerConfig.AllowedTargets / ServerConfig.TrustProxyHeaders instead.
func TargetAllowedOn(target, network string) bool {
	return defaultServerState.targetAllowed(target, network)
}

func (st *serverState) setAllowedTargets(targets []string) {
	if len(targets) == 0 {
		st.allowed.Store(nil)
		return
	}
	cloned := append([]string(nil), targets...)
	st.allowed.Store(&cloned)
}

func (st *serverState) currentAllowedTargets() []string {
	targets := st.allowed.Load()
	if targets == nil {
		return nil
	}
	return *targets
}

// targetPattern is one allowed_targets entry: an optional protocol restriction
// plus a host and port, each of which may be empty or "*" to mean "any".
// valid distinguishes a parsed entry from one that could not be parsed at all;
// an empty pattern is "any host, any port", so without the flag a typo would
// have been the widest rule in the list instead of a dead one.
type targetPattern struct {
	valid   bool
	network string
	host    string
	port    string
}

// splitTargetScheme separates a "tcp://" prefix from its authority. An address
// without a scheme returns an empty scheme and the input unchanged.
func splitTargetScheme(s string) (scheme, authority string) {
	if before, after, found := strings.Cut(s, "://"); found && before != "" {
		return strings.ToLower(before), after
	}
	return "", s
}

// splitHostPortAny splits a bare address into host and port. A missing host or
// port stays empty, so ":53", "1.2.3.4:" and a bare "db" all parse; bracketed
// IPv6 is handled. ok is false only for an empty or malformed input.
func splitHostPortAny(addr string) (host, port string, ok bool) {
	if addr == "" {
		return "", "", false
	}
	if strings.HasPrefix(addr, "[") {
		end := strings.Index(addr, "]")
		if end < 0 {
			return "", "", false
		}
		rest := addr[end+1:]
		if rest == "" {
			return addr[1:end], "", true
		}
		if strings.HasPrefix(rest, ":") {
			return addr[1:end], rest[1:], true
		}
		return "", "", false
	}
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", true
	}
	return addr[:i], addr[i+1:], true
}

// targetPatternOf parses an allowed_targets entry. "tcp://1.2.3.4:80" applies
// to TCP only; a bare "1.2.3.4:80" applies to either protocol, which is what
// keeps every existing config behaving exactly as it did. An omitted host or
// port, or "*", means "any". A colon is mandatory: "1.2.3.4:" means any port
// on that host and "db" would be ambiguous between a host and a forgotten port
// number, so an entry without a colon matches nothing rather than looking
// active. Anything unparseable parses to an entry that matches nothing, so a
// typo cannot widen the policy.
func targetPatternOf(entry string) targetPattern {
	p := targetPattern{}
	if scheme, authority := splitTargetScheme(entry); scheme != "" {
		p.network = scheme
		entry = authority
	}
	if entry == "" || entry == "*" {
		return targetPattern{valid: true, network: p.network}
	}
	if !strings.Contains(entry, ":") {
		return targetPattern{}
	}
	host, port, ok := splitHostPortAny(entry)
	if !ok {
		return targetPattern{}
	}
	return targetPattern{valid: true, network: p.network, host: host, port: port}
}

// patternMatches reports whether a resolved target satisfies pattern.
func patternMatches(p targetPattern, network, host, port string) bool {
	if !p.valid {
		return false
	}
	if p.network != "" && p.network != network {
		return false
	}
	if p.host != "" && p.host != "*" && p.host != host {
		return false
	}
	if p.port != "" && p.port != "*" && p.port != port {
		return false
	}
	return true
}

// targetAllowed reports whether a client-requested forwarding target may be
// dialed on network. Entries carry an optional "tcp://" or "udp://" prefix and
// one of three address forms: "host:port" (exact), ":port" (any host on that
// port) or "host:" (any port on that host); "*" is shorthand for both being
// any. A scheme restricts the protocol; an absent scheme matches either, so a
// bare entry keeps matching whatever protocol the client asked for.
func (st *serverState) targetAllowed(target, network string) bool {
	targets := st.currentAllowedTargets()
	if len(targets) == 0 {
		return true
	}
	// A scheme on the target must not be able to dodge the allowlist: resolve
	// it away before comparing.
	_, authority := splitTargetScheme(target)
	host, port, ok := splitHostPortAny(authority)
	if !ok {
		return false
	}
	for _, entry := range targets {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if patternMatches(targetPatternOf(entry), network, host, port) {
			return true
		}
	}
	return false
}

func (st *serverState) getClientIP(r *http.Request) string {
	// Proxy headers are client-controlled and therefore untrusted. Only read
	// them when the operator has explicitly opted in via trust_proxy_headers
	// (meaning a trusted CDN/proxy is known to strip them on ingress).
	if st.trustProxy.Load() {
		if cfIP := r.Header.Get("CF-Connecting-IP"); cfIP != "" {
			return cfIP
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			return xri
		}
	}
	return r.RemoteAddr
}

func (st *serverState) getSession(id string) (*meekVirtualConn, bool) {
	st.sessionsMu.RLock()
	defer st.sessionsMu.RUnlock()
	v, ok := st.sessions[id]
	return v, ok
}

// addSession registers a new session unless the registry is full.
func (st *serverState) addSession(id string, v *meekVirtualConn) bool {
	st.sessionsMu.Lock()
	defer st.sessionsMu.Unlock()
	if len(st.sessions) >= st.maxSessions {
		return false
	}
	st.sessions[id] = v
	return true
}

// ipOnly strips the port from a client address ("1.2.3.4:5678" → "1.2.3.4",
// "[::1]:443" → "::1"); a bare IP passes through. Unparseable values become
// "" so they collapse into one shared bucket rather than fragmenting the
// per-IP accounting.
func ipOnly(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	if addr != "" && !strings.Contains(addr, ":") {
		return addr
	}
	return ""
}

// removeSessionLocked unregisters a session and decrements its per-IP tally.
// Callers must hold sessionsMu and must have looked the session up first.
func (st *serverState) removeSessionLocked(id string) {
	v := st.sessions[id]
	delete(st.sessions, id)
	if v != nil && v.remote != nil && st.perIP != nil {
		if ip := ipOnly(v.remote.String()); ip != "" {
			if st.perIP[ip] <= 1 {
				delete(st.perIP, ip)
			} else {
				st.perIP[ip]--
			}
		}
	}
}

func (st *serverState) removeSession(id string) {
	st.sessionsMu.Lock()
	st.removeSessionLocked(id)
	st.sessionsMu.Unlock()
}

// SessionIDs lists the session IDs currently registered.
func (st *serverState) SessionIDs() []string {
	st.sessionsMu.RLock()
	defer st.sessionsMu.RUnlock()
	ids := make([]string, 0, len(st.sessions))
	for id := range st.sessions {
		ids = append(ids, id)
	}
	return ids
}

// Kick closes the named session and removes it from the registry. It reports
// whether the session existed. In-flight polls for the session fail on their
// next round; the client re-establishes if it is still alive.
func (st *serverState) Kick(id string) bool {
	st.sessionsMu.Lock()
	v, ok := st.sessions[id]
	if ok {
		st.removeSessionLocked(id)
	}
	st.sessionsMu.Unlock()
	if ok {
		st.stats.sessionsKicked.Add(1)
		// Mark the kick so a streaming downlink ends its response WITHOUT the
		// close marker: marker means "session over, stop reconnecting", while
		// a kicked client must transparently re-establish (poll parity).
		v.kicked.Store(true)
		st.lg().Debug("👢 [Server] session kicked by administrator", zap.String("session", id))
		v.Close()
	}
	return ok
}

// KickAll closes and removes every registered session. Returns the number of
// sessions kicked.
func (st *serverState) KickAll() int {
	st.sessionsMu.Lock()
	victims := make([]*meekVirtualConn, 0, len(st.sessions))
	// Cancel v6 request contexts before detaching their registry entries so
	// parked Poll handlers can unwind without holding up server shutdown.
	for _, active := range st.activeV6Sessions {
		active.beginClosing()
	}
	for id, v := range st.sessions {
		victims = append(victims, v)
		st.removeSessionLocked(id)
	}
	st.sessionsMu.Unlock()
	for _, v := range victims {
		v.kicked.Store(true)
		v.Close()
	}
	if len(victims) > 0 {
		st.stats.sessionsKicked.Add(uint64(len(victims)))
		st.lg().Debug("👢 [Server] all sessions kicked by administrator", zap.Int("count", len(victims)))
	}
	return len(victims)
}

// startSessionCleaner launches the idle-session reaper for this state. The
// reaper is idempotent per state and runs detached from any listener
// context: binding it to one meant that the first server to shut down (a
// test, a graceful restart) killed the only reaper for the lifetime of the
// process, after which stale sessions accumulated forever.
func (st *serverState) startSessionCleaner() {
	st.cleanerOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(cleanerInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					st.sweepIdleSessions()
				case <-st.stopCleaner:
					return
				}
			}
		}()
	})
}

func (st *serverState) sweepIdleSessions() {
	wallNow := time.Now()
	now := wallNow.Unix()

	// Collect first, then act without holding sessionsMu. Closing a session
	// takes its own locks (readCond/writeBuf) and wakes parked goroutines;
	// doing that under the session-table lock stalls every concurrent
	// register/lookup/remove for the whole sweep, which on a busy server with
	// a batch of expired sessions shows up as a periodic latency spike.
	st.sessionsMu.Lock()
	var victims []*meekVirtualConn
	for id, v := range st.sessions {
		// A v6 bridge is owned by its active v6 session and is reaped with
		// that session below, under the v6 lifetime lock.
		if _, isV6 := st.activeV6Sessions[id]; isV6 {
			continue
		}
		if now-v.lastActive.Load() > int64(sessionIdleTimeout.Seconds()) {
			st.lg().Debug("🧹 [Cleaner] found an idle session, reclaiming resources", zap.String("session", id))
			st.removeSessionLocked(id)
			victims = append(victims, v)
		}
	}

	// Snapshot v6 candidates while holding the registry lock, but do not
	// acquire an active-session lock here: Close takes active.mu before
	// sessionsMu, so reversing that order would deadlock.
	type v6ReapCandidate struct {
		id     string
		active *activeV6Session
	}
	var v6Candidates []v6ReapCandidate
	for id, active := range st.activeV6Sessions {
		if now-active.lastActive.Load() > int64(sessionIdleTimeout.Seconds()) {
			v6Candidates = append(v6Candidates, v6ReapCandidate{id: id, active: active})
		}
	}
	st.expirePendingV6SessionsLocked(wallNow)
	st.sessionsMu.Unlock()

	// Retire v6 sessions using the same active.mu -> sessionsMu lock order as
	// authenticated Close. Remove the associated bridge from the legacy
	// registry atomically with the v6 registry entry, then close it outside
	// both locks so blocked readers and long-polls are released safely.
	for _, candidate := range v6Candidates {
		active := candidate.active
		if !active.beginRetireIfIdle(now, int64(sessionIdleTimeout.Seconds())) {
			continue
		}
		active.mu.Lock()
		st.sessionsMu.Lock()
		if st.activeV6Sessions[candidate.id] != active {
			st.sessionsMu.Unlock()
			active.mu.Unlock()
			continue
		}
		delete(st.activeV6Sessions, candidate.id)
		active.closed = true
		vConn := active.vConn
		active.vConn = nil
		if vConn != nil {
			st.removeSessionLocked(candidate.id)
		}
		st.sessionsMu.Unlock()
		active.mu.Unlock()
		st.events.emit(SessionClosed{SessionID: candidate.id, Reason: "reaped"})
		st.stats.sessionsReaped.Add(1)
		if vConn != nil {
			_ = vConn.Close()
		}
	}

	for _, v := range victims {
		st.events.emit(SessionClosed{SessionID: v.sessionID, Reason: "reaped"})
		st.stats.sessionsReaped.Add(1)
		v.Close()
	}
}

// stop halts the reaper and force-closes every session still registered. It
// is safe to call concurrently and repeatedly. The package default state
// never has stop() called on it, preserving the historical immortal-reaper
// behaviour for ListenXHTTP users.
func (st *serverState) stop() {
	st.stopOnce.Do(func() {
		close(st.stopCleaner)
		// Stop the session-event dispatcher: without this a server that
		// registered a handler leaks its goroutine (blocked on range h.ch)
		// for the rest of the process lifetime.
		st.events.close()
		st.sweepAllSessions()
	})
}

func (st *serverState) sweepAllSessions() {
	// Same shape as sweepIdleSessions: detach under the lock, close outside
	// it, so shutting down a server with thousands of sessions cannot hold
	// the session-table lock across every Close().
	st.sessionsMu.Lock()
	victims := make([]*meekVirtualConn, 0, len(st.sessions))
	for id, v := range st.sessions {
		st.removeSessionLocked(id)
		victims = append(victims, v)
	}
	clear(st.pendingV6Sessions)
	clear(st.activeV6Sessions)
	st.sessionsMu.Unlock()

	for _, v := range victims {
		v.Close()
	}
}

// groupRate returns the rate in force for a connection group, falling back to
// the configured static rate. The table wins: it holds a value negotiated by
// the bandwidth exchange, which is newer than anything in the config file.
func (st *serverState) groupRate(groupID uint64, configured uint64) uint64 {
	st.brutalMu.Lock()
	defer st.brutalMu.Unlock()
	if v, ok := st.brutalRates[groupID]; ok {
		return v
	}
	return configured
}

// noteGroupConn remembers the newest member of a connection group so a later
// rate change can be pushed to an existing connection. Only the newest one
// matters: applying the parameters to any member updates the whole group in
// the kernel.
func (st *serverState) noteGroupConn(groupID uint64, c net.Conn) {
	st.brutalMu.Lock()
	defer st.brutalMu.Unlock()
	st.brutalConns[groupID] = c
	st.brutalConnIDs[c] = groupID
}

// forgetBrutalConn drops the group's memory of a connection that has closed,
// if it was still the remembered member. brutalRates is deliberately kept:
// it carries a negotiated rate across the gap while the group is empty, and
// a uint64 per group is not worth a re-negotiation.
func (st *serverState) forgetBrutalConn(c net.Conn) {
	st.brutalMu.Lock()
	defer st.brutalMu.Unlock()
	gid, ok := st.brutalConnIDs[c]
	if !ok {
		return
	}
	delete(st.brutalConnIDs, c)
	if cur, ok := st.brutalConns[gid]; ok && cur == c {
		delete(st.brutalConns, gid)
	}
}

// setGroupRate records the rate in force for a group and pushes it to the
// newest member of that group, which updates the whole group. A group with no
// remembered member — empty because its connections closed — only gets the
// value from the table on its next accept.
func (st *serverState) setGroupRate(groupID uint64, rate uint64) {
	if rate == 0 {
		return
	}
	st.brutalMu.Lock()
	st.brutalRates[groupID] = rate
	conn, ok := st.brutalConns[groupID]
	st.brutalMu.Unlock()
	if !ok {
		return
	}
	applyBrutal(brutalParams{rate: rate, cwndGain: st.brutalCfg.CwndGain, groupID: groupID}, conn, st.brutalWarns, st.lg())
}

// newBrutalServerApplier returns the hook that wraps the TCP listener, or nil
// when this server does not configure brutal. Each accepted connection gets
// the rate in force for its group, so a group that survived across members
// keeps the value the bandwidth exchange negotiated.
//
// The group id is keyed off the real TCP peer address. TrustProxyHeaders is
// deliberately not honoured here: the kernel names a group by the connection,
// so a spoofable proxy header would let a client choose its own group and
// therefore its own aggregate ceiling.
func (st *serverState) newBrutalServerApplier() func(net.Conn) {
	if !st.brutalCfg.Enabled || !brutalAvailable() {
		return nil
	}
	if st.brutalWarns == nil {
		st.brutalWarns = newWarnGate()
	}
	cfg := st.brutalCfg
	return func(c net.Conn) {
		groupID := cfg.GroupID
		if cfg.GroupFromRemote {
			groupID = groupIDFromRemote(c.RemoteAddr().String())
		}
		st.noteGroupConn(groupID, c)
		applyBrutal(brutalParams{
			rate:     st.groupRate(groupID, cfg.Rate),
			cwndGain: cfg.CwndGain,
			groupID:  groupID,
		}, c, st.brutalWarns, st.lg())
	}
}
