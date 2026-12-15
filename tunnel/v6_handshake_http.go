package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	v6KeyConfirmPayload        = "xhttptunnel/v6/key-confirm"
	v6ConfirmMaxRecordBytes    = v6RecordHeaderSize + v6RecordTagSize + len(v6KeyConfirmPayload)
	v6HandshakePendingTTL      = 10 * time.Second
	v6HandshakeRateWindow      = time.Second
	v6HandshakeRateLimit       = 64
	v6HandshakeRateMapLimit    = 4096
	v6HandshakeMaxConcurrent   = 32
	v6HandshakePendingPerIPCap = 4
)

type pendingV6Session struct {
	recordLayer *v6RecordLayer
	target      string
	network     string
	remoteIP    string
	config      negotiatedSessionConfig
	expiresAt   time.Time
}

type activeV6Session struct {
	recordLayer *v6RecordLayer
	target      string
	network     string
	remoteIP    string
	config      negotiatedSessionConfig
	lastActive  atomic.Int64

	// mu protects the active-session lifetime against concurrent Poll/Close.
	mu     sync.RWMutex
	closed bool

	// activityMu serializes activity refreshes with idle retirement claims.
	activityMu sync.Mutex
	retiring   bool

	// lifetimeCtx is cancelled as soon as Close or idle retirement claims the session.
	// Poll handlers derive their request work from it so a parked long-poll can
	// release mu before Close waits for exclusive ownership.
	lifetimeCtx    context.Context
	cancelLifetime context.CancelFunc

	// bridgeMu serializes the one-time admission of the v6 session into the
	// existing target bridge. pollSlots bounds concurrent long-poll handlers.
	bridgeMu  sync.Mutex
	streamMu  sync.Mutex
	stream    *v6StreamCoordinator
	vConn     *meekVirtualConn
	pollSlots chan struct{}
	// maxPollInFlight records the observed peak of admitted Poll handlers.
	// It is useful for internal diagnostics and benchmark verification.
	maxPollInFlight atomic.Int32
	pollStageCounts [6]atomic.Int32 // body, crypto, bridge, long-poll, response-build, response-write
	// pollHTTPObserver is nil in production and enabled only by Poll benchmarks.
	pollHTTPObserver func(requestID, stage string, requestBytes, responseBytes int64, elapsed time.Duration, err error, proto, remoteAddr string)
}

type v6HandshakeRateBucket struct {
	start time.Time
	count int
}

type v6HandshakeLimiter struct {
	mu      sync.Mutex
	active  chan struct{}
	buckets map[string]v6HandshakeRateBucket
}

func newV6HandshakeLimiter() *v6HandshakeLimiter {
	return &v6HandshakeLimiter{
		active:  make(chan struct{}, v6HandshakeMaxConcurrent),
		buckets: make(map[string]v6HandshakeRateBucket),
	}
}

// acquire applies a per-source fixed-window rate limit and a global concurrent
// Noise-work limit before parsing attacker-controlled handshake bytes.
func (l *v6HandshakeLimiter) acquire(source string, now time.Time) bool {
	if l == nil {
		return false
	}
	if source == "" {
		source = "unknown"
	}
	l.mu.Lock()
	bucket, ok := l.buckets[source]
	if !ok {
		if len(l.buckets) >= v6HandshakeRateMapLimit {
			for key, candidate := range l.buckets {
				if now.Sub(candidate.start) >= time.Minute {
					delete(l.buckets, key)
				}
			}
		}
		if len(l.buckets) >= v6HandshakeRateMapLimit {
			l.mu.Unlock()
			return false
		}
		bucket = v6HandshakeRateBucket{start: now}
	} else if now.Sub(bucket.start) >= v6HandshakeRateWindow {
		bucket = v6HandshakeRateBucket{start: now}
	}
	if bucket.count >= v6HandshakeRateLimit {
		l.mu.Unlock()
		return false
	}
	bucket.count++
	l.buckets[source] = bucket
	l.mu.Unlock()

	select {
	case l.active <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *v6HandshakeLimiter) release() {
	<-l.active
}

func v6HandshakeEndpointPath(basePath string) string {
	return strings.TrimRight(basePath, "/") + "/.well-known/v6/handshake"
}

func v6ConfirmEndpointPath(basePath string) string {
	return strings.TrimRight(basePath, "/") + "/.well-known/v6/confirm"
}

func v6CloseEndpointPath(basePath string) string {
	return strings.TrimRight(basePath, "/") + "/.well-known/v6/close"
}

func decodeV6SessionID(value string) ([16]byte, error) {
	var sessionID [16]byte
	if len(value) != 32 || strings.ToLower(value) != value {
		return sessionID, errV6HandshakePayload
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(sessionID) {
		return sessionID, errV6HandshakePayload
	}
	copy(sessionID[:], decoded)
	if sessionID == ([16]byte{}) || hex.EncodeToString(sessionID[:]) != value {
		return [16]byte{}, errV6HandshakePayload
	}
	return sessionID, nil
}

// requestContext ties in-flight Poll work to both the HTTP request and the
// authenticated session lifetime. The AfterFunc callback is stopped when the
// handler exits; it does not leave a goroutine behind for idle sessions.
func (active *activeV6Session) streamCoordinator() *v6StreamCoordinator {
	if active == nil {
		return nil
	}
	active.streamMu.Lock()
	defer active.streamMu.Unlock()
	if active.stream == nil {
		active.stream = newV6StreamCoordinator(active.lifetimeCtx)
	}
	return active.stream
}

func (active *activeV6Session) requestContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	if active == nil || active.lifetimeCtx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(active.lifetimeCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// touch refreshes the idle deadline unless retirement has already claimed
// the session. Poll admission calls it before releasing active.mu, so a reaper
// cannot mistake an in-flight request for an idle session.
func (active *activeV6Session) touch() bool {
	if active == nil {
		return false
	}
	active.activityMu.Lock()
	defer active.activityMu.Unlock()
	if active.retiring {
		return false
	}
	active.lastActive.Store(time.Now().Unix())
	return true
}

// beginClosing claims the terminal transition exactly once and cancels all
// request contexts before the caller waits for active.mu.
func (active *activeV6Session) beginClosing() bool {
	if active == nil {
		return false
	}
	active.activityMu.Lock()
	defer active.activityMu.Unlock()
	if active.retiring {
		return false
	}
	active.retiring = true
	if active.cancelLifetime != nil {
		active.cancelLifetime()
	}
	return true
}

// beginRetireIfIdle atomically checks activity and claims retirement. Once it
// succeeds, touch can no longer move the deadline and parked Polls are woken.
func (active *activeV6Session) beginRetireIfIdle(now, idleSeconds int64) bool {
	if active == nil {
		return false
	}
	active.activityMu.Lock()
	defer active.activityMu.Unlock()
	if active.retiring || now-active.lastActive.Load() <= idleSeconds {
		return false
	}
	active.retiring = true
	if active.cancelLifetime != nil {
		active.cancelLifetime()
	}
	return true
}

func (st *serverState) expirePendingV6SessionsLocked(now time.Time) {
	for id, pending := range st.pendingV6Sessions {
		if !pending.expiresAt.After(now) {
			delete(st.pendingV6Sessions, id)
		}
	}
}

// countLogicalV6SessionsLocked counts each legacy session, confirmed v6
// session, and pending v6 reservation exactly once. A confirmed v6 session
// may also have a bridge entry in st.sessions; that is not a second session.
// The caller must hold st.sessionsMu.
func (st *serverState) countLogicalV6SessionsLocked(remoteIP string) int {
	count := 0
	for _, session := range st.sessions {
		if session == nil {
			continue
		}
		if remoteIP != "" && (session.remote == nil ||
			ipOnly(session.remote.String()) != remoteIP) {
			continue
		}
		count++
	}
	for id, active := range st.activeV6Sessions {
		if active == nil {
			continue
		}
		if _, hasBridge := st.sessions[id]; hasBridge {
			continue
		}
		if remoteIP != "" && active.remoteIP != remoteIP {
			continue
		}
		count++
	}
	for _, pending := range st.pendingV6Sessions {
		if remoteIP == "" || pending.remoteIP == remoteIP {
			count++
		}
	}
	return count
}

func (st *serverState) rememberPendingV6Session(sessionID string, pending pendingV6Session) bool {
	st.sessionsMu.Lock()
	defer st.sessionsMu.Unlock()
	if st.sessions[sessionID] != nil {
		return false
	}
	now := time.Now()
	st.expirePendingV6SessionsLocked(now)
	if _, exists := st.pendingV6Sessions[sessionID]; exists {
		return false
	}
	// Pending handshakes reserve a real session slot. Registry bridge entries
	// for confirmed v6 sessions are deduplicated by countLogicalV6SessionsLocked.
	limit := st.maxSessions
	if limit < 1 {
		limit = 1
	}
	if st.countLogicalV6SessionsLocked("") >= limit {
		return false
	}
	if pending.remoteIP != "" {
		// MaxSessionsPerIP is an operator policy for all logical sessions.
		// A zero value disables that policy, as documented by ServerConfig.
		if st.maxPerIP > 0 && st.countLogicalV6SessionsLocked(pending.remoteIP) >= st.maxPerIP {
			return false
		}
		// Independently bound unauthenticated-in-progress Noise handshakes.
		// This cap applies only to pending reservations; confirmed sessions
		// are governed by MaxSessionsPerIP and the global MaxSessions limit.
		pendingCount := 0
		for _, existing := range st.pendingV6Sessions {
			if existing.remoteIP == pending.remoteIP {
				pendingCount++
			}
		}
		if pendingCount >= v6HandshakePendingPerIPCap {
			return false
		}
	}
	pending.expiresAt = now.Add(v6HandshakePendingTTL)
	st.pendingV6Sessions[sessionID] = pending
	return true
}

func (st *serverState) handleV6HandshakeHTTP(w http.ResponseWriter, r *http.Request, endpointPath, token string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > v6NoiseMaxMessage || r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	sessionID, err := st.v6RouteSessionIDFromRequest(r, endpointPath, token)
	if err != nil {
		st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	source := ipOnly(st.getClientIP(r))
	if st.v6HandshakeLimiter == nil || !st.v6HandshakeLimiter.acquire(source, time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer st.v6HandshakeLimiter.release()

	body, err := readV6HTTPBody(r.Body, r.ContentLength, v6NoiseMaxMessage)
	if err != nil || len(body) < 48 || len(body) > v6NoiseMaxMessage {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	keys, err := st.v6RoutePSKs(token)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{SessionID: sessionID, Path: endpointPath})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	handshakeState, clientPayloadBytes, err := readV6NoiseHandshakeMessageWithPSKSet(keys, prologue, body)
	if err != nil {
		st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	clientPayload, err := unmarshalV6ClientHandshakePayload(clientPayloadBytes)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !st.targetAllowed(clientPayload.Target, clientPayload.Network) {
		st.events.emit(TargetDenied{Target: clientPayload.Target, Network: clientPayload.Network, Remote: r.RemoteAddr})
		w.WriteHeader(http.StatusForbidden)
		return
	}

	serverOffer := st.serverSessionOffer()
	serverOffer.ProtocolVersion = 6
	serverOffer.EncryptRequestMetadata = true
	negotiated, err := negotiateV6SessionConfig(clientPayload.Offer, serverOffer)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	negotiatedOffer := configAsOffer(negotiated)
	negotiatedOffer.ProtocolVersion = 6
	answerBytes, err := marshalV6ServerHandshakePayload(v6ServerHandshakePayload{
		Network:     clientPayload.Network,
		Target:      clientPayload.Target,
		ServerOffer: serverOffer,
		Negotiated:  negotiatedOffer,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	message2, transportStates, err := writeV6NoiseHandshakeMessage(handshakeState, answerBytes, false)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	recordLayer, err := newV6RecordLayer(
		transportStates.Send, transportStates.Receive, sessionID,
		v6DirectionServerToClient, v6DirectionClientToServer,
	)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	pending := pendingV6Session{
		recordLayer: recordLayer,
		target:      clientPayload.Target,
		network:     clientPayload.Network,
		remoteIP:    ipOnly(source),
		config:      negotiated,
	}
	if !st.rememberPendingV6Session(hex.EncodeToString(sessionID[:]), pending) {
		st.stats.sessionsReject.Add(1)
		st.events.emit(SessionLimitRejected{SessionID: hex.EncodeToString(sessionID[:]), Remote: r.RemoteAddr})
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(message2)
}

// handleV6ConfirmHTTP accepts exactly one authenticated client key-confirmation
// record. Only after its AEAD tag, record type, and fixed confirmation payload
// validate does the server promote the pending context into the active v6 map.
func (st *serverState) handleV6ConfirmHTTP(w http.ResponseWriter, r *http.Request, endpointPath, token string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > int64(v6ConfirmMaxRecordBytes) || r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	sessionID, err := st.v6RouteSessionIDFromRequest(r, endpointPath, token)
	if err != nil {
		st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(sessionID[:])
	source := ipOnly(st.getClientIP(r))
	if st.v6HandshakeLimiter == nil || !st.v6HandshakeLimiter.acquire(source, time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer st.v6HandshakeLimiter.release()

	body, err := readV6HTTPBody(r.Body, r.ContentLength, v6ConfirmMaxRecordBytes)
	if err != nil || len(body) != v6ConfirmMaxRecordBytes {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	now := time.Now()
	st.sessionsMu.RLock()
	pending, ok := st.pendingV6Sessions[id]
	st.sessionsMu.RUnlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !pending.expiresAt.After(now) {
		st.sessionsMu.Lock()
		delete(st.pendingV6Sessions, id)
		st.sessionsMu.Unlock()
		w.WriteHeader(http.StatusGone)
		return
	}
	recordType, payload, err := pending.recordLayer.Open(body)
	if err != nil {
		st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if recordType != v6RecordTypeKeyConfirm || !bytes.Equal(payload, []byte(v6KeyConfirmPayload)) {
		st.sessionsMu.Lock()
		if current, exists := st.pendingV6Sessions[id]; exists && current.recordLayer == pending.recordLayer {
			delete(st.pendingV6Sessions, id)
		}
		st.sessionsMu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	st.sessionsMu.Lock()
	current, exists := st.pendingV6Sessions[id]
	if !exists || current.recordLayer != pending.recordLayer || !current.expiresAt.After(time.Now()) {
		st.sessionsMu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	if _, exists := st.activeV6Sessions[id]; exists {
		st.sessionsMu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	delete(st.pendingV6Sessions, id)
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	active := &activeV6Session{
		recordLayer:    pending.recordLayer,
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
		target:         pending.target,
		network:        pending.network,
		remoteIP:       pending.remoteIP,
		config:         pending.config,
		pollSlots:      make(chan struct{}, pollConcurrencyLimit(pending.config.MaxPollWorkers)),
	}
	active.lastActive.Store(now.Unix())
	st.activeV6Sessions[id] = active
	st.sessionsMu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

const v6CloseRecordBytes = v6RecordHeaderSize + v6RecordTagSize

// handleV6CloseHTTP removes an active v6 session only after authenticating
// its next client-to-server AEAD record as an empty Close record.
func (st *serverState) handleV6CloseHTTP(w http.ResponseWriter, r *http.Request, endpointPath, token string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > v6CloseRecordBytes || r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	sessionID, err := st.v6RouteSessionIDFromRequest(r, endpointPath, token)
	if err != nil {
		st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(sessionID[:])
	source := ipOnly(st.getClientIP(r))
	if st.v6HandshakeLimiter == nil || !st.v6HandshakeLimiter.acquire(source, time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer st.v6HandshakeLimiter.release()

	body, err := readV6HTTPBody(r.Body, r.ContentLength, v6CloseRecordBytes)
	if err != nil || len(body) != v6CloseRecordBytes {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	st.sessionsMu.RLock()
	active := st.activeV6Sessions[id]
	st.sessionsMu.RUnlock()
	if active == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	recordType, payload, err := active.recordLayer.Open(body)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if recordType != v6RecordTypeClose || len(payload) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Claim the terminal transition and wake parked Poll handlers before
	// waiting for active.mu. This also serializes Close against idle reaping.
	if !active.beginClosing() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	active.mu.Lock()
	if active.closed {
		active.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	st.sessionsMu.Lock()
	if st.activeV6Sessions[id] != active {
		st.sessionsMu.Unlock()
		active.mu.Unlock()
		w.WriteHeader(http.StatusConflict)
		return
	}
	delete(st.activeV6Sessions, id)
	active.closed = true
	st.sessionsMu.Unlock()

	vConn := active.vConn
	active.vConn = nil
	active.mu.Unlock()
	if vConn != nil {
		st.removeSession(id)
		_ = vConn.Close()
	}
	w.WriteHeader(http.StatusNoContent)
}
