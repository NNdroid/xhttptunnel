package tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// sessionConfigOffer is the bounded set of transport capabilities exchanged
// during session setup. Values are normalized before they are serialized;
// zero values are not valid on the wire.
type sessionConfigOffer struct {
	ProtocolVersion int
	ChunkSizeBytes  int
	WindowSizeBytes int64
	MaxPollWorkers  int
	LongPollTimeout time.Duration
	Modes           []string
	PadBody         bool
	// EncryptRequestMetadata requires every v6 protocol control field to be
	// carried inside an authenticated AEAD record, never as cleartext HTTP metadata.
	EncryptRequestMetadata bool
}

// negotiatedSessionConfig is immutable for the lifetime of one session.
// Both peers derive the same values from the two authenticated offers.
type negotiatedSessionConfig struct {
	ProtocolVersion        int
	ChunkSizeBytes         int
	WindowSizeBytes        int64
	MaxPollWorkers         int
	LongPollTimeout        time.Duration
	Mode                   string
	PadBody                bool
	EncryptRequestMetadata bool
}

func normalizeSessionOffer(o sessionConfigOffer) sessionConfigOffer {
	if o.ChunkSizeBytes == 0 {
		o.ChunkSizeBytes = int(currentMaxSendBufSize())
	}
	if o.WindowSizeBytes == 0 {
		o.WindowSizeBytes = 8 << 20
	}
	if o.MaxPollWorkers == 0 {
		o.MaxPollWorkers = maxPumpWorkers
	}
	if o.LongPollTimeout == 0 {
		o.LongPollTimeout = longPollTimeout
	}
	return o
}

func validateSessionOffer(o sessionConfigOffer) error {
	if o.ProtocolVersion == 6 && !o.EncryptRequestMetadata {
		return fmt.Errorf("v6 requires encrypted request metadata")
	}
	if o.ProtocolVersion != offeredProtoVersion {
		return fmt.Errorf("unsupported session protocol version %d (want %d)", o.ProtocolVersion, offeredProtoVersion)
	}
	if o.ChunkSizeBytes < 16*1000 || o.ChunkSizeBytes > 900*1000 {
		return fmt.Errorf("chunk size must be between 16000 and 900000 bytes")
	}
	if o.WindowSizeBytes < 1<<20 || o.WindowSizeBytes > 64<<20 {
		return fmt.Errorf("window size must be between 1 and 64 MiB")
	}
	if o.MaxPollWorkers < 1 || o.MaxPollWorkers > maxPollWorkersLimit {
		return fmt.Errorf("concurrent Poll requests must be between 1 and %d", maxPollWorkersLimit)
	}
	if o.LongPollTimeout < time.Second || o.LongPollTimeout > 60*time.Second || o.LongPollTimeout%time.Millisecond != 0 {
		return fmt.Errorf("long-poll timeout must be between 1s and 60s in whole milliseconds")
	}
	if len(o.Modes) == 0 {
		return fmt.Errorf("at least one transport mode is required")
	}
	seenModes := make(map[string]struct{}, len(o.Modes))
	for _, mode := range o.Modes {
		if mode != "stream" && mode != "poll" {
			return fmt.Errorf("unsupported transport mode %q", mode)
		}
		if _, exists := seenModes[mode]; exists {
			return fmt.Errorf("duplicate transport mode %q", mode)
		}
		seenModes[mode] = struct{}{}
	}
	return nil
}

// negotiateSessionConfig calculates the common session parameters. Chunk,
// window and worker ceilings are bounded by the smaller offer. The server's
// long-poll timeout is authoritative because it controls how long the origin
// actually parks a request. Mode follows the client's preference order, and
// transport-level padding is enabled only when both sides support it.
func negotiateSessionConfig(client, server sessionConfigOffer) (negotiatedSessionConfig, error) {
	client = normalizeSessionOffer(client)
	server = normalizeSessionOffer(server)
	if err := validateSessionOffer(client); err != nil {
		return negotiatedSessionConfig{}, fmt.Errorf("invalid client offer: %w", err)
	}
	if err := validateSessionOffer(server); err != nil {
		return negotiatedSessionConfig{}, fmt.Errorf("invalid server offer: %w", err)
	}
	if client.ProtocolVersion != server.ProtocolVersion {
		return negotiatedSessionConfig{}, fmt.Errorf("protocol version mismatch: client=%d server=%d", client.ProtocolVersion, server.ProtocolVersion)
	}

	mode := ""
	for _, preferred := range client.Modes {
		for _, supported := range server.Modes {
			if preferred == supported {
				mode = preferred
				break
			}
		}
		if mode != "" {
			break
		}
	}
	if mode == "" {
		return negotiatedSessionConfig{}, fmt.Errorf("client and server have no common transport mode")
	}

	minInt := func(a, b int) int {
		if a < b {
			return a
		}
		return b
	}
	minInt64 := func(a, b int64) int64 {
		if a < b {
			return a
		}
		return b
	}
	return negotiatedSessionConfig{
		ProtocolVersion:        client.ProtocolVersion,
		ChunkSizeBytes:         minInt(client.ChunkSizeBytes, server.ChunkSizeBytes),
		WindowSizeBytes:        minInt64(client.WindowSizeBytes, server.WindowSizeBytes),
		MaxPollWorkers:         minInt(client.MaxPollWorkers, server.MaxPollWorkers),
		LongPollTimeout:        server.LongPollTimeout,
		Mode:                   mode,
		PadBody:                client.PadBody && server.PadBody,
		EncryptRequestMetadata: client.EncryptRequestMetadata && server.EncryptRequestMetadata,
	}, nil
}

const (
	// sessionConfigPendingTTL bounds how long a completed pre-session exchange
	// may reserve state while the client starts its first data request.
	sessionConfigPendingTTL = 2 * time.Minute
)

type pendingSessionConfig struct {
	config    negotiatedSessionConfig
	expiresAt time.Time
	confirmed bool
}

// serverSessionOffer returns the capabilities this server can actually honor.
// Chunk size, window, worker and timeout limits come from this server
// instance's effective transport settings.
func (st *serverState) serverSessionOffer() sessionConfigOffer {
	window := st.windowSize
	if window == 0 {
		window = defaultWindowBytes
	}
	workers := st.maxV6PollRequestsPerSession
	if workers == 0 {
		workers = maxPumpWorkers
	}
	timeout := st.longPollTimeout
	if timeout <= 0 {
		timeout = longPollTimeout
	}
	// The wire offer intentionally rejects sub-second waits. ServerConfig
	// historically permits them, so negotiated sessions round that setting up
	// to the protocol minimum and use the same value for both the response hint
	// and the actual server-side wait.
	if timeout < time.Second {
		timeout = time.Second
	}
	if remainder := timeout % time.Millisecond; remainder != 0 {
		timeout += time.Millisecond - remainder
	}
	chunk := st.maxChunkSizeBytes
	if chunk <= 0 {
		chunk = currentMaxSendBufSize()
	}
	return sessionConfigOffer{
		ProtocolVersion:        offeredProtoVersion,
		ChunkSizeBytes:         chunk,
		WindowSizeBytes:        int64(window),
		MaxPollWorkers:         workers,
		LongPollTimeout:        timeout,
		Modes:                  []string{"stream", "poll"},
		PadBody:                true,
		EncryptRequestMetadata: offeredProtoVersion == 6,
	}
}

// rememberPendingSessionConfig publishes a negotiated result before the first
// data request. The map is protected by sessionsMu, expires stale entries and
// is bounded relative to the configured active-session limit.
func (st *serverState) rememberPendingSessionConfig(sessionID string, config negotiatedSessionConfig) bool {
	st.sessionsMu.Lock()
	defer st.sessionsMu.Unlock()
	if current := st.sessions[sessionID]; current != nil {
		return current.hasSessionConfig && current.sessionConfig == config
	}
	now := time.Now()
	for id, pending := range st.pendingSessionConfigs {
		if !pending.expiresAt.After(now) {
			delete(st.pendingSessionConfigs, id)
		}
	}
	if existing, ok := st.pendingSessionConfigs[sessionID]; ok {
		return existing.expiresAt.After(now) && existing.config == config
	}
	limit := st.maxSessions * 2
	if limit < 1 {
		limit = 1
	}
	if len(st.pendingSessionConfigs) >= limit {
		return false
	}
	st.pendingSessionConfigs[sessionID] = pendingSessionConfig{
		config: config, expiresAt: now.Add(sessionConfigPendingTTL),
	}
	return true
}

// pendingSessionConfigLocked peeks at the one-shot result while the caller
// holds sessionsMu. It is consumed only after admission succeeds, so a full
// buffer budget cannot silently downgrade a retry to legacy defaults.
func (st *serverState) pendingSessionConfigLocked(sessionID string) (negotiatedSessionConfig, bool) {
	pending, ok := st.pendingSessionConfigs[sessionID]
	if !ok {
		return negotiatedSessionConfig{}, false
	}
	if !pending.expiresAt.After(time.Now()) {
		delete(st.pendingSessionConfigs, sessionID)
		return negotiatedSessionConfig{}, false
	}
	if !pending.confirmed {
		return negotiatedSessionConfig{}, false
	}
	return pending.config, true
}

func (st *serverState) consumePendingSessionConfigLocked(sessionID string) {
	delete(st.pendingSessionConfigs, sessionID)
}

func (c *meekVirtualConn) sessionChunkSize() int {
	if c.hasSessionConfig && c.sessionConfig.ChunkSizeBytes > 0 {
		return c.sessionConfig.ChunkSizeBytes
	}
	return currentMaxSendBufSize()
}

func (c *meekVirtualConn) sessionPollTimeout(fallback time.Duration) time.Duration {
	if c.hasSessionConfig && c.sessionConfig.LongPollTimeout > 0 {
		return c.sessionConfig.LongPollTimeout
	}
	return fallback
}

func (c *meekVirtualConn) sessionPollWorkers(fallback int) int {
	if c.hasSessionConfig && c.sessionConfig.MaxPollWorkers > 0 {
		return c.sessionConfig.MaxPollWorkers
	}
	return fallback
}

const sessionConfigNegotiationTimeout = 5 * time.Second

func sessionPadCapability(cfg *DialConfig) string {
	if cfg == nil || cfg.sessionConfig == nil || cfg.sessionConfig.PadBody {
		return CapPadBody
	}
	return ""
}

func configAsOffer(c negotiatedSessionConfig) sessionConfigOffer {
	return sessionConfigOffer{
		ProtocolVersion:        c.ProtocolVersion,
		ChunkSizeBytes:         c.ChunkSizeBytes,
		WindowSizeBytes:        c.WindowSizeBytes,
		MaxPollWorkers:         c.MaxPollWorkers,
		LongPollTimeout:        c.LongPollTimeout,
		Modes:                  []string{c.Mode},
		PadBody:                c.PadBody,
		EncryptRequestMetadata: c.EncryptRequestMetadata,
	}
}

func sessionConfigProof(psk, sessionID string, c negotiatedSessionConfig) (string, string, error) {
	payload, err := marshalSessionOffer(configAsOffer(c))
	if err != nil {
		return "", "", err
	}
	return payload, sessionConfigMAC(psk, sessionID, payload), nil
}

func setSessionConfigConfirmation(req *http.Request, cfg *DialConfig, sessionID string, namer headerNamer) error {
	if cfg == nil || cfg.sessionConfig == nil {
		return nil
	}
	payload, signature, err := sessionConfigProof(cfg.Password, sessionID, *cfg.sessionConfig)
	if err != nil {
		return err
	}
	req.Header.Set(namer.name(slotSessionConfigAnswer), payload)
	req.Header.Set(namer.name(slotSessionConfigAnswerMAC), signature)
	return nil
}

func negotiateSessionConfigHTTP(ctx context.Context, client *http.Client, endpoint string, cfg *DialConfig, sessionID, targetAddr, network string, namer headerNamer) (negotiatedSessionConfig, bool, error) {
	var zero negotiatedSessionConfig
	if cfg == nil || cfg.Password == "" {
		return zero, false, fmt.Errorf("tunnel: session negotiation requires a PSK")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return zero, false, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/.well-known/session-config"
	u.RawPath = ""
	q := u.Query()
	q.Set("t", strconv.FormatInt(time.Now().UnixNano(), 36))
	// Strict-mode authorization resolves the session before it can derive
	// header names, so the session ID must always be present in the URL salt.
	q.Set(saltParam, sessionID)
	u.RawQuery = q.Encode()
	chunk := currentMaxSendBufSize()
	if cfg.ChunkSizeKB > 0 {
		chunk = chunkSizeBytes(cfg.ChunkSizeKB)
	}
	window, err := windowBytes(cfg.WindowSizeMB)
	if err != nil {
		return zero, false, err
	}
	workers := cfg.MaxPollWorkers
	if workers == 0 {
		workers = maxPumpWorkers
	}
	modes := []string{"stream", "poll"}
	switch strings.ToLower(strings.TrimSpace(cfg.StreamMode)) {
	case "poll":
		modes = []string{"poll"}
	case "stream":
		modes = []string{"stream", "poll"}
	}
	offer := normalizeSessionOffer(sessionConfigOffer{
		ProtocolVersion: offeredProtoVersion,
		ChunkSizeBytes:  chunk,
		WindowSizeBytes: int64(window),
		MaxPollWorkers:  workers,
		LongPollTimeout: longPollTimeout,
		Modes:           modes,
		PadBody:         true,
	})
	payload, err := marshalSessionOffer(offer)
	if err != nil {
		return zero, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(nil))
	if err != nil {
		return zero, false, err
	}
	if err := applyStreamRequestHeaders(req, cfg, targetAddr, network, sessionID, "", nil, 0, namer); err != nil {
		return zero, false, err
	}
	req.Header.Set(namer.name(slotSessionConfigAnswer), payload)
	req.Header.Set(namer.name(slotSessionConfigAnswerMAC), sessionConfigMAC(cfg.Password, sessionID, payload))
	resp, err := client.Do(req)
	if err != nil {
		return zero, false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return zero, false, nil
	}
	answer := resp.Header.Get(namer.name(slotSessionConfigAnswer))
	signature := resp.Header.Get(namer.name(slotSessionConfigAnswerMAC))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired {
		return zero, false, errAuthRejected
	}
	if resp.StatusCode != http.StatusOK {
		return zero, false, fmt.Errorf("tunnel: session config negotiation returned HTTP %d", resp.StatusCode)
	}
	if answer == "" || signature == "" {
		return zero, false, nil
	}
	if !verifySessionConfigMAC(cfg.Password, sessionID, answer, signature) {
		return zero, false, fmt.Errorf("tunnel: session config answer authentication failed")
	}
	serverOffer, err := unmarshalSessionOffer(answer)
	if err != nil {
		return zero, false, fmt.Errorf("tunnel: invalid session config answer: %w", err)
	}
	negotiated, err := negotiateSessionConfig(offer, serverOffer)
	if err != nil {
		return zero, false, fmt.Errorf("tunnel: invalid negotiated session config: %w", err)
	}
	return negotiated, true, nil
}

func (st *serverState) handleSessionConfigNegotiation(w http.ResponseWriter, r *http.Request, sessionID string, cred requestCred, namer headerNamer) {
	if cred.key == "" || cred.proto < offeredProtoVersion || !cred.signed() {
		nginxError(w, http.StatusProxyAuthRequired)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 {
		nginxError(w, http.StatusBadRequest)
		return
	}
	digest := sha256.Sum256(body)
	if !bodyMACMatches(cred.key, cred.nonce, &digest, r.Header.Get(namer.name(slotAuthBodyMAC))) {
		nginxError(w, http.StatusBadRequest)
		return
	}
	payload := r.Header.Get(namer.name(slotSessionConfigAnswer))
	signature := r.Header.Get(namer.name(slotSessionConfigAnswerMAC))
	if payload == "" || !verifySessionConfigMAC(cred.key, sessionID, payload, signature) {
		nginxError(w, http.StatusBadRequest)
		return
	}
	clientOffer, err := unmarshalSessionOffer(payload)
	if err != nil {
		nginxError(w, http.StatusBadRequest)
		return
	}
	config, err := negotiateSessionConfig(clientOffer, st.serverSessionOffer())
	if err != nil {
		nginxError(w, http.StatusBadRequest)
		return
	}
	if !st.rememberPendingSessionConfig(sessionID, config) {
		nginxError(w, http.StatusServiceUnavailable)
		return
	}
	answer, err := marshalSessionOffer(configAsOffer(config))
	if err != nil {
		nginxError(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set(namer.name(slotSessionConfigAnswer), answer)
	w.Header().Set(namer.name(slotSessionConfigAnswerMAC), sessionConfigMAC(cred.key, sessionID, answer))
	w.WriteHeader(http.StatusOK)
}

func (st *serverState) confirmSessionConfig(sessionID string, r *http.Request, cred requestCred, namer headerNamer) int {
	payload := r.Header.Get(namer.name(slotSessionConfigAnswer))
	signature := r.Header.Get(namer.name(slotSessionConfigAnswerMAC))
	if payload == "" && signature == "" {
		st.sessionsMu.RLock()
		_, pending := st.pendingSessionConfigs[sessionID]
		st.sessionsMu.RUnlock()
		if pending {
			return http.StatusBadRequest
		}
		return 0
	}
	if payload == "" || cred.key == "" || !verifySessionConfigMAC(cred.key, sessionID, payload, signature) {
		return http.StatusBadRequest
	}
	offer, err := unmarshalSessionOffer(payload)
	if err != nil {
		return http.StatusBadRequest
	}
	config, err := negotiateSessionConfig(offer, offer)
	if err != nil {
		return http.StatusBadRequest
	}
	st.sessionsMu.Lock()
	defer st.sessionsMu.Unlock()
	if pending, ok := st.pendingSessionConfigs[sessionID]; ok {
		if pending.expiresAt.After(time.Now()) {
			if pending.config != config {
				return http.StatusBadRequest
			}
			pending.confirmed = true
			st.pendingSessionConfigs[sessionID] = pending
			return 0
		}
		delete(st.pendingSessionConfigs, sessionID)
	}
	if current := st.sessions[sessionID]; current != nil && current.hasSessionConfig && current.sessionConfig == config {
		return 0
	}

	// A client keeps the authenticated confirmation on reconnect requests.
	// After Kick, process restart, or pending-state expiry, neither the active
	// session nor the original offer remains in memory. Re-admit the signed
	// negotiated result only if it is still exactly what this server would
	// negotiate; this preserves the fail-closed limit agreement without
	// making a valid client permanently unable to recreate its session.
	serverConfig, err := negotiateSessionConfig(offer, st.serverSessionOffer())
	if err != nil || serverConfig != config {
		return http.StatusBadRequest
	}
	limit := st.maxSessions * 2
	if limit < 1 {
		limit = 1
	}
	if len(st.pendingSessionConfigs) >= limit {
		return http.StatusServiceUnavailable
	}
	st.pendingSessionConfigs[sessionID] = pendingSessionConfig{
		config: config, expiresAt: time.Now().Add(sessionConfigPendingTTL), confirmed: true,
	}
	return 0
}
