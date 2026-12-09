package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"go.uber.org/zap"
)

// streamContentType marks a long POST whose body is a continuous frame
// stream (stream-mode uplink). It is distinct from the poll mode's
// application/octet-stream so the handler can route it before reading a
// bounded body. The value is neutral on purpose: the old
// application/xhttp-stream carried the protocol's name in the MIME type, and
// a Content-Type is one of the first things an observer reads.
const streamContentType = "application/x-binary"

// streamKeepaliveInterval is how often an idle streaming downlink writes a
// zero-payload keepalive frame. It refreshes the session's idle stamp (so the
// reaper does not evict live-but-quiet tunnels) and resets intermediaries'
// proxy_read_timeout counters. The tick is also the bound on how long the
// downlink handler can miss a wakeup for kicked/closed sessions — kept short
// so a lost cond broadcast costs a few seconds, never a full CDN idle window.
const streamKeepaliveInterval = 5 * time.Second

const streamAckInterval = 10 * time.Millisecond

// streamFlushBytes batches bulk downlink writes while the queue remains
// non-empty. Queue-drained writes still flush immediately for latency.
const streamFlushBytes = 128 * 1024

// H2 deadline changes are messages to its shared connection scheduler. Refresh
// at most once per second so bulk frames do not flood that control queue.
func refreshStreamDeadline(last *time.Time, set func(time.Time) error) {
	now := time.Now()
	if last.IsZero() || now.Sub(*last) >= time.Second {
		_ = set(now.Add(streamWatchdogTimeout))
		*last = now
	}
}

type streamDeadlineReader struct {
	r         io.Reader
	rc        *http.ResponseController
	refreshed time.Time
}

func (r *streamDeadlineReader) Read(p []byte) (int, error) {
	// Refresh on body read progress, not just complete frames: a healthy
	// low-bandwidth upload may take longer than the timeout to fill a frame.
	refreshStreamDeadline(&r.refreshed, r.rc.SetReadDeadline)
	return r.r.Read(p)
}

// streamWait combines data, ACK progress and cancellation without a polling
// loop. Buffered notifications cover changes between the fetch and the wait.
func streamWait(ctx context.Context, c *meekVirtualConn, delay time.Duration) {
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-c.writeBuf.changed:
	case <-c.receiveChanged:
	case <-c.closedSignal():
	case <-ctx.Done():
	case <-t.C:
	}
}

// attachOrCreateSession is the single critical section shared by the poll and
// stream paths: atomic lookup, allowlist enforcement, capacity check and
// registration, plus the connCh push that hands a brand-new session to the
// accept loop. It returns the (possibly pre-existing) session, whether it was
// created by this call, and an HTTP status when the request must be rejected
// (0 = proceed). A created session always starts both sequence spaces at
// zero — reconnecting clients detect this via the hello frame's sequence and
// reset their own bookkeeping.
func (st *serverState) attachOrCreateSession(xl *XHTTPListener, sessionID, target, network, host, remoteAddr string, lg *zap.Logger) (*meekVirtualConn, bool, int) {
	return st.attachOrCreateSessionWithConfig(xl, sessionID, target, network, host, remoteAddr, lg, nil)
}

func (st *serverState) attachOrCreateV6Session(xl *XHTTPListener, sessionID, target, network, host, remoteAddr string, lg *zap.Logger, config negotiatedSessionConfig) (*meekVirtualConn, bool, int) {
	return st.attachOrCreateSessionWithConfig(xl, sessionID, target, network, host, remoteAddr, lg, &config)
}

func (st *serverState) attachOrCreateSessionWithConfig(xl *XHTTPListener, sessionID, target, network, host, remoteAddr string, lg *zap.Logger, forcedConfig *negotiatedSessionConfig) (*meekVirtualConn, bool, int) {
	st.sessionsMu.Lock()
	vConn, exists := st.sessions[sessionID]
	if exists {
		// Do not refresh the session's namer here. With multiple configured
		// PSKs each request may authenticate under a different key, so a
		// request's response must use that request's own namer — not a shared
		// one that a concurrent poll could overwrite while a long-lived stream
		// downlink is still reading it. Handlers take the namer as an argument.
		vConn.updateActive()
		st.sessionsMu.Unlock()
		return vConn, false, 0
	}

	// Policy check happens before a session is registered, otherwise a
	// rejected target would still leave a phantom session behind. The protocol
	// goes along so a "tcp://host:port" entry can be honoured.
	if !st.targetAllowed(target, network) {
		st.sessionsMu.Unlock()
		lg.Warn("❌ [Server] refused connection: target not in allow list", zap.String("target", target), zap.String("remote", remoteAddr))
		st.events.emit(TargetDenied{Target: target, Network: network, Remote: remoteAddr})
		return nil, false, http.StatusForbidden
	}
	// A v6 Stream session reserves its slot during the Noise handshake. Its
	// bridge entry in st.sessions is an implementation detail, not a second
	// logical session. Use the same deduplicated count as handshake admission.
	logicalSessions := st.countLogicalV6SessionsLocked("")
	if forcedConfig != nil {
		// This v6 session is already included in the count; creating its bridge
		// does not consume another slot.
		if logicalSessions > st.maxSessions {
			st.sessionsMu.Unlock()
			lg.Warn("❌ [Server] refused connection: reached max concurrent sessions", zap.Int("limit", st.maxSessions), zap.String("remote", remoteAddr))
			st.stats.sessionsReject.Add(1)
			st.events.emit(SessionLimitRejected{SessionID: sessionID, Remote: remoteAddr})
			return nil, false, http.StatusServiceUnavailable
		}
	} else if logicalSessions >= st.maxSessions {
		st.sessionsMu.Unlock()
		lg.Warn("❌ [Server] refused connection: reached max concurrent sessions", zap.Int("limit", st.maxSessions), zap.String("remote", remoteAddr))
		st.stats.sessionsReject.Add(1)
		st.events.emit(SessionLimitRejected{SessionID: sessionID, Remote: remoteAddr})
		return nil, false, http.StatusServiceUnavailable
	}
	// MaxSessionsPerIP applies to logical sessions. The v6 session currently
	// being bridged is already in the count, so only a legacy session needs a
	// free additional slot here.
	if st.maxPerIP > 0 {
		ip := ipOnly(remoteAddr)
		if ip != "" {
			perIPSessions := st.countLogicalV6SessionsLocked(ip)
			if forcedConfig != nil {
				if perIPSessions > st.maxPerIP {
					st.sessionsMu.Unlock()
					lg.Warn("❌ [Server] refused connection: reached per-IP session limit", zap.String("ip", ip), zap.Int("limit", st.maxPerIP))
					st.stats.sessionsReject.Add(1)
					st.events.emit(SessionLimitRejected{SessionID: sessionID, Remote: remoteAddr})
					return nil, false, http.StatusServiceUnavailable
				}
			} else if perIPSessions >= st.maxPerIP {
				st.sessionsMu.Unlock()
				lg.Warn("❌ [Server] refused connection: reached per-IP session limit", zap.String("ip", ip), zap.Int("limit", st.maxPerIP))
				st.stats.sessionsReject.Add(1)
				st.events.emit(SessionLimitRejected{SessionID: sessionID, Remote: remoteAddr})
				return nil, false, http.StatusServiceUnavailable
			}
		}
	}
	config, hasConfig := st.pendingSessionConfigLocked(sessionID)
	if forcedConfig != nil {
		config, hasConfig = *forcedConfig, true
	}
	window := st.windowSize
	if hasConfig && config.WindowSizeBytes > 0 {
		window = int(config.WindowSizeBytes)
	}
	if window == 0 {
		window = defaultWindowBytes
	}
	reservation := bufferReservation(window)
	if !st.bufferBudget.reserve(reservation) {
		st.sessionsMu.Unlock()
		st.stats.sessionsReject.Add(1)
		st.events.emit(SessionLimitRejected{SessionID: sessionID, Remote: remoteAddr})
		return nil, false, http.StatusServiceUnavailable
	}
	if hasConfig {
		st.consumePendingSessionConfigLocked(sessionID)
	}
	vConn = newMeekVirtualConn(sessionID, stringAddr(host), stringAddr(remoteAddr), st.lg())
	if hasConfig {
		vConn.sessionConfig = config
		vConn.hasSessionConfig = true
	}
	vConn.writeBuf = newReliableBuffer(window)
	vConn.setReceiveWindow(window)
	vConn.budget, vConn.reservation = st.bufferBudget, reservation
	st.sessions[sessionID] = vConn
	if st.perIP != nil {
		if ip := ipOnly(remoteAddr); ip != "" {
			st.perIP[ip]++
		}
	}
	st.stats.sessionsTotal.Add(1)
	st.sessionsMu.Unlock()

	closeSession := func() error {
		// Give an in-flight poll a moment to pick up the queued close frame
		// before the session vanishes from the registry; otherwise the client
		// keeps re-creating the session and the target connection lingers
		// until the idle cleaner fires.
		vConn.waitDrained(serverDrainTimeout)
		st.removeSession(sessionID)
		reason := "client"
		if vConn.kicked.Load() {
			reason = "kicked"
		}
		st.events.emit(SessionClosed{SessionID: sessionID, Reason: reason})
		lg.Debug("💀 [Server] session fully removed and destroyed", zap.String("session", sessionID))
		return vConn.Close()
	}
	var xConn *XHTTPConn
	if forcedConfig != nil {
		xConn = newRawXHTTPConn(vConn, vConn, closeSession, vConn.local, vConn.remote, vConn)
	} else {
		xConn = newXHTTPConn(vConn, vConn, closeSession, vConn.local, vConn.remote, vConn)
	}
	xConn.targetAddr = target
	xConn.network = network

	// Never block the HTTP handler on the accept backlog: a stalled accept
	// loop would strand handlers and freeze every session.
	select {
	case xl.connCh <- xConn:
	default:
		st.removeSession(sessionID)
		vConn.Close()
		if hasConfig {
			// Admission failed after the pending config was consumed. Restore it
			// so a retry cannot silently fall back to default session limits.
			st.rememberPendingSessionConfig(sessionID, config)
		}
		lg.Warn("❌ [Server] session queue full, refusing new session", zap.String("session", sessionID), zap.String("remote", remoteAddr))
		return nil, false, http.StatusServiceUnavailable
	}
	lg.Debug("🆕 [Server] received and created a new tunnel session", zap.String("session", sessionID), zap.String("target", target))
	st.events.emit(SessionEstablished{SessionID: sessionID, Target: target, Network: network, Remote: remoteAddr})
	return vConn, true, 0
}

// serveStreamDownlink implements the stream-mode downlink: a persistent GET
// whose response body is a continuous frame stream. SSE-style response
// streaming is the one "almost duplex" shape legacy proxies tolerate, so the
// deployment requirements are identical to the long-poll mode's
// (X-Accel-Buffering: no + response streaming enabled).
//
// namer belongs to this request: it is the one authentication settled on, so
// every header read from r and written to w goes through it. Keeping it local
// (rather than reading a shared session field) is what makes a long-lived
// downlink safe against concurrent polls that selected a different PSK key.
func serveStreamDownlink(w http.ResponseWriter, r *http.Request, st *serverState, vConn *meekVirtualConn, sessionID string, created bool, cred requestCred, namer headerNamer) {
	if r.Context().Err() != nil {
		return
	}
	logger := st.lg()
	if !supportsAuthenticatedStream(cred) {
		nginxError(w, http.StatusUpgradeRequired)
		return
	}
	var frameMAC *streamFrameMACState
	keys, err := deriveStreamFrameKeys(cred.key, sessionID, r.Header.Get(namer.name(slotNetwork)), r.Header.Get(namer.name(slotTarget)))
	if err != nil {
		return
	}
	frameMAC, err = newStreamFrameMACState(keys.serverToClient)
	if err != nil {
		return
	}
	if created {
		logger.Debug("📡 [Stream] new session established streaming downlink", zap.String("session", sessionID))
	} else {
		logger.Debug("📡 [Stream] client resumed the existing session's streaming downlink (resume)", zap.String("session", sessionID))
	}

	// A reconnecting GET carries X-Ack = the downlink bytes the client
	// already has. Record it before taking ownership so the acquire-time
	// cursor rewind resumes exactly there — but ONLY for an attached
	// session. A freshly created session starts its write buffer at zero,
	// where a stale X-Ack (referring to the old session) would discard the
	// first bytes and misalign the frame stream; the client detects the
	// recreated session via hello.seq == 0 and resets its own bookkeeping.
	// The counter arrives masked, under the key that signed the request.
	_, ack, _, err := decodeCounters(cred.mask, countersFrom(r, namer))
	if err == nil && ack > 0 && !created {
		vConn.noteDownPeerAck(ack)
	}

	// Exclusive ownership of the downlink cursor. Acquiring evicts a previous
	// writer (mode downgrade, stale reconnect) and rewinds the cursor to the
	// peer's acknowledged byte, so nothing the old writer had in flight is
	// lost — the peer dedups re-sent bytes by sequence number.
	ticket := &downWriterTicket{}
	vConn.AcquireDownWriter(ticket)
	defer vConn.ReleaseDownWriter(ticket)

	// CDN / reverse-proxy traversal headers, same set as the poll path, plus
	// the capability announcement the client's negotiation state machine
	// looks for. No Content-Length: the body length is unbounded.
	h := w.Header()
	h.Set("Cache-Control", "no-cache, no-store, no-transform, must-revalidate, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	h.Set("X-Accel-Buffering", "no")
	h.Set("Access-Control-Allow-Origin", st.corsAllowOrigin())
	exposed := namer.exposeList([]headerSlot{slotSeq, slotAck, slotSessionID, slotDownstreamAccepted, slotCaps, slotPollTimeout})
	h.Set("Access-Control-Expose-Headers", exposed+", X-Stream-Frame-Auth")
	h.Set(namer.name(slotDownstreamAccepted), "1")
	h.Set(namer.name(slotStreamUplinkSync), "1")
	h.Set(streamFrameAuthHeader, streamFrameAuthAlgorithm)
	// Echo the pad-body capability the client announced. It means this side
	// reads the transport-level pad, so padding belongs in the envelope rather
	// than the frame: with both ends agreed, a streamed frame carries exactly
	// one pad and lands inside the band instead of 22 bytes above it. (The
	// session already flipped padInTransport in the shared handler.)
	//
	// Conditional, like the poll response: the agreement is two-way, and a
	// client whose announcement a middlebox stripped must not be told this side
	// expects the pad. It costs only shape — the frame layer keeps padding,
	// which an origin reads whatever its build — and it keeps the answer an
	// honest report that the header survived the path in both directions.
	if hasCapValue(r.Header.Get(namer.name(slotCaps)), CapPadBody) {
		h.Set(namer.name(slotCaps), CapPadBody)
	}
	if created {
		h.Set(namer.name(slotSessionCreated), "1")
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Server", "nginx")
	// The same long-poll window the poll path advertises. The streaming
	// client runs the same recovery machinery, so it needs the same way to
	// tell "the path is gone" from "the server had nothing to say".
	h.Set(namer.name(slotPollTimeout), strconv.Itoa(int(vConn.sessionPollTimeout(st.longPollTimeout).Seconds())))
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	var deadlineRefreshed time.Time
	// Global request deadlines are absolute and unsuitable for long streams.
	// Use bounded, refreshed I/O deadlines instead, including mounted mode.
	refreshStreamDeadline(&deadlineRefreshed, rc.SetWriteDeadline)
	if err := rc.Flush(); err != nil {
		// A path that cannot flush cannot stream; the client will not see the
		// hello bytes inside its probe window and falls back to polling.
		logger.Warn("⚠️ [Stream] response does not support Flush, streaming downlink unavailable", zap.String("session", sessionID), zap.Error(err))
		return
	}

	if created {
		// The client's X-Stream-Probe-Window header tells the server how long
		// it will wait for the hello frame. For a new session the server must
		// admit the companion POST within that budget or the client falls back
		// to polling; honour it so a reconnect probe with a widened window is
		// not rejected by the server's own shorter timeout.
		probeWindow := streamProbeMinWindow
		if pwStr := r.Header.Get(namer.name(slotStreamProbeWindow)); pwStr != "" {
			if pw, err := strconv.Atoi(pwStr); err == nil && pw > 0 && pw <= 60 {
				probeWindow = time.Duration(pw) * time.Second
			}
		}
		select {
		case <-vConn.streamReady:
		case <-r.Context().Done():
			return
		case <-vConn.closedSignal():
			return
		case <-time.After(probeWindow):
			return
		}
	}

	// Hello frame: zero payload, carries the current dispatch cursor so the
	// client learns immediately where the stream resumes. This is also what
	// the client's TTFB probe observes.
	vConn.downWindowMu.Lock()
	helloSeq := vConn.downDispatchSeq
	vConn.downWindowMu.Unlock()
	var hello []byte
	hello, err = streamFrameBytesAuthenticatedWithState(nil, helloSeq, vConn.consumedUpSeq(), nil, frameMAC)
	if err != nil {
		return
	}
	if _, err = w.Write(hello); err != nil {
		return
	}
	if err = rc.Flush(); err != nil {
		return
	}

	// The hello above follows POST admission, without requiring an early
	// response on that still-streaming POST (which many CDNs buffer).
	if vConn.isClosed() {
		if !vConn.kicked.Load() {
			vConn.downWindowMu.Lock()
			byeSeq := vConn.downDispatchSeq
			vConn.downWindowMu.Unlock()
			var bye []byte
			var err error
			bye, err = streamCloseFrameBytesAuthenticatedWithState(byeSeq, vConn.consumedUpSeq(), frameMAC)
			if err == nil {
				_, _ = w.Write(bye)
				_ = rc.Flush()
			}
		}
		return
	}

	lastAckSent := vConn.consumedUpSeq()
	lastSent := time.Now()
	// h1/h2 transports (and the io.Pipe downlink) consume a frame inside
	// Write, so a single reused buffer is safe there. An HTTP/3 writer may
	// retain a write slice past the Write return, so HTTP/3 rotates through a
	// small pool and each slot is remembered after use; deep enough that a
	// buffer is never reused while the previous write still holds it.
	var sendScratch []byte
	var h3Bufs [3][]byte
	h3Slot := 0
	var unflushedBytes int
	lastWasData := false
	for {
		if r.Context().Err() != nil {
			return
		}
		if vConn.isClosed() {
			if vConn.kicked.Load() {
				// Admin kick: end the response without the close marker so
				// the client transparently re-establishes (poll parity).
				return
			}
			// Session over (client closed uplink, or the target ended it):
			// ship the poll-compatible close marker so the client's tunnel
			// conn sees EOF, then end the response.
			vConn.downWindowMu.Lock()
			byeSeq := vConn.downDispatchSeq
			vConn.downWindowMu.Unlock()
			var bye []byte
			var err error
			bye, err = streamCloseFrameBytesAuthenticatedWithState(byeSeq, vConn.consumedUpSeq(), frameMAC)
			if err == nil {
				_, _ = w.Write(bye)
				_ = rc.Flush()
			}
			return
		}
		if !vConn.holdsDownWriter(ticket) {
			// A newer stream evicted us (reconnect takeover). End quietly —
			// the takeover rewound the cursor, so nothing is lost.
			return
		}

		ack := vConn.consumedUpSeq()
		vConn.downWindowMu.Lock()
		if !vConn.holdsDownWriter(ticket) {
			vConn.downWindowMu.Unlock()
			return
		}
		// For HTTP/3, take a rotation slot before building the frame: the
		// buffer must outlive the Write call, and the slot is remembered
		// below so the next cycle reuses it. h1/h2 keep the single buffer.
		var scratch []byte
		var h3Take int
		if r.ProtoMajor == 3 {
			h3Take = h3Slot
			h3Slot = (h3Slot + 1) % len(h3Bufs)
			scratch = h3Bufs[h3Take]
		} else {
			scratch = sendScratch
		}
		var frame []byte
		var myDownSeq uint64
		var err error
		frame, myDownSeq, err = vConn.writeBuf.getAuthenticatedStreamFrameWithState(vConn.downPeerAck.Load(), vConn.downDispatchSeq, ack, vConn.sessionChunkSize(), scratch, frameMAC)
		if len(frame) > 0 {
			vConn.setDownDispatchSeqLocked(myDownSeq + uint64(binary.BigEndian.Uint32(frame[16:20])))
		} else {
			vConn.setDownDispatchSeqLocked(myDownSeq)
		}
		vConn.downWindowMu.Unlock()
		if err != nil {
			return
		}

		if len(frame) == 0 {
			elapsed := time.Since(lastSent)
			pending := ack - lastAckSent
			if !lastWasData && pending < ackCoalesceBytes && elapsed < streamKeepaliveInterval && (pending == 0 || elapsed < streamAckInterval) {
				delay := streamKeepaliveInterval - elapsed
				if pending > 0 {
					delay = streamAckInterval - elapsed
				}
				streamWait(r.Context(), vConn, delay)
				continue
			}
			// Idle: keepalive frame resets intermediary read timeouts and the
			// session's idle stamp, then park until data, client departure,
			// or the next keepalive tick.
			var ka []byte
			ka, err = streamFrameBytesAuthenticatedWithState(scratch, myDownSeq, ack, nil, frameMAC)
			if err != nil {
				return
			}
			refreshStreamDeadline(&deadlineRefreshed, rc.SetWriteDeadline)
			if _, err = w.Write(ka); err != nil {
				return
			}
			if err = rc.Flush(); err != nil {
				return
			}
			if r.Context().Err() != nil {
				return
			}
			vConn.updateActive()
			lastAckSent, lastSent = ack, time.Now()
			lastWasData = false
			if r.ProtoMajor == 3 {
				h3Bufs[h3Take] = ka
			} else {
				sendScratch = ka
			}
			continue
		}

		refreshStreamDeadline(&deadlineRefreshed, rc.SetWriteDeadline)
		if _, err := w.Write(frame); err != nil {
			return
		}
		unflushedBytes += len(frame)
		endSeq := myDownSeq + uint64(binary.BigEndian.Uint32(frame[16:20]))
		// Batch only data already queued: interactive traffic flushes as soon
		// as the queue drains, while bulk traffic flushes at 128 KiB.
		if unflushedBytes >= streamFlushBytes || vConn.writeBuf.undispatched(endSeq) == 0 {
			if err := rc.Flush(); err != nil {
				return
			}
			unflushedBytes = 0
		}
		vConn.updateActive()
		lastAckSent, lastSent = ack, time.Now()
		// Finish a data burst with prompt control progress. Deferring this
		// trailing ACK regresses short H2 request/response workloads.
		lastWasData = true
		// h1/h2 and the io.Pipe downlink consume the frame inside Write, so
		// that one buffer is retained and reused for the next iteration. HTTP/3
		// remembers the frame in its rotation slot: without this the slot would
		// stay nil and every frame would allocate again.
		if r.ProtoMajor == 3 {
			h3Bufs[h3Take] = frame
		} else {
			sendScratch = frame
		}
	}
}

// serveStreamUplink implements the stream-mode uplink: one long POST whose
// body is a continuous frame stream. It returns when the client ends the
// tunnel, so it must run before the bounded-body poll path.
func serveStreamUplink(w http.ResponseWriter, r *http.Request, st *serverState, vConn *meekVirtualConn, sessionID string, namer headerNamer) {
	serveStreamUplinkWithCred(w, r, st, vConn, sessionID, requestCred{}, namer)
}

func serveStreamUplinkWithCred(w http.ResponseWriter, r *http.Request, st *serverState, vConn *meekVirtualConn, sessionID string, cred requestCred, namer headerNamer) {
	logger := st.lg()
	defer r.Body.Close()
	rc := http.NewResponseController(w)
	var readScratch []byte
	reader := &streamDeadlineReader{r: r.Body, rc: rc}
	if !supportsAuthenticatedStream(cred) {
		nginxError(w, http.StatusUpgradeRequired)
		return
	}
	var frameMAC *streamFrameMACState
	keys, err := deriveStreamFrameKeys(cred.key, sessionID, r.Header.Get(namer.name(slotNetwork)), r.Header.Get(namer.name(slotTarget)))
	if err != nil {
		vConn.Close()
		return
	}
	if r.Header.Get(streamFrameAuthHeader) != streamFrameAuthAlgorithm {
		vConn.Close()
		return
	}
	frameMAC, err = newStreamFrameMACState(keys.clientToServer)
	if err != nil {
		vConn.Close()
		return
	}

	for {
		var f streamFrame
		var err error
		f, err = readStreamFrameAuthenticatedWithState(reader, &readScratch, frameMAC)
		if err != nil {
			if errors.Is(err, errCorruptStreamFrame) {
				// A protocol violation, not a transport hiccup. Closing is what
				// stops a malformed frame from pinning a session open forever.
				logger.Warn("⚠️ [Stream] corrupt uplink frame", zap.String("session", sessionID), zap.Error(err))
				vConn.Close()
				return
			}
			if r.Context().Err() != nil || r.Header.Get(namer.name(slotStreamResume)) == "1" {
				// A transport round ended, not the application session. Preserve
				// acknowledged bytes for the replacement POST; explicit close
				// markers below still close normally. Legacy clients keep the
				// older EOF-closes semantics, which is the only mode they
				// understand.
				return
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				// Legacy client ended the uplink: normal tunnel close or a
				// dropped connection. Either way the session cannot make
				// progress — closing (not just requestClose) makes the downlink
				// loop ship its close marker so the client's reader finishes
				// promptly.
				logger.Debug("📡 [Stream] uplink stream ended", zap.String("session", sessionID))
				vConn.Close()
				return
			}
			logger.Warn("⚠️ [Stream] failed to read uplink frame", zap.String("session", sessionID), zap.Error(err))
			vConn.Close()
			return
		}
		vConn.updateActive()
		// The metadata ack records the client's downlink progress; the
		// downlink writer's GetSlice frees acknowledged bytes based on it.
		vConn.noteDownPeerAck(f.ack)
		if f.closed {
			logger.Debug("📡 [Stream] uplink stream carried a close marker", zap.String("session", sessionID))
			vConn.Close()
			return
		}
		if len(f.data) > 0 {
			// A frame whose sequence is entirely below the read cursor is a
			// duplicate retransmission: normal transport behaviour, but worth
			// surfacing at a high rate (possible replay probing).
			consumed := vConn.consumedUpSeq()
			if f.seq <= consumed && uint64(len(f.data)) <= consumed-f.seq {
				st.events.emit(ReplayDropped{SessionID: sessionID, Seq: f.seq})
			}
			// The client dedups by sequence; PutReadData may block here to
			// apply backpressure when the target drains slowly — that is the
			// transport's flow control working as designed.
			if _, err := vConn.PutReadDataContext(r.Context(), f.seq, f.data); err != nil {
				return
			}
		}
	}
}

// closeMarkerPayload is the payload that, when it flows through a session
// into the peer's frame parser, signals tunnel EOF (same wire marker the poll
// mode's WriteCloseFrame produces).
var closeMarkerPayload = []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00}
