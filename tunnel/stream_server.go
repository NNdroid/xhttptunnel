package tunnel

import (
	"context"
	"io"
	"net/http"
	"time"

	"go.uber.org/zap"
)

const (
	// streamWatchdogTimeout is the no-frame stall threshold for an established
	// stream; the server keepalives every 5s so a healthy path never trips it.
	streamWatchdogTimeout = 30 * time.Second
	// streamUplinkKeepalive is how often an idle uplink writes an ack-only
	// record so the server's downlink buffer keeps freeing.
	streamUplinkKeepalive = 10 * time.Second
	// streamCloseGrace bounds how long Close waits for the uplink to ship its
	// close marker before the pump is cancelled outright.
	streamCloseGrace = 2 * time.Second
)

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
	// Refresh on body read progress, not just complete records: a healthy
	// low-bandwidth upload may take longer than the timeout to fill a record.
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

func (st *serverState) attachOrCreateV6Session(xl *XHTTPListener, sessionID, target, network, host, remoteAddr string, lg *zap.Logger, config negotiatedSessionConfig) (*meekVirtualConn, bool, int) {
	return st.attachOrCreateSessionWithConfig(xl, sessionID, target, network, host, remoteAddr, lg, &config)
}

func (st *serverState) attachOrCreateSessionWithConfig(xl *XHTTPListener, sessionID, target, network, host, remoteAddr string, lg *zap.Logger, forcedConfig *negotiatedSessionConfig) (*meekVirtualConn, bool, int) {
	st.sessionsMu.Lock()
	vConn, exists := st.sessions[sessionID]
	if exists {
		vConn.updateActive()
		st.sessionsMu.Unlock()
		return vConn, false, 0
	}

	if !st.targetAllowed(target, network) {
		st.sessionsMu.Unlock()
		lg.Warn("❌ [Server] refused connection: target not in allow list", zap.String("target", target), zap.String("remote", remoteAddr))
		st.events.emit(TargetDenied{Target: target, Network: network, Remote: remoteAddr})
		return nil, false, http.StatusForbidden
	}
	// A v6 session reserves its slot during the Noise handshake. Its bridge
	// entry in st.sessions is an implementation detail, not a second logical
	// session. Use the same deduplicated count as handshake admission.
	logicalSessions := st.countLogicalV6SessionsLocked("")
	if forcedConfig != nil {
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
	var config negotiatedSessionConfig
	var hasConfig bool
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
	xConn := newRawXHTTPConn(vConn, vConn, closeSession, vConn.local, vConn.remote, vConn)
	xConn.targetAddr = target
	xConn.network = network

	// Never block the HTTP handler on the accept backlog: a stalled accept
	// loop would strand handlers and freeze every session.
	select {
	case xl.connCh <- xConn:
	default:
		st.removeSession(sessionID)
		vConn.Close()
		lg.Warn("❌ [Server] session queue full, refusing new session", zap.String("session", sessionID), zap.String("remote", remoteAddr))
		return nil, false, http.StatusServiceUnavailable
	}
	lg.Debug("🆕 [Server] received and created a new tunnel session", zap.String("session", sessionID), zap.String("target", target))
	st.events.emit(SessionEstablished{SessionID: sessionID, Target: target, Network: network, Remote: remoteAddr})
	return vConn, true, 0
}
