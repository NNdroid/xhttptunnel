package tunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	v6StreamPairTimeout  = 10 * time.Second
	v6StreamMaxKeepalive = 5 * time.Second
)

func v6StreamEndpointPath(basePath string) string {
	return strings.TrimRight(basePath, "/") + "/.well-known/v6/stream"
}

// handleV6StreamHTTP is the v6-only continuous transport. A GET owns the
// downlink and a POST owns the uplink; both must present an AEAD-authenticated
// Open control record for the same one-shot stream generation.
func (st *serverState) handleV6StreamHTTP(w http.ResponseWriter, r *http.Request, endpointPath, token string, xl *XHTTPListener) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != endpointPath || r.URL.RawPath != "" ||
		(r.Method != http.MethodGet && r.Method != http.MethodPost) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if r.Method == http.MethodGet && (r.ContentLength > 0 || len(r.TransferEncoding) != 0) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodPost {
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
	}
	sessionID, err := st.v6RouteSessionIDFromRequest(r, endpointPath, token)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id := hex.EncodeToString(sessionID[:])
	st.sessionsMu.RLock()
	active := st.activeV6Sessions[id]
	st.sessionsMu.RUnlock()
	if active == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if active.config.Mode != "stream" {
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}

	role := v6StreamDownlink
	if r.Method == http.MethodPost {
		role = v6StreamUplink
	}
	openHeaders := r.Header.Values(v6StreamOpenHeader)
	if len(openHeaders) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	streamID, err := decodeV6StreamOpenHeader(active.recordLayer, openHeaders[0], role)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	active.mu.RLock()
	if active.closed || !active.touch() {
		active.mu.RUnlock()
		w.WriteHeader(http.StatusGone)
		return
	}
	requestCtx, cancelRequest := active.requestContext(r.Context())
	active.mu.RUnlock()
	defer cancelRequest()

	coordinator := active.streamCoordinator()
	if coordinator == nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	lease, err := coordinator.Attach(streamID, role)
	if err != nil {
		switch {
		case errors.Is(err, errV6StreamBusy), errors.Is(err, errV6StreamMismatch):
			w.WriteHeader(http.StatusConflict)
		default:
			w.WriteHeader(http.StatusGone)
		}
		return
	}
	pairCtx, cancelPair := context.WithTimeout(requestCtx, v6StreamPairTimeout)
	err = lease.WaitPair(pairCtx)
	cancelPair()
	if err != nil {
		lease.Abort()
		st.retireV6StreamSession(id, active)
		if requestCtx.Err() != nil {
			w.WriteHeader(http.StatusGone)
		} else {
			w.WriteHeader(http.StatusRequestTimeout)
		}
		return
	}

	streamCtx, cancelStream := context.WithCancel(requestCtx)
	stopStream := context.AfterFunc(lease.Context(), cancelStream)
	defer func() {
		stopStream()
		cancelStream()
	}()

	// The bridge is created once for the authenticated Noise session and is
	// shared with its existing accept-loop owner. Neither HTTP direction dials
	// a second target connection.
	active.mu.RLock()
	if active.closed || streamCtx.Err() != nil {
		active.mu.RUnlock()
		lease.Abort()
		st.retireV6StreamSession(id, active)
		w.WriteHeader(http.StatusGone)
		return
	}
	active.bridgeMu.Lock()
	vConn := active.vConn
	if vConn == nil {
		var status int
		vConn, _, status = st.attachOrCreateV6Session(
			xl, id, active.target, active.network, r.Host, active.remoteIP, st.lg(), active.config,
		)
		if status != 0 {
			active.bridgeMu.Unlock()
			active.mu.RUnlock()
			lease.Abort()
			st.retireV6StreamSession(id, active)
			w.WriteHeader(status)
			return
		}
		active.vConn = vConn
	}
	active.bridgeMu.Unlock()
	active.mu.RUnlock()

	if role == v6StreamDownlink {
		st.serveV6StreamDownlink(w, r, active, vConn, lease, streamCtx)
		return
	}
	st.serveV6StreamUplink(w, r, active, vConn, lease, streamCtx)
}

func (st *serverState) serveV6StreamDownlink(
	w http.ResponseWriter,
	r *http.Request,
	active *activeV6Session,
	vConn *meekVirtualConn,
	lease *v6StreamLease,
	ctx context.Context,
) {
	abort := func() {
		// A failed HTTP direction is not an authenticated graceful close.
		// Mark the bridge as kicked before retiring it so the paired downlink
		// cannot race retirement and emit a clean Close record to the peer.
		vConn.kicked.Store(true)
		lease.Abort()
		st.retireV6StreamSession(vConn.sessionID, active)
	}
	rc := http.NewResponseController(w)
	writeDeadlineDone := make(chan struct{})
	stopWrite := context.AfterFunc(ctx, func() {
		defer close(writeDeadlineDone)
		_ = rc.SetWriteDeadline(time.Now())
	})
	defer func() {
		// AfterFunc's stop function does not wait for an already-started
		// callback. Join it before returning so HTTP/2 handler teardown
		// cannot race with ResponseController.SetWriteDeadline.
		if !stopWrite() {
			<-writeDeadlineDone
		}
	}()

	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store, no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	h.Set("Access-Control-Allow-Origin", st.corsAllowOrigin())
	h.Set("Server", "nginx")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		abort()
		return
	}

	ticket := &downWriterTicket{}
	vConn.AcquireDownWriter(ticket)
	defer vConn.ReleaseDownWriter(ticket)

	var writeDeadlineRefreshed time.Time
	sendEnvelope := func(envelope V6PollEnvelope) error {
		refreshStreamDeadline(&writeDeadlineRefreshed, rc.SetWriteDeadline)
		plain, err := marshalV6PollEnvelope(envelope)
		if err != nil {
			return err
		}
		if err := writeV6StreamRecord(w, active.recordLayer, v6RecordTypeData, plain); err != nil {
			return err
		}
		return rc.Flush()
	}

	vConn.downWindowMu.Lock()
	helloSeq := vConn.downDispatchSeq
	vConn.downWindowMu.Unlock()
	lastAckSent := vConn.consumedUpSeq()
	if err := sendEnvelope(V6PollEnvelope{Seq: helloSeq, Ack: lastAckSent}); err != nil {
		abort()
		return
	}

	maxPayload := active.config.ChunkSizeBytes
	if maxPayload <= 0 || maxPayload > v6MaxPollPayload {
		maxPayload = v6MaxPollPayload
	}
	lastKeepalive := time.Now()
	for {
		if ctx.Err() != nil || r.Context().Err() != nil {
			abort()
			return
		}
		if vConn.kicked.Load() {
			abort()
			return
		}
		if !vConn.holdsDownWriter(ticket) {
			abort()
			return
		}

		ack := vConn.consumedUpSeq()
		vConn.downWindowMu.Lock()
		remoteAck := vConn.downPeerAck.Load()
		dispatch := vConn.downDispatchSeq
		if vConn.isClosed() && remoteAck < dispatch {
			dispatch = remoteAck
			vConn.setDownDispatchSeqLocked(remoteAck)
		}
		data, seq, pooled := vConn.writeBuf.GetSlice(remoteAck, dispatch, maxPayload)
		if len(data) > 0 {
			vConn.setDownDispatchSeqLocked(seq + uint64(len(data)))
		} else if dispatch < seq {
			vConn.setDownDispatchSeqLocked(seq)
		}
		vConn.downWindowMu.Unlock()

		payload := append([]byte(nil), data...)
		if pooled != nil {
			safelyPutSendBuf(pooled)
		}
		if len(payload) > 0 {
			if err := sendEnvelope(V6PollEnvelope{Seq: seq, Ack: ack, Payload: payload}); err != nil {
				abort()
				return
			}
			lastAckSent = ack
			lastKeepalive = time.Now()
			active.touch()
			vConn.updateActive()
			continue
		}
		if vConn.isClosed() {
			// Retirement can race the loop's first cancellation check. Recheck
			// immediately before emitting the authenticated graceful-close marker.
			if vConn.kicked.Load() || ctx.Err() != nil || r.Context().Err() != nil {
				abort()
				return
			}
			refreshStreamDeadline(&writeDeadlineRefreshed, rc.SetWriteDeadline)
			err := writeV6StreamRecord(w, active.recordLayer, v6RecordTypeClose, nil)
			if err == nil {
				err = rc.Flush()
			}
			if err != nil {
				abort()
				return
			}
			lease.Complete()
			if lease.Context().Err() != nil {
				st.retireV6StreamSession(vConn.sessionID, active)
			}
			return
		}
		if ack != lastAckSent || time.Since(lastKeepalive) >= v6StreamMaxKeepalive {
			if err := sendEnvelope(V6PollEnvelope{Seq: seq, Ack: ack}); err != nil {
				abort()
				return
			}
			lastAckSent = ack
			lastKeepalive = time.Now()
			active.touch()
			vConn.updateActive()
			continue
		}
		streamWait(ctx, vConn, time.Until(lastKeepalive.Add(v6StreamMaxKeepalive)))
	}
}

func (st *serverState) serveV6StreamUplink(
	w http.ResponseWriter,
	r *http.Request,
	active *activeV6Session,
	vConn *meekVirtualConn,
	lease *v6StreamLease,
	ctx context.Context,
) {
	rc := http.NewResponseController(w)
	defer r.Body.Close()
	stopBody := context.AfterFunc(ctx, func() { _ = r.Body.Close() })
	defer stopBody()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")

	abort := func(status int) {
		w.WriteHeader(status)
		// Unexpected uplink termination must not be reflected as a clean
		// authenticated Close on the companion downlink.
		vConn.kicked.Store(true)
		lease.Abort()
		st.retireV6StreamSession(vConn.sessionID, active)
	}
	reader := &streamDeadlineReader{r: r.Body, rc: rc}
	for {
		recordType, plaintext, err := readV6StreamRecord(reader, active.recordLayer)
		if err != nil {
			abort(http.StatusBadRequest)
			return
		}
		active.touch()
		vConn.updateActive()
		switch recordType {
		case v6RecordTypeData:
			envelope, decodeErr := unmarshalV6PollEnvelope(plaintext)
			maxPayload := active.config.ChunkSizeBytes
			if maxPayload <= 0 || maxPayload > v6MaxPollPayload {
				maxPayload = v6MaxPollPayload
			}
			if decodeErr != nil || envelope.Retry || len(envelope.Payload) > maxPayload {
				abort(http.StatusBadRequest)
				return
			}
			if !vConn.writeBuf.validAck(envelope.Ack) {
				abort(http.StatusBadRequest)
				return
			}
			vConn.noteDownPeerAck(envelope.Ack)
			if len(envelope.Payload) > 0 {
				if _, err := vConn.PutReadDataContextStrict(ctx, envelope.Seq, envelope.Payload); err != nil {
					abort(http.StatusBadRequest)
					return
				}
			}
		case v6RecordTypeKeepalive:
			if len(plaintext) != 0 {
				abort(http.StatusBadRequest)
				return
			}
		case v6RecordTypeClose:
			if len(plaintext) != 0 {
				abort(http.StatusBadRequest)
				return
			}
			var trailing [1]byte
			for {
				n, readErr := reader.Read(trailing[:])
				if n != 0 || (readErr != nil && readErr != io.EOF) {
					abort(http.StatusBadRequest)
					return
				}
				if readErr == io.EOF {
					break
				}
			}
			_ = vConn.CloseRead()
			w.WriteHeader(http.StatusOK)
			lease.Complete()
			if lease.Context().Err() != nil {
				st.retireV6StreamSession(vConn.sessionID, active)
			}
			return
		default:
			abort(http.StatusBadRequest)
			return
		}
	}
}

// retireV6StreamSession is idempotent and wakes both HTTP directions before
// closing the one target bridge. It is used for abnormal transport loss and
// after both authenticated directional Close records have completed.
func (st *serverState) retireV6StreamSession(id string, active *activeV6Session) {
	if active == nil {
		return
	}
	active.beginClosing()
	active.mu.Lock()
	if active.closed {
		active.mu.Unlock()
		return
	}
	st.sessionsMu.Lock()
	if st.activeV6Sessions[id] == active {
		delete(st.activeV6Sessions, id)
	}
	active.closed = true
	st.sessionsMu.Unlock()
	vConn := active.vConn
	active.vConn = nil
	active.mu.Unlock()
	if vConn != nil {
		st.removeSession(id)
		_ = vConn.Close()
	}
}
