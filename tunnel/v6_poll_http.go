package tunnel

import (
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// v6PollMaxConcurrent is the server-wide ceiling, independent of the
// per-session worker limit. The previous 128-slot ceiling saturated with
// only a small number of high-concurrency sessions.
const v6PollMaxConcurrent = 512

type v6PollCountingReader struct {
	io.Reader
	read   int64
	onRead func(int64)
}

func (r *v6PollCountingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += int64(n)
	if n > 0 && r.onRead != nil {
		r.onRead(r.read)
	}
	return n, err
}

func v6PollEndpointPath(basePath string) string {
	return strings.TrimRight(basePath, "/") + "/.well-known/v6/poll"
}

// rollbackV6PollDispatch makes a failed HTTP response replay every byte that
// has been dispatched but is not cumulatively acknowledged by the peer. A
// concurrent response may already have advanced the cursor; rewinding to the
// latest peer ACK is safe because the client receive path deduplicates ranges.
func rollbackV6PollDispatch(vConn *meekVirtualConn) {
	vConn.downWindowMu.Lock()
	rewound := false
	if ack := vConn.downPeerAck.Load(); vConn.downDispatchSeq > ack {
		vConn.downDispatchSeq = ack
		vConn.downDispatchGen.Add(1)
		rewound = true
	}
	vConn.downWindowMu.Unlock()
	if rewound && vConn.writeBuf != nil {
		vConn.writeBuf.broadcast()
	}
}

// handleV6PollHTTP is the v6-only Poll data path. It authenticates the record
// before allocating the target bridge or exposing bytes to a target.
func (st *serverState) handleV6PollHTTP(w http.ResponseWriter, r *http.Request, endpointPath, token string, xl *XHTTPListener) {
	w.Header().Set("Cache-Control", "no-store, no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	observeHandler := st.pollHTTPObserver
	requestID := r.Header.Get("X-V6-Poll-Debug-ID")
	handlerStarted := time.Now()
	if observeHandler != nil {
		observeHandler(requestID, "handler_start", r.ContentLength, 0, 0, nil, r.Proto, r.RemoteAddr)
	}
	defer func() {
		if observeHandler != nil {
			observeHandler(requestID, "handler_done", r.ContentLength, 0, time.Since(handlerStarted), nil, r.Proto, r.RemoteAddr)
		}
	}()
	if r.Method != http.MethodPost || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > int64(v6RecordHeaderSize+v6MaxRecordSize) || r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	routeStarted := time.Now()
	if observeHandler != nil {
		observeHandler(requestID, "route_parse_start", r.ContentLength, 0, 0, nil, r.Proto, r.RemoteAddr)
	}
	sessionID, err := st.v6RouteSessionIDFromRequest(r, endpointPath, token)
	if observeHandler != nil {
		observeHandler(requestID, "route_parse_done", r.ContentLength, 0, time.Since(routeStarted), err, r.Proto, r.RemoteAddr)
	}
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
	if active.config.Mode == "stream" {
		w.WriteHeader(http.StatusUpgradeRequired)
		return
	}
	observeHTTP := active.pollHTTPObserver
	active.mu.RLock()
	if active.closed || active.pollSlots == nil || !active.touch() {
		active.mu.RUnlock()
		w.WriteHeader(http.StatusNotFound)
		return
	}
	locked := true
	defer func() {
		if locked {
			active.mu.RUnlock()
		}
	}()
	requestCtx, cancelRequest := active.requestContext(r.Context())
	defer cancelRequest()
	pollSlotHeld := false
	select {
	case active.pollSlots <- struct{}{}:
		pollSlotHeld = true
		// Keep the observed server-side admission peak alongside the
		// client-side in-flight counter. This distinguishes a scheduler
		// that failed to reach the origin from handlers admitted by the
		// origin but still waiting for a Poll response.
		current := int32(len(active.pollSlots))
		for peak := active.maxPollInFlight.Load(); current > peak; peak = active.maxPollInFlight.Load() {
			if active.maxPollInFlight.CompareAndSwap(peak, current) {
				break
			}
		}
		defer func() {
			if pollSlotHeld {
				<-active.pollSlots
			}
		}()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	select {
	case st.v6PollActive <- struct{}{}:
		defer func() { <-st.v6PollActive }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	// The session and concurrency budgets are now reserved. Do not hold the
	// lifetime read lock while consuming a potentially slow request body: an
	// authenticated Close must be able to retire the session independently.
	active.mu.RUnlock()
	locked = false
	active.pollStageCounts[0].Add(1)
	countedBody := &v6PollCountingReader{Reader: r.Body}
	if observeHTTP != nil {
		countedBody.onRead = func(read int64) {
			observeHTTP(requestID, "body_read_progress", r.ContentLength, read, 0, nil, r.Proto, r.RemoteAddr)
		}
	}
	bodyReadStarted := time.Now()
	if observeHTTP != nil {
		observeHTTP(requestID, "body_read_start", r.ContentLength, 0, 0, nil, r.Proto, r.RemoteAddr)
	}
	body, err := readV6HTTPBody(countedBody, r.ContentLength, v6RecordHeaderSize+v6MaxRecordSize)
	if observeHTTP != nil {
		observeHTTP(requestID, "body_read_done", r.ContentLength, countedBody.read, time.Since(bodyReadStarted), err, r.Proto, r.RemoteAddr)
	}
	active.pollStageCounts[0].Add(-1)
	if err != nil || len(body) < v6RecordHeaderSize+v6RecordTagSize ||
		len(body) > v6RecordHeaderSize+v6MaxRecordSize {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	active.mu.RLock()
	locked = true
	if active.closed || requestCtx.Err() != nil {
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusRequestTimeout)
		} else {
			w.WriteHeader(http.StatusGone)
		}
		return
	}

	active.pollStageCounts[1].Add(1)
	recordType, plaintext, err := active.recordLayer.Open(body)
	if err != nil {
		active.pollStageCounts[1].Add(-1)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if recordType != v6RecordTypeData {
		active.pollStageCounts[1].Add(-1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	envelope, err := unmarshalV6PollEnvelope(plaintext)
	active.pollStageCounts[1].Add(-1)
	if err != nil || len(envelope.Payload) > active.config.ChunkSizeBytes {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// Target/network are sourced only from the authenticated handshake state.
	active.bridgeMu.Lock()
	vConn := active.vConn
	if vConn == nil {
		var status int
		vConn, _, status = st.attachOrCreateV6Session(
			xl, id, active.target, active.network, r.Host, active.remoteIP, st.lg(), active.config,
		)
		if status != 0 {
			active.bridgeMu.Unlock()
			w.WriteHeader(status)
			return
		}
		active.vConn = vConn
	}
	active.bridgeMu.Unlock()

	if !vConn.writeBuf.validAck(envelope.Ack) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	vConn.noteDownPeerAck(envelope.Ack)
	var upAck uint64
	if vConn.isClosed() {
		// The target has gone away. Preserve its final receive offset, but
		// do not attempt to append bytes to a closed bridge.
		upAck = vConn.consumedUpSeq()
	} else {
		active.pollStageCounts[2].Add(1)
		upAck, err = vConn.PutReadDataContextStrict(requestCtx, envelope.Seq, envelope.Payload)
		active.pollStageCounts[2].Add(-1)
		if err != nil {
			if vConn.isClosed() {
				upAck = vConn.consumedUpSeq()
			} else if requestCtx.Err() != nil {
				if r.Context().Err() == nil {
					w.WriteHeader(http.StatusGone)
				} else {
					w.WriteHeader(http.StatusRequestTimeout)
				}
				return
			} else {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
	}

	// Data-bearing Polls return immediately; only empty uplink Polls park.
	// A closed target must not leave its final Poll parked for the long-poll
	// timeout; the response below will drain or retransmit pending downlink.
	if !vConn.isClosed() && len(envelope.Payload) == 0 && !envelope.Retry {
		// Only wait for data that has not already been dispatched. Len() also
		// includes in-flight bytes awaiting peer ACK; waking on those bytes
		// makes concurrent empty Polls spin and consume record sequence numbers.
		vConn.downWindowMu.Lock()
		dispatchCursor := vConn.downDispatchSeq
		if dispatchCursor < envelope.Ack {
			dispatchCursor = envelope.Ack
		}
		dispatchGen := vConn.downDispatchGen.Load()
		vConn.downWindowMu.Unlock()
		active.pollStageCounts[3].Add(1)
		vConn.writeBuf.waitDispatchableUntil(requestCtx, active.config.LongPollTimeout, dispatchCursor, func() bool {
			return vConn.downDispatchGen.Load() != dispatchGen
		})
		active.pollStageCounts[3].Add(-1)
		if requestCtx.Err() != nil {
			if r.Context().Err() == nil {
				w.WriteHeader(http.StatusGone)
			} else {
				w.WriteHeader(http.StatusRequestTimeout)
			}
			return
		}
	}

	active.pollStageCounts[4].Add(1)
	vConn.downWindowMu.Lock()
	prevDispatch := vConn.downDispatchSeq
	rewound := false
	if envelope.Retry || vConn.downDispatchSeq < envelope.Ack {
		if vConn.downDispatchSeq > envelope.Ack {
			vConn.downDispatchGen.Add(1)
			rewound = true
		}
		vConn.downDispatchSeq = envelope.Ack
	}
	remoteAck := vConn.downPeerAck.Load()
	if vConn.isClosed() && remoteAck < vConn.downDispatchSeq {
		// The target has closed, so no newer bytes can arrive. Rewind all
		// dispatched-but-unacknowledged bytes before signalling EOF.
		vConn.downDispatchSeq = remoteAck
	}
	dispatch := vConn.downDispatchSeq
	maxPayload := active.config.ChunkSizeBytes
	if maxPayload <= 0 || maxPayload > v6MaxPollPayload {
		maxPayload = v6MaxPollPayload
	}
	downData, downSeq, downBuf := vConn.writeBuf.GetSlice(remoteAck, dispatch, maxPayload)
	dispatchReserved := len(downData) > 0
	if dispatchReserved {
		vConn.downDispatchSeq = downSeq + uint64(len(downData))
	} else if dispatch < downSeq {
		vConn.downDispatchSeq = downSeq
	}
	dispatchRewound := rewound && vConn.downDispatchSeq < prevDispatch
	vConn.downWindowMu.Unlock()
	if dispatchRewound && vConn.writeBuf != nil {
		vConn.writeBuf.broadcast()
	}
	responseDelivered := false
	if dispatchReserved {
		defer func() {
			if !responseDelivered {
				rollbackV6PollDispatch(vConn)
			}
		}()
	}
	if downBuf != nil {
		// Keep the pooled slice alive through envelope encoding and AEAD sealing.
		// Both operations finish before the handler writes the response, so the
		// buffer can be returned on every exit path without an intermediate copy.
		defer safelyPutSendBuf(downBuf)
	}
	var responseRecord []byte
	if vConn.isClosed() && len(downData) == 0 {
		// Drain queued target data before signalling EOF. Close is an
		// authenticated server-to-client record, never an HTTP status or
		// unauthenticated header, so an intermediary cannot forge EOF.
		responseRecord, err = active.recordLayer.Seal(v6RecordTypeClose, nil)
	} else {
		var responsePlaintext []byte
		responsePlaintext, err = marshalV6PollEnvelope(V6PollEnvelope{
			Seq:     downSeq,
			Ack:     upAck,
			Payload: downData,
		})
		if err == nil {
			responseRecord, err = active.recordLayer.Seal(v6RecordTypeData, responsePlaintext)
		}
	}
	active.pollStageCounts[4].Add(-1)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !active.touch() || requestCtx.Err() != nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	vConn.updateActive()
	// Release the per-session concurrency slot before writing and flushing the
	// response: on multiplexed HTTP/2 and HTTP/3 transports the client reads the
	// flushed body and immediately dispatches its replacement Poll while
	// Flush() or defer teardown is still running on the server goroutine.
	if pollSlotHeld {
		pollSlotHeld = false
		<-active.pollSlots
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(responseRecord)))
	w.Header().Set("Access-Control-Allow-Origin", st.corsAllowOrigin())
	w.WriteHeader(http.StatusOK)
	active.pollStageCounts[5].Add(1)
	defer active.pollStageCounts[5].Add(-1)
	if observeHTTP != nil {
		observeHTTP(requestID, "response_write_start", r.ContentLength, int64(len(responseRecord)), 0, nil, r.Proto, r.RemoteAddr)
	}
	writeStarted := time.Now()
	written, writeErr := w.Write(responseRecord)
	if observeHTTP != nil {
		observeHTTP(requestID, "response_write_done", r.ContentLength, int64(len(responseRecord)), time.Since(writeStarted), writeErr, r.Proto, r.RemoteAddr)
	}
	if writeErr != nil || written != len(responseRecord) {
		if writeErr == nil {
			writeErr = io.ErrShortWrite
		}
		if observeHTTP != nil && written != len(responseRecord) {
			observeHTTP(requestID, "response_write_short", r.ContentLength, int64(written), time.Since(writeStarted), writeErr, r.Proto, r.RemoteAddr)
		}
		return
	}
	// Poll responses are complete records and must become visible immediately.
	// Flush here, while response_write instrumentation is still active, rather
	// than relying on net/http's handlerDone flush after this handler returns.
	if observeHTTP != nil {
		observeHTTP(requestID, "response_flush_start", r.ContentLength, int64(len(responseRecord)), 0, nil, r.Proto, r.RemoteAddr)
	}
	flushStarted := time.Now()
	flushErr := http.NewResponseController(w).Flush()
	if observeHTTP != nil {
		observeHTTP(requestID, "response_flush_done", r.ContentLength, int64(len(responseRecord)), time.Since(flushStarted), flushErr, r.Proto, r.RemoteAddr)
	}
	if flushErr != nil {
		return
	}
	responseDelivered = true
}
