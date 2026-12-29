package tunnel

import (
	"context"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// v6PollHTTPStatusError preserves the origin's HTTP status for scheduler policy.
type v6PollHTTPStatusError struct {
	StatusCode int
	Err        error
}

func (e *v6PollHTTPStatusError) Error() string {
	if e == nil {
		return "tunnel: v6 Poll HTTP error"
	}
	if e.Err == nil {
		return fmt.Sprintf("tunnel: v6 Poll HTTP status %d", e.StatusCode)
	}
	return fmt.Sprintf("tunnel: v6 Poll HTTP status %d: %v", e.StatusCode, e.Err)
}

func (e *v6PollHTTPStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func v6PollHTTPStatus(err error) (int, bool) {
	var statusErr *v6PollHTTPStatusError
	if !errors.As(err, &statusErr) || statusErr == nil {
		return 0, false
	}
	return statusErr.StatusCode, true
}

func classifyV6PollHTTPError(status int, err error) error {
	statusErr := &v6PollHTTPStatusError{StatusCode: status, Err: err}
	switch status {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired:
		return fmt.Errorf("%w: %w", errAuthRejected, statusErr)
	case http.StatusForbidden:
		return fmt.Errorf("%w: %w", errTargetDenied, statusErr)
	case http.StatusNotFound, http.StatusGone:
		return fmt.Errorf("%w: %w", errServerSessionGone, statusErr)
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusUpgradeRequired:
		return fmt.Errorf("%w: %w", errV6PollRejected, statusErr)
	default:
		return statusErr
	}
}

// V6RecordType identifies an authenticated record carried by a v6 session.
type V6RecordType byte

const (
	V6RecordData      V6RecordType = V6RecordType(v6RecordTypeData)
	V6RecordAck       V6RecordType = V6RecordType(v6RecordTypeAck)
	V6RecordKeepalive V6RecordType = V6RecordType(v6RecordTypeKeepalive)
	V6RecordControl   V6RecordType = V6RecordType(v6RecordTypeControl)
	V6RecordClose     V6RecordType = V6RecordType(v6RecordTypeClose)
)

// V6SessionInfo is the immutable identity and negotiated configuration of an
// authenticated v6 record session.
type V6SessionInfo struct {
	SessionID                 string
	Target                    string
	Network                   string
	ProtocolVersion           int
	ChunkSizeBytes            int
	WindowSizeBytes           int64
	MaxConcurrentPollRequests int
	// MaxPollWorkers is retained as a compatibility view of the negotiated limit.
	MaxPollWorkers         int
	LongPollTimeout        time.Duration
	Mode                   string
	PadBody                bool
	EncryptRequestMetadata bool
}

// V6Session is an authenticated Noise/AEAD record session. It exposes the
// authenticated record operations used by the v6 Poll and one-shot Stream
// net.Conn adapters.
type V6Session struct {
	recordMu      sync.RWMutex
	recordLayer   *v6RecordLayer
	routeKey      v6RouteKey
	routeInitOnce sync.Once
	routeInitErr  error
	originURL     *url.URL
	routeAEAD     cipher.AEAD
	sessionID     [16]byte
	info          V6SessionInfo
	httpClient    *http.Client
	origin        string
	basePath      string
	hostOverride  string
	release       func()
	closeOnce     sync.Once
	closeErr      error

	// pollObserver is an optional internal observation hook. Production sessions
	// leave it nil, keeping the hot Poll path free of measurement atomics.
	pollObserver               func(delta int32)
	pollStageObserver          func(stage string, elapsed time.Duration)
	pollSchedulerObserver      func(stage string, elapsed time.Duration)
	pollSchedulerStateObserver func(state string)
	pollHTTPTraceObserver      func(stage string, delta int32)
	pollHTTPEventObserver      func(requestID, stage string, err error, reused, wasIdle bool, idleTime time.Duration)
	pollRequestSeq             atomic.Uint64
}

// observePollScheduler records optional scheduler-side timings. It is nil for
// production sessions; benchmark instrumentation is opt-in and test-local.
func (s *V6Session) pollSchedulerTimingEnabled() bool {
	return s != nil && s.pollSchedulerObserver != nil
}

func (s *V6Session) observePollScheduler(stage string, elapsed time.Duration) {
	if s != nil {
		if observe := s.pollSchedulerObserver; observe != nil {
			observe(stage, elapsed)
		}
	}
}

func (s *V6Session) pollSchedulerStateEnabled() bool {
	return s != nil && s.pollSchedulerStateObserver != nil
}

func (s *V6Session) observePollSchedulerState(state string) {
	if s != nil {
		if observe := s.pollSchedulerStateObserver; observe != nil {
			observe(state)
		}
	}
}

func v6ClientSessionOffer(cfg *DialConfig) (sessionConfigOffer, error) {
	if cfg == nil {
		return sessionConfigOffer{}, fmt.Errorf("tunnel: missing v6 client configuration")
	}
	window, err := windowBytes(cfg.WindowSizeMB)
	if err != nil {
		return sessionConfigOffer{}, err
	}
	chunk := int(currentMaxSendBufSize())
	if cfg.ChunkSizeKB > 0 {
		chunk = chunkSizeBytes(cfg.ChunkSizeKB)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.StreamMode))
	modes := []string{"poll"}
	switch mode {
	case "", "auto", "poll":
		// Poll remains the default until the caller explicitly opts into the
		// one-shot v6 Stream transport.
	case "stream":
		modes = []string{"stream"}
	default:
		return sessionConfigOffer{}, fmt.Errorf("tunnel: invalid v6 stream mode %q", cfg.StreamMode)
	}
	concurrency, err := resolveV6PollConcurrency(cfg.MaxConcurrentPollRequests, cfg.MaxPollWorkers)
	if err != nil {
		return sessionConfigOffer{}, err
	}
	offer := sessionConfigOffer{
		ProtocolVersion:        6,
		ChunkSizeBytes:         chunk,
		WindowSizeBytes:        int64(window),
		MaxPollWorkers:         concurrency,
		LongPollTimeout:        longPollTimeout,
		Modes:                  modes,
		PadBody:                true,
		EncryptRequestMetadata: true,
	}
	if err := validateV6SessionOffer(offer); err != nil {
		return sessionConfigOffer{}, err
	}
	return offer, nil
}

func newV6ClientSession(
	layer *v6RecordLayer,
	negotiated negotiatedSessionConfig,
	sessionID [16]byte,
	target, network string,
	client *http.Client,
	origin, basePath, hostOverride string,
	release func(),
) *V6Session {
	return &V6Session{
		recordLayer: layer,
		sessionID:   sessionID,
		info: V6SessionInfo{
			SessionID:                 hex.EncodeToString(sessionID[:]),
			Target:                    target,
			Network:                   network,
			ProtocolVersion:           negotiated.ProtocolVersion,
			ChunkSizeBytes:            negotiated.ChunkSizeBytes,
			WindowSizeBytes:           negotiated.WindowSizeBytes,
			MaxConcurrentPollRequests: negotiated.MaxPollWorkers,
			MaxPollWorkers:            negotiated.MaxPollWorkers,
			LongPollTimeout:           negotiated.LongPollTimeout,
			Mode:                      negotiated.Mode,
			PadBody:                   negotiated.PadBody,
			EncryptRequestMetadata:    negotiated.EncryptRequestMetadata,
		},
		httpClient:   client,
		origin:       origin,
		basePath:     basePath,
		hostOverride: hostOverride,
		release:      release,
	}
}

// Info returns a copy of the immutable session identity and negotiated limits.
func (s *V6Session) Info() V6SessionInfo {
	if s == nil {
		return V6SessionInfo{}
	}
	return s.info
}

func (s *V6Session) routeCapsuleURL(endpointPath, method string) (string, error) {
	if s == nil {
		return "", errV6HandshakeHTTP
	}
	s.routeInitOnce.Do(func() {
		origin, err := url.Parse(s.origin)
		if err != nil || origin == nil || (origin.Scheme != "http" && origin.Scheme != "https") ||
			origin.Host == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") ||
			origin.RawQuery != "" || origin.Fragment != "" {
			s.routeInitErr = errV6HandshakeHTTP
			return
		}
		aead, err := newV6RouteAEAD(s.routeKey)
		if err != nil {
			s.routeInitErr = err
			return
		}
		s.originURL = origin
		s.routeAEAD = aead
	})
	if s.routeInitErr != nil {
		return "", s.routeInitErr
	}
	return v6HandshakeURLWithAEAD(s.originURL, endpointPath, method, s.sessionID, s.routeAEAD)
}

// SealRecord authenticates and encrypts one application/control record.
func (s *V6Session) SealRecord(recordType V6RecordType, plaintext []byte) ([]byte, error) {
	if s == nil {
		return nil, errV6RecordMalformed
	}
	switch recordType {
	case V6RecordData, V6RecordAck, V6RecordKeepalive, V6RecordControl, V6RecordClose:
	default:
		return nil, errV6RecordType
	}
	s.recordMu.RLock()
	defer s.recordMu.RUnlock()
	if s.recordLayer == nil {
		return nil, errV6SessionClosed
	}
	return s.recordLayer.Seal(byte(recordType), plaintext)
}

// SealPoll encodes a normal byte-stream Poll and protects it as a v6 Data
// record. Record-layer sequence allocation remains independent.
func (s *V6Session) SealPoll(seq, ack uint64, payload []byte) ([]byte, error) {
	return s.sealPoll(seq, ack, payload, false)
}

// SealPollRetry marks a retransmission after an HTTP response may have been
// lost. It preserves stream offsets but always consumes a fresh AEAD sequence.
func (s *V6Session) SealPollRetry(seq, ack uint64, payload []byte) ([]byte, error) {
	return s.sealPoll(seq, ack, payload, true)
}

func (s *V6Session) sealPoll(seq, ack uint64, payload []byte, retry bool) ([]byte, error) {
	inner, err := marshalV6PollEnvelope(V6PollEnvelope{
		Seq: seq, Ack: ack, Retry: retry, Payload: payload,
	})
	if err != nil {
		return nil, err
	}
	return s.SealRecord(V6RecordData, inner)
}

// Poll sends one authenticated Poll request and returns the authenticated
// peer envelope.
func (s *V6Session) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, ack, payload, false)
}

// PollRetry retransmits the same stream range after an HTTP response may have
// been lost. The server rewinds downlink dispatch to the supplied Ack.
func (s *V6Session) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, ack, payload, true)
}

func (s *V6Session) poll(ctx context.Context, seq, ack uint64, payload []byte, retry bool) (V6PollEnvelope, error) {
	if s == nil {
		return V6PollEnvelope{}, errV6RecordMalformed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var requestID string
	if s.pollStageObserver != nil {
		requestID = hex.EncodeToString(s.sessionID[:]) + "-" + strconv.FormatUint(s.pollRequestSeq.Add(1), 10)
		ctx = context.WithValue(ctx, v6PollRequestIDContextKey{}, requestID)
	}
	observeStage := s.pollStageObserver
	started := time.Now()
	record, err := s.sealPoll(seq, ack, payload, retry)
	if observeStage != nil {
		observeStage("seal_envelope_aead", time.Since(started))
	}
	if err != nil {
		return V6PollEnvelope{}, err
	}
	endpoint, err := s.routeCapsuleURL(v6PollEndpointPath(s.basePath), http.MethodPost)
	if err != nil {
		return V6PollEnvelope{}, err
	}
	// Observe only the actual HTTP request/response lifetime. Normal sessions
	// leave both hooks nil, keeping the production Poll hot path uninstrumented.
	if observe := s.pollObserver; observe != nil {
		observe(1)
		defer observe(-1)
	}
	// httptrace is installed only for instrumented benchmarks/tests. It
	// separates connection-pool acquisition, request transmission and server/
	// network time-to-first-byte without adding callbacks to production Polls.
	var clearHTTPTraceState func()
	var setHTTPTraceState func(int32)
	if observeStage != nil {
		var traceMu sync.Mutex
		var traceState atomic.Int32
		var getConnAt, gotConnAt, wroteRequestAt time.Time
		traceStageName := func(stage int32) string {
			switch stage {
			case 1:
				return "get_conn_wait"
			case 2:
				return "connection_acquired"
			case 3:
				return "request_written"
			case 4:
				return "response_first_byte"
			case 5:
				return "response_body_read"
			default:
				return ""
			}
		}
		setTraceState := func(next int32) {
			previous := traceState.Swap(next)
			if observe := s.pollHTTPTraceObserver; observe != nil {
				if previous > 0 {
					observe(traceStageName(previous), -1)
				}
				if next > 0 {
					observe(traceStageName(next), 1)
				}
			}
		}
		trace := &httptrace.ClientTrace{
			GetConn: func(hostPort string) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "get_conn:"+hostPort, nil, false, false, 0)
				}
				setTraceState(1)
				traceMu.Lock()
				getConnAt = time.Now()
				traceMu.Unlock()
			},
			GotConn: func(info httptrace.GotConnInfo) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "got_conn", nil, info.Reused, info.WasIdle, info.IdleTime)
				}
				now := time.Now()
				setTraceState(2)
				traceMu.Lock()
				started := getConnAt
				gotConnAt = now
				traceMu.Unlock()
				if !started.IsZero() {
					observeStage("http_connection_wait", now.Sub(started))
				}
			},
			ConnectStart: func(network, addr string) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "connect_start:"+network+":"+addr, nil, false, false, 0)
				}
			},
			ConnectDone: func(network, addr string, connectErr error) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "connect_done:"+network+":"+addr, connectErr, false, false, 0)
				}
			},
			PutIdleConn: func(idleErr error) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "put_idle_conn", idleErr, false, false, 0)
				}
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "wrote_request", info.Err, false, false, 0)
				}
				now := time.Now()
				setTraceState(3)
				traceMu.Lock()
				started := gotConnAt
				wroteRequestAt = now
				traceMu.Unlock()
				if !started.IsZero() {
					observeStage("http_request_write", now.Sub(started))
				}
			},
			GotFirstResponseByte: func() {
				if observe := s.pollHTTPEventObserver; observe != nil {
					observe(requestID, "first_response_byte", nil, false, false, 0)
				}
				now := time.Now()
				setTraceState(4)
				traceMu.Lock()
				started := wroteRequestAt
				traceMu.Unlock()
				if !started.IsZero() {
					observeStage("http_first_byte_wait", now.Sub(started))
				}
			},
		}
		ctx = httptrace.WithClientTrace(ctx, trace)
		setHTTPTraceState = setTraceState
		clearHTTPTraceState = func() { setTraceState(0) }
		defer clearHTTPTraceState()
	}
	started = time.Now()
	response, err := postV6HandshakeBodyWithHost(ctx, s.httpClient, endpoint, record, s.hostOverride)
	if observe := s.pollHTTPEventObserver; observe != nil {
		stage := "roundtrip_headers_done"
		if err != nil {
			stage = "roundtrip_headers_error"
		} else if response != nil {
			stage = fmt.Sprintf("roundtrip_headers_done_status=%d_content_length=%d", response.StatusCode, response.ContentLength)
		}
		observe(requestID, stage, err, false, false, 0)
	}
	if observeStage != nil {
		observeStage("http_roundtrip_headers", time.Since(started))
	}
	if err != nil {
		return V6PollEnvelope{}, err
	}
	if setHTTPTraceState != nil {
		setHTTPTraceState(5)
	}
	started = time.Now()
	responseRecord, err := readV6HandshakeResponse(
		response, http.StatusOK, v6RecordHeaderSize+v6MaxRecordSize, true,
	)
	if observe := s.pollHTTPEventObserver; observe != nil {
		stage := fmt.Sprintf("response_body_read_done_bytes=%d", len(responseRecord))
		if err != nil {
			stage = "response_body_read_error"
		}
		observe(requestID, stage, err, false, false, 0)
	}
	if err != nil {
		if observeStage != nil {
			observeStage("response_body_read", time.Since(started))
		}
		return V6PollEnvelope{}, classifyV6PollHTTPError(response.StatusCode, err)
	}
	if observeStage != nil {
		observeStage("response_body_read", time.Since(started))
	}
	if clearHTTPTraceState != nil {
		clearHTTPTraceState()
	}
	started = time.Now()
	result, err := s.OpenPoll(responseRecord)
	if observeStage != nil {
		observeStage("response_aead_decode", time.Since(started))
	}
	return result, err
}

// OpenPoll authenticates a v6 Data record before decoding its canonical
// sequence/ack envelope.
func (s *V6Session) OpenPoll(record []byte) (V6PollEnvelope, error) {
	recordType, plaintext, err := s.OpenRecord(record)
	if err != nil {
		return V6PollEnvelope{}, err
	}
	if recordType == V6RecordClose {
		if len(plaintext) != 0 {
			return V6PollEnvelope{}, errV6RecordMalformed
		}
		return V6PollEnvelope{Closed: true}, nil
	}
	if recordType != V6RecordData {
		return V6PollEnvelope{}, errV6RecordType
	}
	return unmarshalV6PollEnvelope(plaintext)
}

// OpenRecord authenticates a complete peer record before returning plaintext.
func (s *V6Session) OpenRecord(record []byte) (V6RecordType, []byte, error) {
	if s == nil {
		return 0, nil, errV6RecordMalformed
	}
	s.recordMu.RLock()
	defer s.recordMu.RUnlock()
	if s.recordLayer == nil {
		return 0, nil, errV6SessionClosed
	}
	recordType, plaintext, err := s.recordLayer.Open(record)
	if err != nil {
		return 0, nil, err
	}
	if recordType == v6RecordTypeKeyConfirm {
		return 0, nil, errV6RecordType
	}
	if recordType == v6RecordTypeClose && len(plaintext) != 0 {
		return 0, nil, errV6RecordMalformed
	}
	return V6RecordType(recordType), plaintext, nil
}

var errV6SessionClosed = errors.New("tunnel: v6 session is closed")

// CloseContext sends an authenticated Close record and releases the local
// session slot. It is idempotent; a failed remote close still closes locally.
func (s *V6Session) CloseContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.closeOnce.Do(func() {
		s.recordMu.Lock()
		layer := s.recordLayer
		s.recordLayer = nil
		var record []byte
		var err error
		if layer == nil {
			err = errV6SessionClosed
		} else {
			record, err = layer.Seal(v6RecordTypeClose, nil)
		}
		s.recordMu.Unlock()

		if err == nil {
			endpoint, urlErr := s.routeCapsuleURL(v6CloseEndpointPath(s.basePath), http.MethodPost)
			if urlErr != nil {
				err = urlErr
			} else {
				var response *http.Response
				response, err = postV6HandshakeBodyWithHost(ctx, s.httpClient, endpoint, record, s.hostOverride)
				if err == nil {
					_, err = readV6HandshakeResponse(response, http.StatusNoContent, 0, false)
				}
			}
		}
		s.closeErr = err
		if s.release != nil {
			s.release()
		}
	})
	return s.closeErr
}

// CloseLocal releases the client-side record state and owned transport without
// sending a session-level Close request. Stream mode uses authenticated Close
// records in both HTTP directions; the server retires that session itself.
func (s *V6Session) CloseLocal() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.recordMu.Lock()
		s.recordLayer = nil
		s.recordMu.Unlock()
		if s.release != nil {
			s.release()
		}
	})
}

// Close sends the authenticated close record with a bounded shutdown timeout.
func (s *V6Session) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.CloseContext(ctx)
}
