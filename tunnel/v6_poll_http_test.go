package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func v6TestRouteQuery(t *testing.T, psk [pskSize]byte, method, endpoint string, sessionID [16]byte) string {
	t.Helper()
	capsule, err := sealV6RouteCapsule(sessionID, method, endpoint, deriveV6RouteKey(psk))
	if err != nil {
		t.Fatal(err)
	}
	return saltParam + "=" + capsule
}

type v6FailingPollResponseWriter struct{ header http.Header }

func (w *v6FailingPollResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (*v6FailingPollResponseWriter) WriteHeader(int) {}
func (*v6FailingPollResponseWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

func TestV6PollHTTPRewindsDownlinkWhenResponseWriteIsShort(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0xA1, 0xA2, 0xA3}
	psk := [pskSize]byte{0xB1, 0xB2, 0xB3}
	id := hex.EncodeToString(sessionID[:])
	config := negotiatedSessionConfig{
		ProtocolVersion: 6,
		ChunkSizeBytes:  1024,
		WindowSizeBytes: 1 << 20,
		MaxPollWorkers:  1,
		LongPollTimeout: 10 * time.Millisecond,
		Mode:            "poll",
	}
	vConn := newMeekVirtualConn(id, stringAddr("local"), stringAddr("peer"), nil)
	if _, err := vConn.Write([]byte("downlink bytes that must be replayed")); err != nil {
		t.Fatalf("queue downlink: %v", err)
	}
	active := &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.77",
		config:      config,
		pollSlots:   make(chan struct{}, 1),
		vConn:       vConn,
	}
	state := newServerState(8)
	state.activeV6Sessions[id] = active
	const endpoint = "/tunnel/.well-known/v6/poll"
	plain, err := marshalV6PollEnvelope(V6PollEnvelope{})
	if err != nil {
		t.Fatalf("marshal Poll envelope: %v", err)
	}
	record, err := clientLayer.Seal(v6RecordTypeData, plain)
	if err != nil {
		t.Fatalf("seal Poll request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost,
		endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), bytes.NewReader(record))
	request.Header.Set("Content-Type", "application/octet-stream")
	writer := &v6FailingPollResponseWriter{}
	state.handleV6PollHTTP(writer, request, endpoint, encodePSK(psk), &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})

	vConn.downWindowMu.Lock()
	got := vConn.downDispatchSeq
	vConn.downWindowMu.Unlock()
	if got != 0 {
		t.Fatalf("downlink dispatch cursor after failed HTTP response = %d, want replay offset 0", got)
	}
	_ = vConn.Close()
}

func TestRollbackV6PollDispatchRewindsToLatestPeerAck(t *testing.T) {
	conn := newMeekVirtualConn("v6-poll-dispatch-rollback", stringAddr("local"), stringAddr("remote"), nil)
	conn.downDispatchSeq = 100
	conn.downPeerAck.Store(40)
	rollbackV6PollDispatch(conn)
	if got := conn.downDispatchSeq; got != 40 {
		t.Fatalf("dispatch cursor after rollback = %d, want latest peer ACK 40", got)
	}

	// A concurrent Poll may advance the cumulative ACK before this failed
	// response rolls back. Never rewind below the newest acknowledged offset.
	conn.downDispatchSeq = 120
	conn.downPeerAck.Store(90)
	rollbackV6PollDispatch(conn)
	if got := conn.downDispatchSeq; got != 90 {
		t.Fatalf("dispatch cursor after concurrent ACK = %d, want 90", got)
	}
	_ = conn.Close()
}

func TestV6ReceiveRejectsConflictingRetransmissionsInRetainedWindow(t *testing.T) {
	conn := newMeekVirtualConn("v6-conflicting-retry", stringAddr("local"), stringAddr("remote"), nil)
	conn.maxReadBytes = 4
	conn.maxOOOBytes = 32

	if ack, err := conn.PutReadDataContextStrict(context.Background(), 0, []byte("abcd")); err != nil || ack != 4 {
		t.Fatalf("initial receive = ack %d, err %v; want ack 4", ack, err)
	}
	if _, err := conn.PutReadDataContextStrict(context.Background(), 0, []byte("wxyz")); err == nil {
		t.Fatal("conflicting retransmission overlapping unread bytes was accepted")
	}
	if ack, err := conn.PutReadDataContextStrict(context.Background(), 4, []byte("efgh")); err != nil || ack != 4 {
		t.Fatalf("out-of-order receive = ack %d, err %v; want ack 4", ack, err)
	}
	if ack, err := conn.PutReadDataContextStrict(context.Background(), 4, []byte("efgh")); err != nil || ack != 4 {
		t.Fatalf("identical retransmission = ack %d, err %v; want ack 4", ack, err)
	}
	if _, err := conn.PutReadDataContextStrict(context.Background(), 4, []byte("xxxx")); err == nil {
		t.Fatal("conflicting same-sequence retransmission was accepted")
	}
	if _, err := conn.PutReadDataContextStrict(context.Background(), 6, []byte("XX")); err == nil {
		t.Fatal("conflicting overlapping retransmission was accepted")
	}
	if _, err := conn.PutReadDataContextStrict(context.Background(), 6, []byte("gh")); err != nil {
		t.Fatalf("identical overlapping retransmission rejected: %v", err)
	}
	_ = conn.Close()
}

func TestV6PollHTTPBridgesAuthenticatedBytesBidirectionally(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x41, 0x42, 0x43}
	psk := [pskSize]byte{0x91, 0x92, 0x93}
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	state.longPollTimeout = 25 * time.Millisecond
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	config := negotiatedSessionConfig{
		ProtocolVersion: 6,
		ChunkSizeBytes:  1024,
		WindowSizeBytes: 1 << 20,
		MaxPollWorkers:  2,
		LongPollTimeout: 25 * time.Millisecond,
		Mode:            "poll",
	}
	state.activeV6Sessions[id] = &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.77",
		config:      config,
		pollSlots:   make(chan struct{}, config.MaxPollWorkers),
	}
	const basePath = "/tunnel"
	pollPath := v6PollEndpointPath(basePath)
	closePath := v6CloseEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case pollPath:
			state.handleV6PollHTTP(w, r, pollPath, encodePSK(psk), listener)
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	// The normal accept loop owns the XHTTPConn and bridges it to a target.
	// This test substitutes a deterministic in-memory target endpoint.
	targetDone := make(chan struct{})
	defer close(targetDone)
	targetRead := make(chan error, 1)
	targetWrite := make(chan error, 1)
	go func() {
		conn := <-listener.connCh
		request := make([]byte, len("client bytes"))
		_, readErr := io.ReadFull(conn, request)
		if readErr == nil && !bytes.Equal(request, []byte("client bytes")) {
			readErr = io.ErrUnexpectedEOF
		}
		targetRead <- readErr
		if readErr == nil {
			_, readErr = conn.Write([]byte("server bytes"))
		}
		targetWrite <- readErr
		<-targetDone
		_ = conn.Close()
	}()

	clientSession := newV6ClientSession(
		clientLayer,
		config,
		sessionID,
		"example.test:443",
		"tcp",
		server.Client(),
		server.URL,
		basePath,
		"",
		nil,
	)
	clientSession.routeKey = deriveV6RouteKey(psk)
	pollCtx, cancelPoll := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelPoll()
	_, err := clientSession.Poll(pollCtx, 0, 0, []byte("client bytes"))
	if err != nil {
		t.Fatalf("uplink Poll: %v", err)
	}
	state.sessionsMu.RLock()
	bridged := state.sessions[id]
	state.sessionsMu.RUnlock()
	if bridged == nil || bridged.RemoteAddr().String() != "198.51.100.77" {
		t.Fatalf("bridge remote address = %v, want authenticated handshake address 198.51.100.77", bridged)
	}
	select {
	case err := <-targetRead:
		if err != nil {
			t.Fatalf("target bridge read uplink: %v", err)
		}
	case <-pollCtx.Done():
		t.Fatalf("target bridge did not receive uplink: %v", pollCtx.Err())
	}
	select {
	case err := <-targetWrite:
		if err != nil {
			t.Fatalf("target bridge write downlink: %v", err)
		}
	case <-pollCtx.Done():
		t.Fatalf("target bridge did not write downlink: %v", pollCtx.Err())
	}
	// net.Conn.Write only confirms that the target-side socket accepted the
	// bytes. The bridge's asynchronous reader may not have copied them into
	// the virtual connection's downlink buffer yet (notably on Windows).
	// Wait for that observable state instead of racing the first Poll against
	// the bridge goroutine's scheduling.
	for state.activeV6Sessions[id].vConn.writeBuf.Len() == 0 {
		select {
		case <-pollCtx.Done():
			t.Fatalf("target downlink was not queued: %v", pollCtx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	// Simulate a response that reached the server but was lost before the
	// client could consume it. The retry keeps the stream Ack unchanged and
	// must cause the server to redispatch the same downlink byte range.
	lostResponse, err := clientSession.Poll(pollCtx, uint64(len("client bytes")), 0, nil)
	if err != nil {
		t.Fatalf("first downlink Poll: %v", err)
	}
	if !bytes.Equal(lostResponse.Payload, []byte("server bytes")) {
		t.Fatalf("first downlink payload = %q, want %q", lostResponse.Payload, "server bytes")
	}
	second, err := clientSession.PollRetry(pollCtx, uint64(len("client bytes")), 0, nil)
	if err != nil {
		t.Fatalf("retry downlink Poll: %v", err)
	}
	if !bytes.Equal(second.Payload, []byte("server bytes")) {
		t.Fatalf("downlink payload = %q, want %q", second.Payload, "server bytes")
	}
	if second.Seq != 0 {
		t.Fatalf("downlink sequence = %d, want 0", second.Seq)
	}
	if err := clientSession.Close(); err != nil {
		t.Fatalf("authenticated close: %v", err)
	}
	state.sessionsMu.RLock()
	_, active := state.activeV6Sessions[id]
	_, bridgePresent := state.sessions[id]
	state.sessionsMu.RUnlock()
	if active || bridgePresent {
		t.Fatalf("session cleanup failed: active=%v bridged=%v", active, bridgePresent)
	}
}

func TestV6PollHTTPRejectsUnauthenticatedBodyBeforeBridgeCreation(t *testing.T) {
	state := newServerState(8)
	sessionID := [16]byte{0x51, 0x52, 0x53}
	psk := [pskSize]byte{0xA1, 0xA2, 0xA3}
	id := hex.EncodeToString(sessionID[:])
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	state.activeV6Sessions[id] = &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		config:      negotiatedSessionConfig{ChunkSizeBytes: 1024, MaxPollWorkers: 1},
		pollSlots:   make(chan struct{}, 1),
	}
	const endpoint = "/tunnel/.well-known/v6/poll"
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), bytes.NewReader(make([]byte, v6RecordHeaderSize+v6RecordTagSize)))
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	state.handleV6PollHTTP(response, request, endpoint, encodePSK(psk), &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	state.sessionsMu.RLock()
	_, created := state.sessions[id]
	state.sessionsMu.RUnlock()
	if created {
		t.Fatal("unauthenticated Poll created a target bridge")
	}
	_ = clientLayer
}

type v6PollBodyProbe struct {
	read bool
}

func (p *v6PollBodyProbe) Read([]byte) (int, error) {
	p.read = true
	return 0, io.EOF
}

func TestV6PollHTTPDoesNotReadBodyForUnknownSession(t *testing.T) {
	state := newServerState(8)
	probe := &v6PollBodyProbe{}
	const endpoint = "/tunnel/.well-known/v6/poll"
	psk := [pskSize]byte{0xB1, 0xB2, 0xB3}
	sessionID := [16]byte{0x51, 0x52, 0x53}
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), nil)
	request.Body = io.NopCloser(probe)
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	state.handleV6PollHTTP(response, request, endpoint, encodePSK(psk), &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}
	if probe.read {
		t.Fatal("request body was read before resolving an active authenticated session")
	}
}

func TestV6PollHTTPReturnsAuthenticatedCloseForClosedBridge(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x61, 0x62, 0x63}
	psk := [pskSize]byte{0xC1, 0xC2, 0xC3}
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	config := negotiatedSessionConfig{
		ProtocolVersion: 6,
		ChunkSizeBytes:  1024,
		WindowSizeBytes: 1 << 20,
		MaxPollWorkers:  1,
		LongPollTimeout: 25 * time.Millisecond,
		Mode:            "poll",
	}
	vConn := newMeekVirtualConn(id, stringAddr("local"), stringAddr("peer"), nil)
	active := &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.77",
		config:      config,
		pollSlots:   make(chan struct{}, 1),
		vConn:       vConn,
	}
	state.activeV6Sessions[id] = active
	finalBytes := []byte("final target bytes")
	if _, err := vConn.Write(finalBytes); err != nil {
		t.Fatalf("queue final target bytes: %v", err)
	}
	if err := vConn.Close(); err != nil {
		t.Fatalf("close target bridge: %v", err)
	}
	const endpoint = "/tunnel/.well-known/v6/poll"
	mux := http.NewServeMux()
	mux.HandleFunc(endpoint, func(w http.ResponseWriter, r *http.Request) {
		state.handleV6PollHTTP(w, r, endpoint, encodePSK(psk), &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := newV6ClientSession(clientLayer, config, sessionID, "example.test:443", "tcp", server.Client(), server.URL, "/tunnel", "", nil)
	client.routeKey = deriveV6RouteKey(psk)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := client.Poll(ctx, 0, 0, nil)
	if err != nil {
		t.Fatalf("Poll closed bridge: %v", err)
	}
	if result.Closed || string(result.Payload) != string(finalBytes) {
		t.Fatalf("first Poll result = %+v, want final payload %q before EOF", result, finalBytes)
	}
	result, err = client.Poll(ctx, 0, uint64(len(finalBytes)), nil)
	if err != nil {
		t.Fatalf("Poll final acknowledgement: %v", err)
	}
	if !result.Closed {
		t.Fatalf("second Poll result = %+v, want authenticated Closed=true after final ACK", result)
	}
}

// v6DropPollResponseTransport lets the real server process a Poll, then
// simulates the network losing its HTTP response before the client receives it.
type v6DropPollResponseTransport struct {
	base     http.RoundTripper
	drop     atomic.Bool
	mu       sync.Mutex
	capsules []string
}

func (rt *v6DropPollResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/.well-known/v6/poll") {
		rt.mu.Lock()
		rt.capsules = append(rt.capsules, req.URL.Query().Get(saltParam))
		rt.mu.Unlock()
	}
	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(req.URL.Path, "/.well-known/v6/poll") && rt.drop.CompareAndSwap(false, true) {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, errors.New("simulated lost Poll HTTP response")
	}
	return resp, nil
}

func TestV6PollHTTPRetryAfterLostHTTPResponseDoesNotDuplicateUplink(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x71, 0x72, 0x73}
	psk := [pskSize]byte{0xD1, 0xD2, 0xD3}
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	config := negotiatedSessionConfig{
		ProtocolVersion: 6,
		ChunkSizeBytes:  1024,
		WindowSizeBytes: 1 << 20,
		MaxPollWorkers:  1,
		LongPollTimeout: 25 * time.Millisecond,
		Mode:            "poll",
	}
	state.activeV6Sessions[id] = &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.77",
		config:      config,
		pollSlots:   make(chan struct{}, 1),
	}
	targetConnCh := make(chan *XHTTPConn, 1)
	const basePath = "/tunnel"
	pollPath := v6PollEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc(pollPath, func(w http.ResponseWriter, r *http.Request) {
		state.handleV6PollHTTP(w, r, pollPath, encodePSK(psk), &XHTTPListener{connCh: targetConnCh})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	targetRead := make(chan error, 1)
	checkDuplicate := make(chan struct{})
	duplicateRead := make(chan error, 1)
	go func() {
		conn := <-targetConnCh
		payload := make([]byte, len("exactly-once"))
		_, err := io.ReadFull(conn, payload)
		if err == nil && string(payload) != "exactly-once" {
			err = errors.New("target received unexpected uplink payload: " + string(payload))
		}
		targetRead <- err
		<-checkDuplicate
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		one := make([]byte, 1)
		_, err = conn.Read(one)
		if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
			duplicateRead <- nil
			return
		}
		if err == nil {
			duplicateRead <- errors.New("retry delivered duplicate uplink bytes to target")
			return
		}
		duplicateRead <- err
	}()

	dropTransport := &v6DropPollResponseTransport{base: server.Client().Transport}
	client := newV6ClientSession(
		clientLayer, config, sessionID, "example.test:443", "tcp",
		&http.Client{Transport: dropTransport}, server.URL, basePath, "", nil,
	)
	client.routeKey = deriveV6RouteKey(psk)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.Poll(ctx, 0, 0, []byte("exactly-once")); err == nil {
		t.Fatal("first Poll unexpectedly succeeded despite simulated response loss")
	}
	select {
	case err := <-targetRead:
		if err != nil {
			t.Fatalf("target did not receive original uplink exactly: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("target did not receive uplink before retry: %v", ctx.Err())
	}

	retry, err := client.PollRetry(ctx, 0, 0, []byte("exactly-once"))
	if err != nil {
		t.Fatalf("PollRetry after lost HTTP response: %v", err)
	}
	if retry.Ack != uint64(len("exactly-once")) {
		t.Fatalf("retry cumulative ACK = %d, want %d", retry.Ack, len("exactly-once"))
	}
	close(checkDuplicate)
	select {
	case err := <-duplicateRead:
		if err != nil {
			t.Fatalf("duplicate delivery check: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("duplicate delivery check timed out: %v", ctx.Err())
	}
	if !dropTransport.drop.Load() {
		t.Fatal("test did not drop the first Poll response")
	}
	dropTransport.mu.Lock()
	capsules := append([]string(nil), dropTransport.capsules...)
	dropTransport.mu.Unlock()
	if len(capsules) != 2 {
		t.Fatalf("Poll route capsule count = %d, want 2", len(capsules))
	}
	if capsules[0] == "" || capsules[1] == "" || capsules[0] == capsules[1] {
		t.Fatalf("Poll retry did not use a fresh opaque route capsule: %q / %q", capsules[0], capsules[1])
	}
	for i, capsule := range capsules {
		got, err := openV6RouteCapsule(capsule, http.MethodPost, pollPath, [][pskSize]byte{psk})
		if err != nil {
			t.Fatalf("open Poll route capsule %d: %v", i, err)
		}
		if got != sessionID {
			t.Fatalf("Poll route capsule %d resolved session %x, want %x", i, got, sessionID)
		}
	}
	_ = client.Close()
}

func TestV6PollHTTPRejectsPollOnStreamNegotiatedSessionBeforeReadingBody(t *testing.T) {
	state := newServerState(8)
	sessionID := [16]byte{0x81, 0x82, 0x83}
	psk := [pskSize]byte{0xE1, 0xE2, 0xE3}
	id := hex.EncodeToString(sessionID[:])
	state.activeV6Sessions[id] = &activeV6Session{
		config: negotiatedSessionConfig{ProtocolVersion: 6, Mode: "stream"},
	}
	probe := &v6PollBodyProbe{}
	endpoint := v6PollEndpointPath("/tunnel")
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), nil)
	request.Body = io.NopCloser(probe)
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	state.handleV6PollHTTP(response, request, endpoint, encodePSK(psk), &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
	if response.Code != http.StatusUpgradeRequired {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUpgradeRequired)
	}
	if probe.read {
		t.Fatal("Poll read a request body for a Stream-negotiated session")
	}
}

func TestV6PollRollbackWakesWaitDispatchable(t *testing.T) {
	conn := newMeekVirtualConn("rollback-wake", nil, nil, nil)
	payload := []byte("pending-tail-bytes")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	conn.downWindowMu.Lock()
	conn.downDispatchSeq = uint64(len(payload))
	staleGen := conn.downDispatchGen.Load()
	conn.downWindowMu.Unlock()

	parkedDone := make(chan struct{})
	go func() {
		defer close(parkedDone)
		conn.writeBuf.waitDispatchableUntil(context.Background(), 2*time.Second, uint64(len(payload)), func() bool {
			return conn.downDispatchGen.Load() != staleGen
		})
	}()

	// Wait until the waiter has reached rb.cond.Wait() or give rollback both paths.
	time.Sleep(15 * time.Millisecond)
	rollbackV6PollDispatch(conn)

	select {
	case <-parkedDone:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("rollbackV6PollDispatch did not wake waiter parked past ack")
	}

	// A caller that snapshotted staleGen before rollback must also return
	// immediately instead of sleeping for the long-poll timeout.
	raceDone := make(chan struct{})
	go func() {
		defer close(raceDone)
		conn.writeBuf.waitDispatchableUntil(context.Background(), 2*time.Second, uint64(len(payload)), func() bool {
			return conn.downDispatchGen.Load() != staleGen
		})
	}()
	select {
	case <-raceDone:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("waitDispatchableUntil ignored generation change after rollback")
	}
}
