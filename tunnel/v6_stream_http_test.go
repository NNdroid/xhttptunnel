package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestV6StreamHTTPRequestCancellationWhileWaitingForPairRetiresSession(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x81, 0x82, 0x83}
	psk := [pskSize]byte{0xA8, 0xA9}
	streamID := testV6StreamID(0x84)
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	active := &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.78",
		config: negotiatedSessionConfig{
			ProtocolVersion: 6,
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			MaxPollWorkers:  1,
			LongPollTimeout: 25 * time.Millisecond,
			Mode:            "stream",
		},
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
	}
	active.lastActive.Store(time.Now().Unix())
	state.activeV6Sessions[id] = active
	coordinator := active.streamCoordinator()

	open, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	request := httptest.NewRequest(
		http.MethodPost,
		"/tunnel/.well-known/v6/stream?"+v6TestRouteQuery(t, psk, http.MethodPost, v6StreamEndpointPath("/tunnel"), sessionID),
		bytes.NewReader(nil),
	).WithContext(requestCtx)
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set(v6StreamOpenHeader, open)
	response := httptest.NewRecorder()
	handlerDone := make(chan struct{})
	go func() {
		state.handleV6StreamHTTP(response, request, v6StreamEndpointPath("/tunnel"), encodePSK(psk), listener)
		close(handlerDone)
	}()

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		coordinator.mu.Lock()
		streamState := coordinator.state
		coordinator.mu.Unlock()
		attached := false
		if streamState != nil {
			streamState.mu.Lock()
			attached = streamState.uplink
			streamState.mu.Unlock()
		}
		if attached {
			break
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			cancelRequest()
			t.Fatal("POST request did not attach before cancellation")
		}
	}

	cancelRequest()
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled stream handler did not return")
	}
	if response.Code != http.StatusGone {
		t.Fatalf("cancelled pairing response = %d, want %d", response.Code, http.StatusGone)
	}
	state.sessionsMu.RLock()
	remaining := state.activeV6Sessions[id]
	state.sessionsMu.RUnlock()
	if remaining != nil {
		t.Fatal("cancelled one-shot stream did not retire its active session")
	}
}

func TestV6StreamHTTPBridgesAuthenticatedBytesBidirectionally(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x71, 0x72, 0x73}
	psk := [pskSize]byte{0xB8, 0xB9}
	streamID := testV6StreamID(0x74)
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	config := negotiatedSessionConfig{
		ProtocolVersion: 6,
		ChunkSizeBytes:  1024,
		WindowSizeBytes: 1 << 20,
		MaxPollWorkers:  1,
		LongPollTimeout: 25 * time.Millisecond,
		Mode:            "stream",
	}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	active := &activeV6Session{
		recordLayer:    serverLayer,
		target:         "example.test:443",
		network:        "tcp",
		remoteIP:       "198.51.100.77",
		config:         config,
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
	}
	active.lastActive.Store(time.Now().Unix())
	state.activeV6Sessions[id] = active

	endpoint := v6StreamEndpointPath("/tunnel")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		state.handleV6StreamHTTP(w, r, endpoint, encodePSK(psk), listener)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	targetRead := make(chan error, 1)
	targetWrite := make(chan error, 1)
	targetEOF := make(chan error, 1)
	go func() {
		conn := <-listener.connCh
		request := make([]byte, len("client bytes"))
		_, err := io.ReadFull(conn, request)
		if err == nil && !bytes.Equal(request, []byte("client bytes")) {
			err = io.ErrUnexpectedEOF
		}
		targetRead <- err
		if err == nil {
			_, err = conn.Write([]byte("server bytes"))
		}
		targetWrite <- err
		var probe [1]byte
		_, err = conn.Read(probe[:])
		targetEOF <- err
		_ = conn.Close()
	}()

	getOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	postOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type httpResult struct {
		response *http.Response
		err      error
	}
	coordinator := active.streamCoordinator()
	pipeReader, pipeWriter := io.Pipe()
	postRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), pipeReader)
	if err != nil {
		t.Fatal(err)
	}
	postRequest.Header.Set("Content-Type", "application/octet-stream")
	postRequest.Header.Set(v6StreamOpenHeader, postOpen)
	postResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(postRequest)
		postResult <- httpResult{response: response, err: err}
	}()

	// Wait until POST has actually attached before starting GET. The Open
	// records were sealed GET-first, so this also exercises out-of-order AEAD
	// record delivery (sequence 1 arrives before sequence 0) end to end.
	attachedDeadline := time.NewTimer(2 * time.Second)
	defer attachedDeadline.Stop()
	attachedTicker := time.NewTicker(time.Millisecond)
	defer attachedTicker.Stop()
	for {
		coordinator.mu.Lock()
		streamState := coordinator.state
		coordinator.mu.Unlock()
		attached := false
		if streamState != nil {
			streamState.mu.Lock()
			attached = streamState.uplink
			streamState.mu.Unlock()
		}
		if attached {
			break
		}
		select {
		case <-attachedTicker.C:
		case <-attachedDeadline.C:
			t.Fatal("POST request did not attach before GET started")
		case <-ctx.Done():
			t.Fatalf("POST attach wait: %v", ctx.Err())
		}
	}

	getRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodGet, endpoint, sessionID), nil)
	if err != nil {
		t.Fatal(err)
	}
	getRequest.Header.Set(v6StreamOpenHeader, getOpen)
	getResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(getRequest)
		getResult <- httpResult{response: response, err: err}
	}()

	var getResponse *http.Response
	select {
	case result := <-getResult:
		if result.err != nil {
			t.Fatalf("GET stream: %v", result.err)
		}
		getResponse = result.response
	case <-ctx.Done():
		t.Fatalf("GET stream headers: %v", ctx.Err())
	}
	defer getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", getResponse.StatusCode)
	}

	readEnvelope := func() (V6PollEnvelope, byte, error) {
		recordType, plain, err := readV6StreamRecord(getResponse.Body, clientLayer)
		if err != nil {
			return V6PollEnvelope{}, recordType, err
		}
		if recordType != v6RecordTypeData {
			return V6PollEnvelope{}, recordType, errV6RecordType
		}
		envelope, err := unmarshalV6PollEnvelope(plain)
		return envelope, recordType, err
	}
	hello, _, err := readEnvelope()
	if err != nil {
		t.Fatalf("read stream hello: %v", err)
	}
	if len(hello.Payload) != 0 || hello.Seq != 0 {
		t.Fatalf("unexpected stream hello: %+v", hello)
	}

	uplinkPlain, err := marshalV6PollEnvelope(V6PollEnvelope{Seq: 0, Ack: 0, Payload: []byte("client bytes")})
	if err != nil {
		t.Fatal(err)
	}
	uplinkRecord, err := clientLayer.Seal(v6RecordTypeData, uplinkPlain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipeWriter.Write(uplinkRecord); err != nil {
		t.Fatalf("write uplink record: %v", err)
	}
	select {
	case err := <-targetRead:
		if err != nil {
			t.Fatalf("target read: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("target did not receive uplink: %v", ctx.Err())
	}
	select {
	case err := <-targetWrite:
		if err != nil {
			t.Fatalf("target write: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("target did not produce downlink: %v", ctx.Err())
	}

	var down V6PollEnvelope
	for {
		down, _, err = readEnvelope()
		if err != nil {
			t.Fatalf("read downlink record: %v", err)
		}
		if len(down.Payload) != 0 {
			break
		}
	}
	if string(down.Payload) != "server bytes" || down.Seq != 0 {
		t.Fatalf("downlink envelope = %+v, want seq=0 payload=server bytes", down)
	}

	ackPlain, err := marshalV6PollEnvelope(V6PollEnvelope{
		Seq: uint64(len("client bytes")), Ack: uint64(len("server bytes")),
	})
	if err != nil {
		t.Fatal(err)
	}
	ackRecord, err := clientLayer.Seal(v6RecordTypeData, ackPlain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipeWriter.Write(ackRecord); err != nil {
		t.Fatalf("write downlink ACK: %v", err)
	}
	closeRecord, err := clientLayer.Seal(v6RecordTypeClose, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipeWriter.Write(closeRecord); err != nil {
		t.Fatalf("write uplink Close: %v", err)
	}
	if err := pipeWriter.Close(); err != nil {
		t.Fatalf("close POST body: %v", err)
	}
	var postResponse *http.Response
	select {
	case result := <-postResult:
		if result.err != nil {
			t.Fatalf("POST stream: %v", result.err)
		}
		postResponse = result.response
	case <-ctx.Done():
		t.Fatalf("POST stream response: %v", ctx.Err())
	}
	if postResponse.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", postResponse.StatusCode)
	}
	postDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, postResponse.Body)
		postDone <- err
	}()
	defer postResponse.Body.Close()

	select {
	case err := <-targetEOF:
		if err != io.EOF {
			t.Fatalf("target uplink half-close = %v, want EOF", err)
		}
	case <-ctx.Done():
		t.Fatalf("target did not observe uplink half-close: %v", ctx.Err())
	}

	recordType, plaintext, err := readV6StreamRecord(getResponse.Body, clientLayer)
	if err != nil {
		t.Fatalf("read downlink Close: %v", err)
	}
	if recordType != v6RecordTypeClose || len(plaintext) != 0 {
		t.Fatalf("downlink terminal record = type %d payload %x, want empty Close", recordType, plaintext)
	}
	select {
	case err := <-postDone:
		if err != nil {
			t.Fatalf("drain POST response: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("POST response did not finish: %v", ctx.Err())
	}
}

func TestV6StreamHTTPRejectsRouteCapsuleReplayAcrossMethods(t *testing.T) {
	psk := [pskSize]byte{0xD8, 0xD9}
	sessionID := [16]byte{0x91, 0x92, 0x93}
	id := hex.EncodeToString(sessionID[:])
	endpoint := v6StreamEndpointPath("/tunnel")
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	state := newServerState(8)
	state.activeV6Sessions[id] = &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		config: negotiatedSessionConfig{
			ProtocolVersion: 6,
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			Mode:            "stream",
		},
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
	}
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}

	for _, tc := range []struct {
		name         string
		sealMethod   string
		replayMethod string
	}{
		{name: "GET capsule replayed as POST", sealMethod: http.MethodGet, replayMethod: http.MethodPost},
		{name: "POST capsule replayed as GET", sealMethod: http.MethodPost, replayMethod: http.MethodGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := v6TestRouteQuery(t, psk, tc.sealMethod, endpoint, sessionID)
			request := httptest.NewRequest(tc.replayMethod, endpoint+"?"+query, bytes.NewReader(nil))
			if tc.replayMethod == http.MethodPost {
				request.Header.Set("Content-Type", "application/octet-stream")
			}
			role := v6StreamDownlink
			if tc.replayMethod == http.MethodPost {
				role = v6StreamUplink
			}
			open, err := encodeV6StreamOpenHeader(clientLayer, testV6StreamID(byte(len(tc.name))), role)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set(v6StreamOpenHeader, open)
			response := httptest.NewRecorder()
			state.handleV6StreamHTTP(response, request, endpoint, encodePSK(psk), listener)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("replayed route capsule status = %d, want %d", response.Code, http.StatusBadRequest)
			}
			coordinator := state.activeV6Sessions[id].streamCoordinator()
			coordinator.mu.Lock()
			attached := coordinator.state != nil
			coordinator.mu.Unlock()
			if attached {
				t.Fatal("cross-method route capsule replay attached a stream")
			}
		})
	}
}


func TestV6StreamHTTPUnexpectedUplinkEOFAbortsPairAndRetiresSession(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0xA1, 0xA2, 0xA3}
	psk := [pskSize]byte{0xC8, 0xC9}
	streamID := testV6StreamID(0xA4)
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	active := &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.79",
		config: negotiatedSessionConfig{
			ProtocolVersion: 6,
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			MaxPollWorkers:  1,
			LongPollTimeout: 25 * time.Millisecond,
			Mode:            "stream",
		},
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
	}
	active.lastActive.Store(time.Now().Unix())
	state.activeV6Sessions[id] = active

	endpoint := v6StreamEndpointPath("/tunnel")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		state.handleV6StreamHTTP(w, r, endpoint, encodePSK(psk), listener)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	postOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	getOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	pipeReader, pipeWriter := io.Pipe()
	postRequest, err := http.NewRequestWithContext(ctx, http.MethodPost,
		server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), pipeReader)
	if err != nil {
		t.Fatal(err)
	}
	postRequest.Header.Set("Content-Type", "application/octet-stream")
	postRequest.Header.Set(v6StreamOpenHeader, postOpen)

	type httpResult struct {
		response *http.Response
		err      error
	}
	postResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(postRequest)
		postResult <- httpResult{response: response, err: err}
	}()

	// Wait for the uplink to attach before pairing the downlink.
	coordinator := active.streamCoordinator()
	attachDeadline := time.NewTimer(2 * time.Second)
	defer attachDeadline.Stop()
	attachTicker := time.NewTicker(time.Millisecond)
	defer attachTicker.Stop()
	for {
		coordinator.mu.Lock()
		streamState := coordinator.state
		coordinator.mu.Unlock()
		attached := false
		if streamState != nil {
			streamState.mu.Lock()
			attached = streamState.uplink
			streamState.mu.Unlock()
		}
		if attached {
			break
		}
		select {
		case <-attachTicker.C:
		case <-attachDeadline.C:
			_ = pipeWriter.Close()
			t.Fatal("POST did not attach before downlink started")
		}
	}

	getRequest, err := http.NewRequestWithContext(ctx, http.MethodGet,
		server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodGet, endpoint, sessionID), nil)
	if err != nil {
		t.Fatal(err)
	}
	getRequest.Header.Set(v6StreamOpenHeader, getOpen)
	getResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(getRequest)
		getResult <- httpResult{response: response, err: err}
	}()

	var getResponse *http.Response
	select {
	case result := <-getResult:
		if result.err != nil {
			_ = pipeWriter.Close()
			t.Fatalf("GET stream: %v", result.err)
		}
		getResponse = result.response
	case <-ctx.Done():
		_ = pipeWriter.Close()
		t.Fatalf("GET stream did not pair: %v", ctx.Err())
	}
	if getResponse.StatusCode != http.StatusOK {
		_ = getResponse.Body.Close()
		_ = pipeWriter.Close()
		t.Fatalf("GET status = %d, want %d", getResponse.StatusCode, http.StatusOK)
	}
	defer getResponse.Body.Close()

	// The accepted virtual connection is the single bridge owned by this
	// authenticated session. An unexpected HTTP body EOF must close it.
	var virtualConn *XHTTPConn
	select {
	case virtualConn = <-listener.connCh:
	case <-ctx.Done():
		_ = pipeWriter.Close()
		t.Fatalf("session bridge was not created: %v", ctx.Err())
	}

	if err := pipeWriter.Close(); err != nil {
		t.Fatalf("close uplink without authenticated Close record: %v", err)
	}
	select {
	case result := <-postResult:
		if result.err != nil {
			t.Fatalf("POST after unexpected EOF: %v", result.err)
		}
		if result.response == nil {
			t.Fatal("POST returned no response")
		}
		_ = result.response.Body.Close()
		if result.response.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST status = %d, want %d", result.response.StatusCode, http.StatusBadRequest)
		}
	case <-ctx.Done():
		t.Fatalf("POST handler did not terminate after EOF: %v", ctx.Err())
	}

	// The companion GET must be cancelled and the active session removed.
	_ = getResponse.Body.Close()
	retireDeadline := time.NewTimer(2 * time.Second)
	defer retireDeadline.Stop()
	retireTicker := time.NewTicker(time.Millisecond)
	defer retireTicker.Stop()
	for {
		state.sessionsMu.RLock()
		remaining := state.activeV6Sessions[id]
		state.sessionsMu.RUnlock()
		if remaining == nil {
			break
		}
		select {
		case <-retireTicker.C:
		case <-retireDeadline.C:
			t.Fatal("unexpected uplink EOF did not retire the active session")
		}
	}
	if virtualConn == nil {
		t.Fatal("session bridge connection was not captured")
	}
	if err := virtualConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set bridge read deadline: %v", err)
	}
	var probe [1]byte
	if _, err := virtualConn.Read(probe[:]); err == nil {
		t.Fatal("retired stream left its virtual bridge readable")
	}
}


func TestV6StreamHTTPUnexpectedDownlinkDisconnectAbortsPairAndRetiresSession(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0xB1, 0xB2, 0xB3}
	psk := [pskSize]byte{0xD1, 0xD2}
	streamID := testV6StreamID(0xB4)
	id := hex.EncodeToString(sessionID[:])
	state := newServerState(8)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	active := &activeV6Session{
		recordLayer: serverLayer,
		target:      "example.test:443",
		network:     "tcp",
		remoteIP:    "198.51.100.80",
		config: negotiatedSessionConfig{
			ProtocolVersion: 6,
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			MaxPollWorkers:  1,
			LongPollTimeout: 25 * time.Millisecond,
			Mode:            "stream",
		},
		lifetimeCtx:    lifetimeCtx,
		cancelLifetime: cancelLifetime,
	}
	active.lastActive.Store(time.Now().Unix())
	state.activeV6Sessions[id] = active

	endpoint := v6StreamEndpointPath("/tunnel")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		state.handleV6StreamHTTP(w, r, endpoint, encodePSK(psk), listener)
	})
	// Exercise the disconnect path over HTTP/2 as well as HTTP/1.1 (the
	// unexpected-uplink-EOF integration test covers HTTP/1.1).
	server := httptest.NewUnstartedServer(mux)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	postOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	getOpen, err := encodeV6StreamOpenHeader(clientLayer, streamID, v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	pipeReader, pipeWriter := io.Pipe()
	defer pipeWriter.Close()
	postRequest, err := http.NewRequestWithContext(ctx, http.MethodPost,
		server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID), pipeReader)
	if err != nil {
		t.Fatal(err)
	}
	postRequest.Header.Set("Content-Type", "application/octet-stream")
	postRequest.Header.Set(v6StreamOpenHeader, postOpen)

	type httpResult struct {
		response *http.Response
		err      error
	}
	postResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(postRequest)
		postResult <- httpResult{response: response, err: err}
	}()

	coordinator := active.streamCoordinator()
	attachDeadline := time.NewTimer(2 * time.Second)
	defer attachDeadline.Stop()
	attachTicker := time.NewTicker(time.Millisecond)
	defer attachTicker.Stop()
	for {
		coordinator.mu.Lock()
		streamState := coordinator.state
		coordinator.mu.Unlock()
		attached := false
		if streamState != nil {
			streamState.mu.Lock()
			attached = streamState.uplink
			streamState.mu.Unlock()
		}
		if attached {
			break
		}
		select {
		case <-attachTicker.C:
		case <-attachDeadline.C:
			t.Fatal("POST did not attach before downlink started")
		case <-ctx.Done():
			t.Fatalf("POST attach wait: %v", ctx.Err())
		}
	}

	getRequest, err := http.NewRequestWithContext(ctx, http.MethodGet,
		server.URL+endpoint+"?"+v6TestRouteQuery(t, psk, http.MethodGet, endpoint, sessionID), nil)
	if err != nil {
		t.Fatal(err)
	}
	getRequest.Header.Set(v6StreamOpenHeader, getOpen)
	getResult := make(chan httpResult, 1)
	go func() {
		response, err := server.Client().Do(getRequest)
		getResult <- httpResult{response: response, err: err}
	}()

	var getResponse *http.Response
	select {
	case result := <-getResult:
		if result.err != nil {
			t.Fatalf("GET stream: %v", result.err)
		}
		getResponse = result.response
	case <-ctx.Done():
		t.Fatalf("GET stream did not pair: %v", ctx.Err())
	}
	if getResponse.StatusCode != http.StatusOK {
		_ = getResponse.Body.Close()
		t.Fatalf("GET status = %d, want %d", getResponse.StatusCode, http.StatusOK)
	}

	var virtualConn *XHTTPConn
	select {
	case virtualConn = <-listener.connCh:
	case <-ctx.Done():
		_ = getResponse.Body.Close()
		t.Fatalf("session bridge was not created: %v", ctx.Err())
	}

	// Closing the response body simulates the client losing the downlink
	// transport after the GET/POST pair has been established.
	if err := getResponse.Body.Close(); err != nil {
		t.Fatalf("close downlink response body: %v", err)
	}
	// Force a downlink write immediately. Without this, the handler may not
	// discover a peer close until its periodic keepalive deadline, making the
	// cancellation assertion depend on the five-second idle interval.
	if _, err := virtualConn.Write([]byte("disconnect probe")); err != nil {
		t.Fatalf("queue downlink disconnect probe: %v", err)
	}

	select {
	case result := <-postResult:
		if result.err != nil {
			t.Fatalf("POST after downlink disconnect: %v", result.err)
		}
		if result.response == nil {
			t.Fatal("POST returned no response")
		}
		_ = result.response.Body.Close()
		if result.response.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST status = %d, want %d", result.response.StatusCode, http.StatusBadRequest)
		}
	case <-ctx.Done():
		t.Fatalf("paired POST did not terminate after downlink disconnect: %v", ctx.Err())
	}

	retireDeadline := time.NewTimer(2 * time.Second)
	defer retireDeadline.Stop()
	retireTicker := time.NewTicker(time.Millisecond)
	defer retireTicker.Stop()
	for {
		state.sessionsMu.RLock()
		remaining := state.activeV6Sessions[id]
		state.sessionsMu.RUnlock()
		if remaining == nil {
			break
		}
		select {
		case <-retireTicker.C:
		case <-retireDeadline.C:
			t.Fatal("downlink disconnect did not retire the active session")
		}
	}
	if virtualConn == nil {
		t.Fatal("session bridge connection was not captured")
	}
	if err := virtualConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("set bridge read deadline: %v", err)
	}
	var probe [1]byte
	if _, err := virtualConn.Read(probe[:]); err == nil {
		t.Fatal("retired stream left its virtual bridge readable")
	}
}
