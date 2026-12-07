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

func TestV6PollHTTPBridgesAuthenticatedBytesBidirectionally(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x41, 0x42, 0x43}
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
			state.handleV6PollHTTP(w, r, pollPath, listener)
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath)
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
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+saltParam+"="+id, bytes.NewReader(make([]byte, v6RecordHeaderSize+v6RecordTagSize)))
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	state.handleV6PollHTTP(response, request, endpoint, &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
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
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+saltParam+"=51525300000000000000000000000000", nil)
	request.Body = io.NopCloser(probe)
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	state.handleV6PollHTTP(response, request, endpoint, &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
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
		state.handleV6PollHTTP(w, r, endpoint, &XHTTPListener{connCh: make(chan *XHTTPConn, 1)})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := newV6ClientSession(clientLayer, config, sessionID, "example.test:443", "tcp", server.Client(), server.URL, "/tunnel", "", nil)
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
