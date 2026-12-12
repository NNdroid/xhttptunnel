package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestV6StreamClientAdapterBridgesOneAuthenticatedGetPostPair(t *testing.T) {
	psk := [pskSize]byte{0x41, 0x42, 0x43, 0x44}
	encodedPSK := encodePSK(psk)
	state := newServerState(8)
	basePath := "/tunnel"
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1), expectedToken: encodedPSK}
	handler := buildSessionHandler(listener, state, basePath, encodedPSK, "")
	server := httptest.NewServer(handler)
	defer server.Close()

	targetRead := make(chan error, 1)
	targetWrite := make(chan error, 1)
	targetEOF := make(chan error, 1)
	go func() {
		targetConn := <-listener.connCh
		request := make([]byte, len("client bytes"))
		_, err := io.ReadFull(targetConn, request)
		if err == nil && !bytes.Equal(request, []byte("client bytes")) {
			err = io.ErrUnexpectedEOF
		}
		targetRead <- err
		if err == nil {
			_, err = targetConn.Write([]byte("server bytes"))
		}
		targetWrite <- err
		var probe [1]byte
		_, err = targetConn.Read(probe[:])
		targetEOF <- err
		_ = targetConn.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	offer := sessionConfigOffer{
		ProtocolVersion:        6,
		ChunkSizeBytes:         64 * 1024,
		WindowSizeBytes:        8 << 20,
		MaxPollWorkers:         2,
		LongPollTimeout:        5 * time.Second,
		Modes:                  []string{"stream"},
		PadBody:                true,
		EncryptRequestMetadata: true,
	}
	layer, negotiated, sessionID, err := performV6NoiseHandshakeHTTP(
		ctx, server.Client(), server.URL, basePath, encodedPSK,
		"example.test:443", "tcp", offer,
	)
	if err != nil {
		t.Fatalf("v6 Noise handshake: %v", err)
	}
	if negotiated.Mode != "stream" {
		t.Fatalf("negotiated mode = %q, want stream", negotiated.Mode)
	}
	session := newV6ClientSession(
		layer, negotiated, sessionID, "example.test:443", "tcp",
		server.Client(), server.URL, basePath, "", nil,
	)
	psk, err = decodePSK(encodedPSK)
	if err != nil {
		t.Fatal(err)
	}
	session.routeKey = deriveV6RouteKey(psk)
	conn, err := newV6StreamXHTTPConn(
		ctx, session, stringAddr("stream-local"), stringAddr("stream-remote"), zap.NewNop(),
	)
	if err != nil {
		t.Fatalf("open v6 Stream adapter: %v", err)
	}

	if n, err := conn.Write([]byte("client bytes")); err != nil || n != len("client bytes") {
		t.Fatalf("write client bytes = %d, %v", n, err)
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

	reply := make([]byte, len("server bytes"))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read server reply: %v", err)
	}
	if string(reply) != "server bytes" {
		t.Fatalf("server reply = %q, want %q", reply, "server bytes")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Stream connection: %v", err)
	}
	select {
	case err := <-targetEOF:
		if err != io.EOF {
			t.Fatalf("target uplink half-close = %v, want EOF", err)
		}
	case <-ctx.Done():
		t.Fatalf("target did not observe uplink half-close: %v", ctx.Err())
	}

	id := hex.EncodeToString(sessionID[:])
	retireDeadline := time.NewTimer(5 * time.Second)
	defer retireDeadline.Stop()
	retireTicker := time.NewTicker(10 * time.Millisecond)
	defer retireTicker.Stop()
	for {
		state.sessionsMu.RLock()
		active := state.activeV6Sessions[id]
		state.sessionsMu.RUnlock()
		if active == nil {
			break
		}
		select {
		case <-retireTicker.C:
		case <-retireDeadline.C:
			t.Fatal("v6 Stream close did not retire the active server session")
		}
	}
}
