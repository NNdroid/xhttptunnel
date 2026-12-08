package tunnel

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestClientOpenV6SessionAndAuthenticatedClose(t *testing.T) {
	psk := [pskSize]byte{0x91, 0x27, 0x44, 0xA3, 0x5C}
	state := newServerState(8)
	const basePath = "/tunnel"
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	closePath := v6CloseEndpointPath(basePath)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case handshakePath:
			state.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
		case confirmPath:
			state.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(ClientConfig{
		ServerURL: server.URL + basePath,
		PSK:       encodePSK(psk),
		ALPN:      "h1",
		MaxConns:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.OpenV6Session(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("open v6 session: %v", err)
	}
	if got := client.ActiveDials(); got != 1 {
		t.Fatalf("active dials = %d, want 1", got)
	}
	info := session.Info()
	if info.SessionID == "" || info.ProtocolVersion != 6 ||
		info.Target != "example.com:443" || info.Network != "tcp" {
		t.Fatalf("unexpected v6 session info: %+v", info)
	}
	idBytes, err := hex.DecodeString(info.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(idBytes)
	state.sessionsMu.RLock()
	active := state.activeV6Sessions[id]
	state.sessionsMu.RUnlock()
	if active == nil {
		t.Fatal("confirmed v6 session is absent on the server")
	}

	clientRecord, err := session.SealRecord(V6RecordData, []byte("client payload"))
	if err != nil {
		t.Fatalf("seal client record: %v", err)
	}
	recordType, plaintext, err := active.recordLayer.Open(clientRecord)
	if err != nil || recordType != v6RecordTypeData || string(plaintext) != "client payload" {
		t.Fatalf("server open: type=%d payload=%q err=%v", recordType, plaintext, err)
	}
	serverRecord, err := active.recordLayer.Seal(v6RecordTypeData, []byte("server payload"))
	if err != nil {
		t.Fatal(err)
	}
	serverRecordType, plaintext, err := session.OpenRecord(serverRecord)
	if err != nil || serverRecordType != V6RecordData || string(plaintext) != "server payload" {
		t.Fatalf("client open: type=%d payload=%q err=%v", serverRecordType, plaintext, err)
	}

	const closers = 8
	var wg sync.WaitGroup
	errs := make(chan error, closers)
	for i := 0; i < closers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- session.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent close: %v", err)
		}
	}
	state.sessionsMu.RLock()
	active = state.activeV6Sessions[id]
	state.sessionsMu.RUnlock()
	if active != nil {
		t.Fatal("authenticated close did not remove the active server session")
	}
	if got := client.ActiveDials(); got != 0 {
		t.Fatalf("active dials after close = %d, want 0", got)
	}
	if _, err := session.SealRecord(V6RecordData, []byte("after close")); err != errV6SessionClosed {
		t.Fatalf("SealRecord after close error = %v, want %v", err, errV6SessionClosed)
	}
}

func TestV6CloseHTTPRejectsUnauthenticatedRecordWithoutRemovingSession(t *testing.T) {
	psk := [pskSize]byte{0x31, 0x32, 0x33}
	state := newServerState(8)
	const basePath = "/tunnel"
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	closePath := v6CloseEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case handshakePath:
			state.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
		case confirmPath:
			state.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	_, _, sessionID, err := performV6NoiseHandshakeHTTP(
		context.Background(), server.Client(), server.URL, basePath,
		encodePSK(psk), "example.com:443", "tcp", testV6ClientOffer(),
	)
	if err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(sessionID[:])
	request, err := http.NewRequest(http.MethodPost, server.URL+closePath+"?"+v6TestRouteQuery(t, psk, http.MethodPost, closePath, sessionID), bytes.NewReader(make([]byte, v6CloseRecordBytes)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("close status = %d, want 401", response.StatusCode)
	}
	state.sessionsMu.RLock()
	active := state.activeV6Sessions[id]
	state.sessionsMu.RUnlock()
	if active == nil {
		t.Fatal("unauthenticated close removed the active session")
	}
}
