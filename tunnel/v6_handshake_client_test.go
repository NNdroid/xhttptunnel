package tunnel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestPerformV6NoiseHandshakeHTTP exercises the client-side handshake helper
// against the real server handshake and confirmation handlers. It connects
// the isolated Noise/record tests to the complete HTTP handshake exchange.
func TestPerformV6NoiseHandshakeHTTP(t *testing.T) {
	const (
		basePath = "/tunnel"
		target   = "127.0.0.1:443"
		network  = "tcp"
	)
	psk := [pskSize]byte{0x91, 0x27, 0x44, 0xA3, 0x5C}
	state := newServerState(8)
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case handshakePath:
			state.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
		case confirmPath:
			state.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	recordLayer, negotiated, sessionID, err := performV6NoiseHandshakeHTTP(
		ctx, server.Client(), server.URL, basePath, encodePSK(psk),
		target, network, testV6ClientOffer(),
	)
	if err != nil {
		t.Fatalf("perform v6 handshake: %v", err)
	}
	if recordLayer == nil {
		t.Fatal("client returned a nil record layer")
	}
	if negotiated.ProtocolVersion != 6 {
		t.Fatalf("negotiated protocol version = %d, want 6", negotiated.ProtocolVersion)
	}

	id := fmt.Sprintf("%x", sessionID[:])
	state.sessionsMu.RLock()
	_, pending := state.pendingV6Sessions[id]
	active := state.activeV6Sessions[id]
	state.sessionsMu.RUnlock()
	if pending {
		t.Fatal("confirmed session remained pending")
	}
	if active == nil {
		t.Fatal("server did not promote the confirmed session")
	}
	if active.target != target || active.network != network {
		t.Fatalf("active session binding = %s/%s, want %s/%s", active.target, active.network, target, network)
	}

	// Verify that the client received the matching directional transport
	// keys, rather than merely observing a successful HTTP status.
	plain := []byte("v6-client-data-path-smoke")
	record, err := recordLayer.Seal(v6RecordTypeData, plain)
	if err != nil {
		t.Fatalf("seal client record: %v", err)
	}
	recordType, opened, err := active.recordLayer.Open(record)
	if err != nil {
		t.Fatalf("server open client record: %v", err)
	}
	if recordType != v6RecordTypeData || string(opened) != string(plain) {
		t.Fatalf("server opened type=%d payload=%q", recordType, opened)
	}
}
