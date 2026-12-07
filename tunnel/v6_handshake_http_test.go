package tunnel

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/flynn/noise"
)

func makeV6HandshakeRequest(t *testing.T, psk [pskSize]byte, basePath string, sessionID [16]byte, target, network string) (*http.Request, *noise.HandshakeState) {
	t.Helper()
	endpoint := v6HandshakeEndpointPath(basePath)
	prologue, err := buildV6NoisePrologue(v6NoiseContext{SessionID: sessionID, Path: endpoint})
	if err != nil {
		t.Fatal(err)
	}
	clientState, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{
		Network: network,
		Target:  target,
		Offer:   testV6ClientOffer(),
	})
	if err != nil {
		t.Fatal(err)
	}
	message, _, err := writeV6NoiseHandshakeMessage(clientState, payload, true)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+saltParam+"="+hex.EncodeToString(sessionID[:]), bytes.NewReader(message))
	request.Header.Set("Content-Type", "application/octet-stream")
	return request, clientState
}

func TestV6HandshakeHTTPCompletesNoiseAndStoresPendingSession(t *testing.T) {
	psk := [pskSize]byte{1, 2, 3}
	st := newServerState(8)
	basePath := "/tunnel"
	endpoint := v6HandshakeEndpointPath(basePath)
	sessionID := [16]byte{0xA1, 0xB2, 0xC3}
	request, clientState := makeV6HandshakeRequest(t, psk, basePath, sessionID, "example.com:443", "tcp")
	recorder := httptest.NewRecorder()
	st.handleV6HandshakeHTTP(recorder, request, endpoint, encodePSK(psk))
	if recorder.Code != http.StatusOK {
		t.Fatalf("handshake status = %d, body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("unexpected response headers: %v", recorder.Header())
	}
	serverPayloadBytes, clientStates, err := readV6NoiseHandshakeMessage(clientState, recorder.Body.Bytes(), true)
	if err != nil {
		t.Fatal(err)
	}
	serverPayload, err := unmarshalV6ServerHandshakePayload(serverPayloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	clientPayload := v6ClientHandshakePayload{
		Network: "tcp",
		Target:  "example.com:443",
		Offer:   testV6ClientOffer(),
	}
	if _, err := validateV6ServerHandshakeAnswer(clientPayload, serverPayload); err != nil {
		t.Fatal(err)
	}
	if clientStates.Send == nil || clientStates.Receive == nil {
		t.Fatal("client did not derive directional transport states")
	}

	st.sessionsMu.RLock()
	pending, ok := st.pendingV6Sessions[hex.EncodeToString(sessionID[:])]
	active := len(st.sessions)
	st.sessionsMu.RUnlock()
	if !ok || pending.recordLayer == nil || active != 0 {
		t.Fatalf("pending=%v active sessions=%d", ok, active)
	}
	if pending.target != "example.com:443" || pending.network != "tcp" ||
		pending.config.ProtocolVersion != 6 || !pending.expiresAt.After(time.Now()) {
		t.Fatalf("unexpected pending session: %+v", pending)
	}
}

func TestV6HandshakeHTTPRejectsWrongPSKAndDuplicateSessionID(t *testing.T) {
	clientPSK := [pskSize]byte{1, 2, 3}
	serverPSK := [pskSize]byte{4, 5, 6}
	st := newServerState(8)
	basePath := "/tunnel"
	endpoint := v6HandshakeEndpointPath(basePath)
	sessionID := [16]byte{0xD1}

	request, _ := makeV6HandshakeRequest(t, clientPSK, basePath, sessionID, "example.com:443", "tcp")
	first := httptest.NewRecorder()
	st.handleV6HandshakeHTTP(first, request, endpoint, encodePSK(serverPSK))
	if first.Code != http.StatusUnauthorized {
		t.Fatalf("wrong PSK status = %d, want 401", first.Code)
	}

	request, _ = makeV6HandshakeRequest(t, clientPSK, basePath, sessionID, "example.com:443", "tcp")
	accepted := httptest.NewRecorder()
	st.handleV6HandshakeHTTP(accepted, request, endpoint, encodePSK(clientPSK))
	if accepted.Code != http.StatusOK {
		t.Fatalf("valid handshake status = %d", accepted.Code)
	}
	request, _ = makeV6HandshakeRequest(t, clientPSK, basePath, sessionID, "example.com:443", "tcp")
	duplicate := httptest.NewRecorder()
	st.handleV6HandshakeHTTP(duplicate, request, endpoint, encodePSK(clientPSK))
	if duplicate.Code != http.StatusServiceUnavailable {
		t.Fatalf("duplicate session ID status = %d, want 503", duplicate.Code)
	}
}

func TestV6HandshakeLimiterBoundsPerSourceAndConcurrency(t *testing.T) {
	limiter := newV6HandshakeLimiter()
	now := time.Unix(100, 0)
	for i := 0; i < v6HandshakeRateLimit; i++ {
		if !limiter.acquire("192.0.2.1", now) {
			t.Fatalf("attempt %d unexpectedly rate limited", i)
		}
		limiter.release()
	}
	if limiter.acquire("192.0.2.1", now) {
		limiter.release()
		t.Fatal("per-source rate limit was not enforced")
	}
	if !limiter.acquire("192.0.2.1", now.Add(v6HandshakeRateWindow)) {
		t.Fatal("rate window did not reset")
	}
	limiter.release()

	acquired := 0
	for i := 0; i < v6HandshakeMaxConcurrent; i++ {
		source := fmt.Sprintf("198.51.100.%d", i+1)
		if !limiter.acquire(source, now.Add(2*time.Second)) {
			t.Fatalf("global slot %d unexpectedly unavailable", i)
		}
		acquired++
	}
	if limiter.acquire("203.0.113.1", now.Add(2*time.Second)) {
		limiter.release()
		t.Fatal("global concurrent Noise-work limit was not enforced")
	}
	for i := 0; i < acquired; i++ {
		limiter.release()
	}
}
