package tunnel

import (
	"bytes"
	"context"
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
	capsule, err := sealV6RouteCapsule(sessionID, http.MethodPost, endpoint, deriveV6RouteKey(psk))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, endpoint+"?"+saltParam+"="+capsule, bytes.NewReader(message))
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
	if first.Code != http.StatusBadRequest {
		t.Fatalf("wrong route-capsule PSK status = %d, want 400", first.Code)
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

func TestV6HandshakeLimiterFollowupsDoNotConsumePerSourceRateQuota(t *testing.T) {
	limiter := newV6HandshakeLimiter()
	now := time.Unix(200, 0)

	// Authenticated Confirm/Close requests are concurrency-bounded but do
	// not spend the quota intended to limit new unauthenticated handshakes.
	for i := 0; i < v6HandshakeRateLimit+4; i++ {
		if !limiter.acquireConcurrent() {
			t.Fatalf("follow-up request %d unexpectedly rejected", i+1)
		}
		limiter.release()
	}
	for i := 0; i < v6HandshakeRateLimit; i++ {
		if !limiter.acquire("192.0.2.55", now) {
			t.Fatalf("new handshake %d unexpectedly rate limited after follow-up traffic", i+1)
		}
		limiter.release()
	}
	if limiter.acquire("192.0.2.55", now) {
		limiter.release()
		t.Fatal("new handshake rate limit was not enforced")
	}
}

func TestV6HandshakeLimiterFollowupsRespectGlobalConcurrencyCap(t *testing.T) {
	limiter := newV6HandshakeLimiter()
	for i := 0; i < v6HandshakeMaxConcurrent; i++ {
		if !limiter.acquireConcurrent() {
			t.Fatalf("follow-up concurrency slot %d unexpectedly unavailable", i+1)
		}
	}
	if limiter.acquireConcurrent() {
		limiter.release()
		t.Fatal("follow-up work exceeded the global concurrency cap")
	}
	for i := 0; i < v6HandshakeMaxConcurrent; i++ {
		limiter.release()
	}
}

func TestV6NoiseHandshakeHTTPClientConfirmsAndProtectsRecords(t *testing.T) {
	psk := [pskSize]byte{0x51, 0x52, 0x53}
	st := newServerState(8)
	basePath := "/v6"
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc(handshakePath, func(w http.ResponseWriter, r *http.Request) {
		st.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
	})
	mux.HandleFunc(confirmPath, func(w http.ResponseWriter, r *http.Request) {
		st.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	clientLayer, negotiated, sessionID, err := performV6NoiseHandshakeHTTP(
		context.Background(), server.Client(), server.URL, basePath,
		encodePSK(psk), "example.com:443", "tcp", testV6ClientOffer(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if negotiated.ProtocolVersion != 6 {
		t.Fatalf("negotiated protocol = %d, want 6", negotiated.ProtocolVersion)
	}
	id := hex.EncodeToString(sessionID[:])
	st.sessionsMu.RLock()
	active, ok := st.activeV6Sessions[id]
	pendingCount := len(st.pendingV6Sessions)
	legacyActiveCount := len(st.sessions)
	st.sessionsMu.RUnlock()
	if !ok || active == nil || active.recordLayer == nil || pendingCount != 0 || legacyActiveCount != 0 {
		t.Fatalf("active=%v pending=%d legacy sessions=%d", ok, pendingCount, legacyActiveCount)
	}

	record, err := clientLayer.Seal(v6RecordTypeData, []byte("first application record"))
	if err != nil {
		t.Fatal(err)
	}
	recordType, plaintext, err := active.recordLayer.Open(record)
	if err != nil || recordType != v6RecordTypeData || string(plaintext) != "first application record" {
		t.Fatalf("server record open: type=%d payload=%q err=%v", recordType, plaintext, err)
	}
	reply, err := active.recordLayer.Seal(v6RecordTypeData, []byte("server response"))
	if err != nil {
		t.Fatal(err)
	}
	recordType, plaintext, err = clientLayer.Open(reply)
	if err != nil || recordType != v6RecordTypeData || string(plaintext) != "server response" {
		t.Fatalf("client record open: type=%d payload=%q err=%v", recordType, plaintext, err)
	}
}

func TestV6ConfirmRejectsAuthenticatedNonConfirmationRecord(t *testing.T) {
	psk := [pskSize]byte{0x61, 0x62, 0x63}
	st := newServerState(8)
	basePath := "/v6"
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc(handshakePath, func(w http.ResponseWriter, r *http.Request) {
		st.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
	})
	mux.HandleFunc(confirmPath, func(w http.ResponseWriter, r *http.Request) {
		st.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	sessionID, err := generateV6SessionID()
	if err != nil {
		t.Fatal(err)
	}
	request, clientState := makeV6HandshakeRequest(t, psk, basePath, sessionID, "example.com:443", "tcp")
	handshakeURL, err := v6HandshakeURL(server.URL, handshakePath, http.MethodPost, sessionID, deriveV6RouteKey(psk))
	if err != nil {
		t.Fatal(err)
	}
	request, err = http.NewRequest(http.MethodPost, handshakeURL, request.Body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := readV6HandshakeResponse(response, http.StatusOK, v6NoiseMaxMessage, true)
	if err != nil {
		t.Fatal(err)
	}
	_, states, err := readV6NoiseHandshakeMessage(clientState, answer, true)
	if err != nil {
		t.Fatal(err)
	}
	clientLayer, err := newV6RecordLayer(states.Send, states.Receive, sessionID, v6DirectionClientToServer, v6DirectionServerToClient)
	if err != nil {
		t.Fatal(err)
	}
	wrongFirstRecord, err := clientLayer.Seal(v6RecordTypeData, []byte(v6KeyConfirmPayload))
	if err != nil {
		t.Fatal(err)
	}
	confirmURL, err := v6HandshakeURL(server.URL, confirmPath, http.MethodPost, sessionID, deriveV6RouteKey(psk))
	if err != nil {
		t.Fatal(err)
	}
	confirmRequest, err := http.NewRequest(http.MethodPost, confirmURL, bytes.NewReader(wrongFirstRecord))
	if err != nil {
		t.Fatal(err)
	}
	confirmRequest.Header.Set("Content-Type", "application/octet-stream")
	confirmResponse, err := server.Client().Do(confirmRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = confirmResponse.Body.Close()
	if confirmResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong first record status = %d, want 401", confirmResponse.StatusCode)
	}
	st.sessionsMu.RLock()
	pendingCount := len(st.pendingV6Sessions)
	activeCount := len(st.activeV6Sessions)
	st.sessionsMu.RUnlock()
	if pendingCount != 0 || activeCount != 0 {
		t.Fatalf("wrong first record left pending=%d active=%d", pendingCount, activeCount)
	}
}

func TestRememberPendingV6SessionHonorsMaxSessionsAcrossActiveProtocols(t *testing.T) {
	st := newServerState(1)
	st.activeV6Sessions["already-active"] = &activeV6Session{
		remoteIP: "192.0.2.10",
	}
	if st.rememberPendingV6Session("new-pending", pendingV6Session{
		remoteIP: "192.0.2.11",
	}) {
		t.Fatal("pending v6 handshake reserved a slot after MaxSessions was reached")
	}
	if got := len(st.pendingV6Sessions); got != 0 {
		t.Fatalf("pending session count = %d, want 0", got)
	}

	st = newServerState(2)
	st.sessions["legacy-active"] = &meekVirtualConn{}
	if !st.rememberPendingV6Session("v6-pending", pendingV6Session{
		remoteIP: "192.0.2.12",
	}) {
		t.Fatal("pending v6 handshake should reserve the second available session slot")
	}
	if got := len(st.pendingV6Sessions); got != 1 {
		t.Fatalf("pending session count = %d, want 1", got)
	}
}

func TestRememberPendingV6SessionCountsV6BridgeOnceGlobally(t *testing.T) {
	st := newServerState(2)
	st.activeV6Sessions["v6-active"] = &activeV6Session{remoteIP: "192.0.2.19"}
	st.sessions["v6-active"] = &meekVirtualConn{remote: stringAddr("192.0.2.19:1234")}

	if !st.rememberPendingV6Session("v6-pending", pendingV6Session{remoteIP: "192.0.2.20"}) {
		t.Fatal("v6 bridge and active session must consume one global session slot, not two")
	}
}

func TestRememberPendingV6SessionCountsLogicalSessionsPerIP(t *testing.T) {
	const ip = "192.0.2.20"
	st := newServerState(32)
	st.maxPerIP = 2

	// The v6 session and its Stream bridge are two registry entries but one
	// logical session for admission purposes.
	st.activeV6Sessions["v6-active"] = &activeV6Session{remoteIP: ip}
	st.sessions["v6-active"] = &meekVirtualConn{remote: stringAddr(ip + ":1234")}

	if !st.rememberPendingV6Session("v6-pending-1", pendingV6Session{remoteIP: ip}) {
		t.Fatal("second logical session should fit under MaxSessionsPerIP=2")
	}
	if st.rememberPendingV6Session("v6-pending-2", pendingV6Session{remoteIP: ip}) {
		t.Fatal("third logical reservation should be rejected when one active plus one pending already fill the limit")
	}
}

func TestRememberPendingV6SessionPendingPerIPCapIsIndependent(t *testing.T) {
	const ip = "192.0.2.21"
	st := newServerState(32)
	for i := 0; i < v6HandshakePendingPerIPCap; i++ {
		id := fmt.Sprintf("pending-%d", i)
		if !st.rememberPendingV6Session(id, pendingV6Session{remoteIP: ip}) {
			t.Fatalf("pending reservation %d was rejected before the pending-only cap", i+1)
		}
	}
	if st.rememberPendingV6Session("pending-over-cap", pendingV6Session{remoteIP: ip}) {
		t.Fatal("pending reservation exceeded the per-IP in-progress handshake cap")
	}
}

func TestV6PollHandlerSlotLimitAllowsResponseTailOverlap(t *testing.T) {
	for _, tc := range []struct {
		workers int
		want    int
	}{
		{workers: 1, want: 2},
		{workers: 2, want: 4},
		{workers: 4, want: 8},
		{workers: 8, want: 12},
		{workers: 32, want: 36},
	} {
		if got := v6PollHandlerSlotLimit(tc.workers); got != tc.want {
			t.Errorf("v6PollHandlerSlotLimit(%d) = %d, want %d", tc.workers, got, tc.want)
		}
	}
}
