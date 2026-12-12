package tunnel

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func offer(chunkKB, windowMB, workers int, timeout time.Duration, modes ...string) sessionConfigOffer {
	return sessionConfigOffer{
		ProtocolVersion: offeredProtoVersion,
		ChunkSizeBytes:  chunkKB * 1000,
		WindowSizeBytes: int64(windowMB) << 20,
		MaxPollWorkers:  workers,
		LongPollTimeout: timeout,
		Modes:           modes,
		PadBody:         true,
	}
}

func TestNegotiateSessionConfig(t *testing.T) {
	tests := []struct {
		name           string
		client, server sessionConfigOffer
		want           negotiatedSessionConfig
	}{
		{
			name:   "client chunk larger",
			client: offer(256, 16, 16, 10*time.Second, "stream", "poll"),
			server: offer(128, 8, 8, 5*time.Second, "stream", "poll"),
			want: negotiatedSessionConfig{
				ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 128000,
				WindowSizeBytes: 8 << 20, MaxPollWorkers: 8,
				LongPollTimeout: 5 * time.Second, Mode: "stream", PadBody: true,
			},
		},
		{
			name:   "server chunk larger",
			client: offer(128, 8, 8, 10*time.Second, "poll", "stream"),
			server: offer(256, 16, 16, 3*time.Second, "stream", "poll"),
			want: negotiatedSessionConfig{
				ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 128000,
				WindowSizeBytes: 8 << 20, MaxPollWorkers: 8,
				LongPollTimeout: 3 * time.Second, Mode: "poll", PadBody: true,
			},
		},
		{
			name:   "padding requires both peers",
			client: offer(256, 8, 8, 5*time.Second, "poll"),
			server: func() sessionConfigOffer {
				o := offer(256, 8, 8, 5*time.Second, "poll")
				o.PadBody = false
				return o
			}(),
			want: negotiatedSessionConfig{
				ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 256000,
				WindowSizeBytes: 8 << 20, MaxPollWorkers: 8,
				LongPollTimeout: 5 * time.Second, Mode: "poll", PadBody: false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := negotiateSessionConfig(tt.client, tt.server)
			if err != nil {
				t.Fatalf("negotiateSessionConfig: %v", err)
			}
			if got != tt.want {
				t.Fatalf("negotiated config = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestNewServerSeparatesV6AndLegacyPollLimits(t *testing.T) {
	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	server, err := NewServer(ServerConfig{
		Listen:                    "tcp://127.0.0.1:0",
		PSK:                       encodePSK(psk),
		MaxUploadsPerSession:      2,
		MaxConcurrentPollRequests: 1,
	})
	if err != nil {
		t.Fatalf("NewServer with independent Poll limits: %v", err)
	}
	defer server.Close()
	if got := server.state.maxUploadsPerSession; got != 2 {
		t.Fatalf("legacy Poll handler limit = %d, want 2", got)
	}
	if got := server.state.maxV6PollRequestsPerSession; got != 1 {
		t.Fatalf("v6 Poll request limit = %d, want 1", got)
	}
	if got := server.state.serverSessionOffer().MaxPollWorkers; got != 1 {
		t.Fatalf("v6 negotiated Poll offer = %d, want 1", got)
	}
}

func TestV6ClientChunkAndWindowRequestsAreCappedByServer(t *testing.T) {
	client := offer(900, 16, 8, 5*time.Second, "poll")
	client.ProtocolVersion = 6
	client.EncryptRequestMetadata = true
	server := offer(512, 8, 32, 5*time.Second, "stream", "poll")
	server.ProtocolVersion = 6
	server.EncryptRequestMetadata = true

	got, err := negotiateV6SessionConfig(client, server)
	if err != nil {
		t.Fatalf("negotiateV6SessionConfig: %v", err)
	}
	if got.ChunkSizeBytes != 512*1000 || got.WindowSizeBytes != 8<<20 {
		t.Fatalf("negotiated chunk/window = %d/%d, want %d/%d",
			got.ChunkSizeBytes, got.WindowSizeBytes, 512*1000, 8<<20)
	}

	client.ChunkSizeBytes = 128 * 1000
	client.WindowSizeBytes = 4 << 20
	got, err = negotiateV6SessionConfig(client, server)
	if err != nil {
		t.Fatalf("negotiateV6SessionConfig with lower client requests: %v", err)
	}
	if got.ChunkSizeBytes != 128*1000 || got.WindowSizeBytes != 4<<20 {
		t.Fatalf("negotiated lower client request = %d/%d, want %d/%d",
			got.ChunkSizeBytes, got.WindowSizeBytes, 128*1000, 4<<20)
	}
}

func TestV6PollConcurrencyIsClientRequestedAndServerCapped(t *testing.T) {
	client := offer(256, 8, 24, 5*time.Second, "poll")
	client.ProtocolVersion = 6
	client.EncryptRequestMetadata = true
	server := offer(256, 8, 8, 5*time.Second, "stream", "poll")
	server.ProtocolVersion = 6
	server.EncryptRequestMetadata = true

	got, err := negotiateV6SessionConfig(client, server)
	if err != nil {
		t.Fatalf("negotiateV6SessionConfig: %v", err)
	}
	if got.MaxPollWorkers != 8 {
		t.Fatalf("negotiated Poll concurrency = %d, want server ceiling 8", got.MaxPollWorkers)
	}
	client.MaxPollWorkers = 1
	got, err = negotiateV6SessionConfig(client, server)
	if err != nil {
		t.Fatalf("negotiateV6SessionConfig with serial client: %v", err)
	}
	if got.MaxPollWorkers != 1 {
		t.Fatalf("negotiated Poll concurrency = %d, want client request 1", got.MaxPollWorkers)
	}
}

func TestNewServerV6PollCeilingDefaultsIndependentlyOfLegacyLimit(t *testing.T) {
	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	server, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0", PSK: encodePSK(psk),
		MaxUploadsPerSession: 2,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer server.Close()
	if got := server.state.maxUploadsPerSession; got != 2 {
		t.Fatalf("legacy Poll limit = %d, want 2", got)
	}
	if got := server.state.maxV6PollRequestsPerSession; got != maxPollWorkersLimit {
		t.Fatalf("v6 Poll ceiling = %d, want protocol maximum %d", got, maxPollWorkersLimit)
	}
	if got := server.state.serverSessionOffer().MaxPollWorkers; got != maxPollWorkersLimit {
		t.Fatalf("server v6 offer = %d, want %d", got, maxPollWorkersLimit)
	}
}

func TestDefaultServerStateV6PollCeiling(t *testing.T) {
	st := newServerState(8)
	defer st.stop()
	if got := st.maxV6PollRequestsPerSession; got != maxPollWorkersLimit {
		t.Fatalf("default server-state v6 Poll ceiling = %d, want %d", got, maxPollWorkersLimit)
	}
}

func TestNewServerUsesExplicitChunkAndWindowCeilings(t *testing.T) {
	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	server, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0", PSK: encodePSK(psk),
		MaxChunkSizeKB: 512, MaxWindowSizeMB: 16,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer server.Close()
	offer := server.state.serverSessionOffer()
	if offer.ChunkSizeBytes != 512*1000 || offer.WindowSizeBytes != 16<<20 {
		t.Fatalf("server ceilings = %d/%d, want %d/%d",
			offer.ChunkSizeBytes, offer.WindowSizeBytes, 512*1000, 16<<20)
	}
}

func TestNewServerUsesExplicitV6PollCeiling(t *testing.T) {
	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	server, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0", PSK: encodePSK(psk),
		MaxPollRequestsPerSession: 4,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer server.Close()
	if got := server.state.maxV6PollRequestsPerSession; got != 4 {
		t.Fatalf("v6 Poll ceiling = %d, want 4", got)
	}
}

func TestV6PollConcurrencyControllerAIMDAndRTT(t *testing.T) {
	controller := newV6PollConcurrencyController(8)
	if controller.current != 8 {
		t.Fatalf("initial concurrency = %d, want negotiated ceiling 8", controller.current)
	}
	controller.observeSuccess(20 * time.Millisecond)
	controller.observeSuccess(20 * time.Millisecond)
	if controller.current != 8 {
		t.Fatalf("successful requests exceeded/changed the ceiling: got %d", controller.current)
	}
	controller.observeSuccess(100 * time.Millisecond)
	if controller.current != 8 {
		t.Fatalf("single RTT spike reduced concurrency: got %d, want 8", controller.current)
	}
	controller.observeSuccess(100 * time.Millisecond)
	if controller.current != 8 {
		t.Fatalf("two RTT spikes reduced concurrency: got %d, want 8", controller.current)
	}
	controller.observeSuccess(100 * time.Millisecond)
	if controller.current != 4 {
		t.Fatalf("three sustained RTT spikes did not halve concurrency: got %d, want 4", controller.current)
	}
	controller.observeFailure()
	if controller.current != 2 {
		t.Fatalf("failure did not halve concurrency to 2: got %d", controller.current)
	}
	for i := 0; i < 20; i++ {
		controller.observeSuccess(20 * time.Millisecond)
	}
	if controller.current != 8 {
		t.Fatalf("concurrency = %d, want negotiated ceiling 8", controller.current)
	}
}

func TestNegotiateSessionConfigRejectsInvalidOffers(t *testing.T) {
	valid := offer(256, 8, 8, 5*time.Second, "stream", "poll")
	tests := []struct {
		name           string
		client, server sessionConfigOffer
	}{
		{
			name: "protocol mismatch",
			client: func() sessionConfigOffer {
				o := valid
				o.ProtocolVersion++
				return o
			}(),
			server: valid,
		},
		{
			name: "invalid chunk",
			client: func() sessionConfigOffer {
				o := valid
				o.ChunkSizeBytes = 1
				return o
			}(),
			server: valid,
		},
		{
			name: "invalid window",
			client: func() sessionConfigOffer {
				o := valid
				o.WindowSizeBytes = -1
				return o
			}(),
			server: valid,
		},
		{
			name: "invalid workers",
			client: func() sessionConfigOffer {
				o := valid
				o.MaxPollWorkers = maxPollWorkersLimit + 1
				return o
			}(),
			server: valid,
		},
		{
			name:   "no common mode",
			client: offer(256, 8, 8, 5*time.Second, "stream"),
			server: offer(256, 8, 8, 5*time.Second, "poll"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := negotiateSessionConfig(tt.client, tt.server); err == nil {
				t.Fatal("expected negotiation error")
			}
		})
	}
}

func TestSessionConfigOfferRoundTripAndAuthentication(t *testing.T) {
	original := offer(384, 16, 12, 7*time.Second, "stream", "poll")
	payload, err := marshalSessionOffer(original)
	if err != nil {
		t.Fatalf("marshalSessionOffer: %v", err)
	}
	decoded, err := unmarshalSessionOffer(payload)
	if err != nil {
		t.Fatalf("unmarshalSessionOffer: %v", err)
	}
	if len(decoded.Modes) != len(original.Modes) || decoded.Modes[0] != original.Modes[0] || decoded.Modes[1] != original.Modes[1] {
		t.Fatalf("mode preference order changed: got %v want %v", decoded.Modes, original.Modes)
	}
	if decoded.ChunkSizeBytes != original.ChunkSizeBytes || decoded.WindowSizeBytes != original.WindowSizeBytes ||
		decoded.MaxPollWorkers != original.MaxPollWorkers || decoded.LongPollTimeout != original.LongPollTimeout || decoded.PadBody != original.PadBody {
		t.Fatalf("round-trip changed offer: got %+v want %+v", decoded, original)
	}
	sig := sessionConfigMAC("unit-test-psk", "session-123", payload)
	if !verifySessionConfigMAC("unit-test-psk", "session-123", payload, sig) {
		t.Fatal("valid session config MAC was rejected")
	}
	if verifySessionConfigMAC("wrong-psk", "session-123", payload, sig) {
		t.Fatal("MAC verified with wrong PSK")
	}
	if verifySessionConfigMAC("unit-test-psk", "other-session", payload, sig) {
		t.Fatal("MAC verified for a different session")
	}
	if verifySessionConfigMAC("unit-test-psk", "session-123", payload+"A", sig) {
		t.Fatal("MAC verified after offer tampering")
	}
}

func TestUnmarshalSessionOfferRejectsMalformedAndNonCanonicalValues(t *testing.T) {
	valid, err := marshalSessionOffer(offer(256, 8, 8, 5*time.Second, "poll"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "!", valid + "A", "eA", string(make([]byte, 513))} {
		t.Run(value, func(t *testing.T) {
			if _, err := unmarshalSessionOffer(value); err == nil {
				t.Fatalf("expected malformed offer rejection for %q", value)
			}
		})
	}
}

func TestValidateSessionOfferRejectsDuplicateModesAndSubsecondTimeout(t *testing.T) {
	duplicate := offer(256, 8, 8, 5*time.Second, "poll", "poll")
	if err := validateSessionOffer(duplicate); err == nil {
		t.Fatal("duplicate modes must be rejected")
	}
	subsecond := offer(256, 8, 8, 500*time.Millisecond, "poll")
	if err := validateSessionOffer(subsecond); err == nil {
		t.Fatal("sub-second long-poll timeout must be rejected")
	}
}

// A reconnect reuses the original authenticated config confirmation. The
// server may have lost both its active session and the pending offer after a
// kick/restart, so it must revalidate the signed result against current limits
// and restore the pending config rather than rejecting every subsequent poll.
func TestConfirmSessionConfigRestoresAfterSessionRecreation(t *testing.T) {
	st := newServerState(8)
	defer st.stop()
	serverOffer := st.serverSessionOffer()
	config, err := negotiateSessionConfig(serverOffer, serverOffer)
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "recreated-session"
	const psk = "reconnect-psk"
	payload, signature, err := sessionConfigProof(psk, sessionID, config)
	if err != nil {
		t.Fatal(err)
	}
	namer := deriveHeaderNamer(psk, sessionID)
	req := httptest.NewRequest(http.MethodPost, "http://example.test/stream?"+saltParam+"="+sessionID, nil)
	req.Header.Set(namer.name(slotSessionConfigAnswer), payload)
	req.Header.Set(namer.name(slotSessionConfigAnswerMAC), signature)
	cred := requestCred{key: psk, proto: offeredProtoVersion}

	if status := st.confirmSessionConfig(sessionID, req, cred, namer); status != 0 {
		t.Fatalf("initial confirmation status = %d", status)
	}
	st.sessionsMu.Lock()
	delete(st.pendingSessionConfigs, sessionID) // consumed by initial session admission
	st.sessionsMu.Unlock()

	if status := st.confirmSessionConfig(sessionID, req, cred, namer); status != 0 {
		t.Fatalf("reconfirmation after session loss status = %d, want 0", status)
	}
	st.sessionsMu.RLock()
	pending, ok := st.pendingSessionConfigs[sessionID]
	st.sessionsMu.RUnlock()
	if !ok || !pending.confirmed || pending.config != config {
		t.Fatalf("restored pending config = %+v, exists=%v", pending, ok)
	}
}

func TestConfirmSessionConfigRejectsResultOutsideCurrentServerLimits(t *testing.T) {
	st := newServerState(8)
	defer st.stop()
	const sessionID = "incompatible-session"
	const psk = "reconnect-psk"
	// This is internally valid, but deliberately exceeds the server's actual
	// chunk/window/worker offer and therefore cannot be re-admitted.
	clientOffer := offer(900, 64, maxPollWorkersLimit, 60*time.Second, "poll")
	config, err := negotiateSessionConfig(clientOffer, clientOffer)
	if err != nil {
		t.Fatal(err)
	}
	payload, signature, err := sessionConfigProof(psk, sessionID, config)
	if err != nil {
		t.Fatal(err)
	}
	namer := deriveHeaderNamer(psk, sessionID)
	req := httptest.NewRequest(http.MethodPost, "http://example.test/stream?"+saltParam+"="+sessionID, nil)
	req.Header.Set(namer.name(slotSessionConfigAnswer), payload)
	req.Header.Set(namer.name(slotSessionConfigAnswerMAC), signature)
	cred := requestCred{key: psk, proto: offeredProtoVersion}
	if status := st.confirmSessionConfig(sessionID, req, cred, namer); status != http.StatusBadRequest {
		t.Fatalf("incompatible confirmation status = %d, want %d", status, http.StatusBadRequest)
	}
}
