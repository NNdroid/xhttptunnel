package tunnel

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"testing"
)

func TestDeriveStreamFrameKeysBindsContextAndDirection(t *testing.T) {
	base, err := deriveStreamFrameKeys("shared secret", "session-1", "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(base.clientToServer, base.serverToClient) {
		t.Fatal("directional keys unexpectedly match")
	}
	changedSession, _ := deriveStreamFrameKeys("shared secret", "session-2", "tcp", "example.com:443")
	changedTarget, _ := deriveStreamFrameKeys("shared secret", "session-1", "tcp", "example.net:443")
	if bytes.Equal(base.clientToServer, changedSession.clientToServer) {
		t.Fatal("session ID was not bound to key")
	}
	if bytes.Equal(base.serverToClient, changedTarget.serverToClient) {
		t.Fatal("target was not bound to key")
	}
}

func TestAuthenticatedStreamFrameRoundTrip(t *testing.T) {
	keys, err := deriveStreamFrameKeys("secret", "session", "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("authenticated-payload"), 1024)
	wire, err := streamFrameBytesAuthenticatedInto(nil, 123, 456, payload, keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	var scratch []byte
	got, err := readStreamFrameAuthenticatedInto(bytes.NewReader(wire), &scratch, keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	if got.seq != 123 || got.ack != 456 || got.closed || !bytes.Equal(got.data, payload) {
		t.Fatalf("unexpected decoded frame: seq=%d ack=%d closed=%v payload=%d", got.seq, got.ack, got.closed, len(got.data))
	}
}

func TestAuthenticatedStreamFrameRejectsTamperingAndWrongDirection(t *testing.T) {
	keys, err := deriveStreamFrameKeys("secret", "session", "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := streamFrameBytesAuthenticatedInto(nil, 10, 20, []byte("payload"), keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]byte){
		"sequence":       func(b []byte) { b[7] ^= 1 },
		"ack":            func(b []byte) { b[15] ^= 1 },
		"payload length": func(b []byte) { b[19] ^= 1 },
		"padding length": func(b []byte) { b[21] ^= 1 },
		"payload":        func(b []byte) { b[len(b)-streamFrameAuthTagSize-1] ^= 1 },
		"tag":            func(b []byte) { b[len(b)-1] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(wire)
			mutate(bad)
			var scratch []byte
			if _, err := readStreamFrameAuthenticatedInto(bytes.NewReader(bad), &scratch, keys.clientToServer); err == nil {
				t.Fatal("tampered frame accepted")
			}
		})
	}
	var scratch []byte
	if _, err := readStreamFrameAuthenticatedInto(bytes.NewReader(wire), &scratch, keys.serverToClient); !errors.Is(err, errStreamFrameAuthentication) {
		t.Fatalf("wrong directional key: got %v", err)
	}
}

func TestAuthenticatedStreamCloseFrame(t *testing.T) {
	keys, err := deriveStreamFrameKeys("secret", "session", "tcp", "target")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := streamCloseFrameBytesAuthenticated(9, 11, keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	var scratch []byte
	got, err := readStreamFrameAuthenticatedInto(bytes.NewReader(wire), &scratch, keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	if !got.closed || got.seq != 9 || got.ack != 11 {
		t.Fatalf("unexpected close frame: %+v", got)
	}
}

func TestStreamUplinkRejectsUnauthenticatedFrameBeforeStateMutation(t *testing.T) {
	keys, err := deriveStreamFrameKeys("server-psk", "auth-session", "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := streamFrameBytesAuthenticatedInto(nil, 0, 0, []byte("must-not-be-delivered"), keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	wire[len(wire)-1] ^= 0x80
	vc := newMeekVirtualConn("auth-session", nil, nil, nil)
	namer := defaultHeaderNamer()
	r := httptest.NewRequest("POST", "http://example.test/stream", bytes.NewReader(wire))
	r.Header.Set(namer.name(slotNetwork), "tcp")
	r.Header.Set(namer.name(slotTarget), "example.com:443")
	serveStreamUplinkWithCred(httptest.NewRecorder(), r, newServerState(1), vc, "auth-session", requestCred{key: "server-psk", proto: offeredProtoVersion}, namer)
	if !vc.isClosed() {
		t.Fatal("session remained open after invalid frame MAC")
	}
	if got := vc.consumedUpSeq(); got != 0 {
		t.Fatalf("invalid frame advanced receive sequence to %d", got)
	}
}


func TestAuthenticatedStreamMACStateReuseAndLegacyProtocol(t *testing.T) {
	keys, err := deriveStreamFrameKeys("secret", "state-reuse", "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := newStreamFrameMACState(keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newStreamFrameMACState(keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}

	var wireScratch, readScratch []byte
	payloads := [][]byte{[]byte("first authenticated frame"), bytes.Repeat([]byte("second-"), 4096)}
	for i, payload := range payloads {
		wire, err := streamFrameBytesAuthenticatedWithState(wireScratch, uint64(i*100), uint64(i*10), payload, writer)
		if err != nil {
			t.Fatalf("write frame %d: %v", i, err)
		}
		got, err := readStreamFrameAuthenticatedWithState(bytes.NewReader(wire), &readScratch, reader)
		if err != nil {
			t.Fatalf("read frame %d with reused state: %v", i, err)
		}
		if got.seq != uint64(i*100) || got.ack != uint64(i*10) || !bytes.Equal(got.data, payload) {
			t.Fatalf("frame %d mismatch: seq=%d ack=%d payload=%d", i, got.seq, got.ack, len(got.data))
		}
		wireScratch = wire
	}

	legacyWriter, err := newLegacyStreamFrameMACState(keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	legacyReader, err := newLegacyStreamFrameMACState(keys.clientToServer)
	if err != nil {
		t.Fatal(err)
	}
	legacyWire, err := streamFrameBytesAuthenticatedWithState(nil, 7, 9, []byte("protocol-v4"), legacyWriter)
	if err != nil {
		t.Fatal(err)
	}
	legacyFrame, err := readStreamFrameAuthenticatedWithState(bytes.NewReader(legacyWire), &readScratch, legacyReader)
	if err != nil || string(legacyFrame.data) != "protocol-v4" {
		t.Fatalf("legacy protocol-v4 frame rejected: frame=%q err=%v", legacyFrame.data, err)
	}
	if got := selectStreamFrameAuthAlgorithm(streamFrameAuthAlgorithm + "," + streamFrameLegacyAuthAlgorithm); got != streamFrameAuthAlgorithm {
		t.Fatalf("new client capability selection = %q", got)
	}
	if got := selectStreamFrameAuthAlgorithm(""); got != streamFrameLegacyAuthAlgorithm {
		t.Fatalf("legacy client capability selection = %q", got)
	}
	if _, err := streamFrameAuthAlgorithmFromHeader(""); err == nil {
		t.Fatal("missing server-selected MAC algorithm accepted")
	}
	if _, err := streamFrameAuthAlgorithmFromHeader("unknown"); err == nil {
		t.Fatal("unknown server-selected MAC algorithm accepted")
	}
	if got, err := streamFrameAuthAlgorithmForUpload(""); err != nil || got != streamFrameLegacyAuthAlgorithm {
		t.Fatalf("legacy upload algorithm = %q, err=%v", got, err)
	}
}
