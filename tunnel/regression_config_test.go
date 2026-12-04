package tunnel

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
)

func TestDetectProtocolPlainHTTPAutoDefaultsToHTTP11(t *testing.T) {
	cfg := &DialConfig{ALPN: "auto"}
	got, err := detectProtocol(context.Background(), cfg, buildNextProtos(cfg.ALPN), false, "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if got != "http/1.1" {
		t.Fatalf("detectProtocol(auto, cleartext) = %q, want http/1.1", got)
	}
}

func TestDetectProtocolPlainHTTPExplicitH2UsesH2C(t *testing.T) {
	cfg := &DialConfig{ALPN: "h2"}
	got, err := detectProtocol(context.Background(), cfg, buildNextProtos(cfg.ALPN), false, "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	if got != "h2" {
		t.Fatalf("detectProtocol(h2, cleartext) = %q, want h2", got)
	}
}

func TestGetSendBufResizesAndIncludesPaddingHeadroom(t *testing.T) {
	want := currentMaxSendBufSize() + framePaddingBudget + 512*1000
	p := getSendBuf(want)
	if len(*p) < want || cap(*p) < want {
		t.Fatalf("receive buffer len/cap = %d/%d, want at least %d", len(*p), cap(*p), want)
	}
	safelyPutSendBuf(p)
}

func TestNewClientRejectsOutOfRangeChunkSize(t *testing.T) {
	_, err := NewClient(ClientConfig{
		ServerURL:   "http://127.0.0.1:8080/stream",
		PSK:         "regression-test-psk",
		ChunkSizeKB: 901,
	})
	if err == nil {
		t.Fatal("NewClient accepted chunk_size_kb=901")
	}
}

func TestValidateChunkSizeKB(t *testing.T) {
	for _, n := range []int{0, 16, 256, 900} {
		if err := ValidateChunkSizeKB(n); err != nil {
			t.Errorf("ValidateChunkSizeKB(%d): %v", n, err)
		}
	}
	for _, n := range []int{-1, 1, 15, 901, 1024} {
		if err := ValidateChunkSizeKB(n); err == nil {
			t.Errorf("ValidateChunkSizeKB(%d) unexpectedly succeeded", n)
		}
	}
}

type closeSignalBody struct{ closed atomic.Bool }

func (b *closeSignalBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *closeSignalBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestAcquireStreamUplinkPreemptsPreviousRequest(t *testing.T) {
	vc := newMeekVirtualConn("uplink-takeover", nil, nil, nil)
	defer vc.Close()

	oldCtx, oldCancel := context.WithCancel(context.Background())
	oldBody := &closeSignalBody{}
	oldTicket := vc.AcquireStreamUplink(oldBody, oldCancel)

	_, newCancel := context.WithCancel(context.Background())
	defer newCancel()
	newTicket := vc.AcquireStreamUplink(&closeSignalBody{}, newCancel)

	if oldCtx.Err() == nil {
		t.Fatal("previous uplink context was not cancelled")
	}
	if !oldBody.closed.Load() {
		t.Fatal("previous uplink request body was not closed")
	}
	if !vc.holdsStreamUplink(newTicket) {
		t.Fatal("replacement uplink does not own the session")
	}
	vc.ReleaseStreamUplink(oldTicket)
	if !vc.holdsStreamUplink(newTicket) {
		t.Fatal("displaced uplink cleared the replacement ticket")
	}
	vc.ReleaseStreamUplink(newTicket)
}

func TestReducedChunkSize(t *testing.T) {
	cases := []struct{ current, want int }{
		{900000, 450000},
		{32000, 16000},
		{16000, 16000},
		{8000, 8000},
	}
	for _, tc := range cases {
		if got := reducedChunkSize(tc.current); got != tc.want {
			t.Errorf("reducedChunkSize(%d) = %d, want %d", tc.current, got, tc.want)
		}
	}
}

func TestStreamFrameLimitAcceptsLargeChunkWithSmallLocalDefault(t *testing.T) {
	old := maxsendBufSize.Load()
	defer maxsendBufSize.Store(old)
	SetChunkSizeKB(16)

	payload := make([]byte, 512*1000)
	wire, err := streamFrameBytesInto(nil, 0, 0, payload)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := readStreamFrame(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("readStreamFrame rejected a supported 512KB chunk: %v", err)
	}
	if len(frame.data) != len(payload) {
		t.Fatalf("decoded payload length = %d, want %d", len(frame.data), len(payload))
	}
}
