package tunnel

import (
	"context"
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
	want := currentMaxSendBufSize() + framePaddingBudget
	p := getSendBuf(want)
	if len(*p) < want || cap(*p) < want {
		t.Fatalf("receive buffer len/cap = %d/%d, want at least %d", len(*p), cap(*p), want)
	}
	safelyPutSendBuf(p)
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
