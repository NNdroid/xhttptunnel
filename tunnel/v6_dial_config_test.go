package tunnel

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestV6ClientSessionOfferRespectsExplicitTransportMode(t *testing.T) {
	cfg := &DialConfig{Password: strings.Repeat("00", 32), StreamMode: "auto"}
	offer, err := v6ClientSessionOffer(cfg)
	if err != nil {
		t.Fatalf("v6ClientSessionOffer: %v", err)
	}
	if len(offer.Modes) != 1 || offer.Modes[0] != "poll" {
		t.Fatalf("v6 modes = %v, want [poll]", offer.Modes)
	}

	cfg.StreamMode = "stream"
	streamOffer, err := v6ClientSessionOffer(cfg)
	if err != nil {
		t.Fatalf("v6ClientSessionOffer stream: %v", err)
	}
	if len(streamOffer.Modes) != 1 || streamOffer.Modes[0] != "stream" {
		t.Fatalf("v6 stream modes = %v, want [stream]", streamOffer.Modes)
	}
}

func TestDialXHTTPProtocolV6RejectsNonCanonicalPSKBeforeTransport(t *testing.T) {
	serverURL, _ := url.Parse("https://example.test/tunnel")
	_, err := DialXHTTP(context.Background(), serverURL, &DialConfig{
		ProtocolVersion: 6,
		Password:        "not-a-32-byte-key",
	}, "example.test:443", "tcp")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "psk") {
		t.Fatalf("DialXHTTP v6 invalid PSK error = %v, want strict PSK validation", err)
	}
}

func TestNewClientV6RequiresCanonicalPSK(t *testing.T) {
	_, err := NewClient(ClientConfig{
		ServerURL:       "https://example.test/tunnel",
		PSK:             "legacy-passphrase",
		ProtocolVersion: 6,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "psk") {
		t.Fatalf("NewClient v6 invalid PSK error = %v, want strict PSK validation", err)
	}
}

func TestNewClientV6AcceptsExplicitStreamMode(t *testing.T) {
	client, err := NewClient(ClientConfig{
		ServerURL:       "https://example.test/tunnel",
		PSK:             strings.Repeat("00", 32),
		ProtocolVersion: 6,
		StreamMode:      "stream",
	})
	if err != nil {
		t.Fatalf("NewClient v6 StreamMode=stream: %v", err)
	}
	_ = client.Close()
}
