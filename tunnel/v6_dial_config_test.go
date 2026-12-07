package tunnel

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestV6ClientSessionOfferIsPollOnly(t *testing.T) {
	cfg := &DialConfig{Password: strings.Repeat("00", 32), StreamMode: "auto"}
	offer, err := v6ClientSessionOffer(cfg)
	if err != nil {
		t.Fatalf("v6ClientSessionOffer: %v", err)
	}
	if len(offer.Modes) != 1 || offer.Modes[0] != "poll" {
		t.Fatalf("v6 modes = %v, want [poll]", offer.Modes)
	}

	cfg.StreamMode = "stream"
	if _, err := v6ClientSessionOffer(cfg); err == nil {
		t.Fatal("v6 unexpectedly offered an unimplemented Stream data path")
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
