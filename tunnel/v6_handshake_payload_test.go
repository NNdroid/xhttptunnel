package tunnel

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func testV6ClientOffer() sessionConfigOffer {
	return sessionConfigOffer{
		ProtocolVersion:        6,
		ChunkSizeBytes:         128000,
		WindowSizeBytes:        8 << 20,
		MaxPollWorkers:         8,
		LongPollTimeout:        15 * time.Second,
		Modes:                  []string{"stream", "poll"},
		PadBody:                true,
		EncryptRequestMetadata: true,
	}
}

func testV6ServerOffer() sessionConfigOffer {
	return sessionConfigOffer{
		ProtocolVersion:        6,
		ChunkSizeBytes:         256000,
		WindowSizeBytes:        16 << 20,
		MaxPollWorkers:         12,
		LongPollTimeout:        20 * time.Second,
		Modes:                  []string{"poll", "stream"},
		PadBody:                true,
		EncryptRequestMetadata: true,
	}
}

func TestV6ClientHandshakePayloadCanonicalRoundTrip(t *testing.T) {
	want := v6ClientHandshakePayload{
		Network: "tcp",
		Target:  "example.com:443",
		Offer:   testV6ClientOffer(),
	}
	encoded, err := marshalV6ClientHandshakePayload(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unmarshalV6ClientHandshakePayload(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Network != want.Network || got.Target != want.Target ||
		!equalV6SessionOffers(got.Offer, want.Offer) {
		t.Fatalf("round trip mismatch: got=%+v want=%+v", got, want)
	}
	if !bytes.Equal(encoded, mustMarshalV6ClientPayload(t, got)) {
		t.Fatal("client payload encoding is not canonical")
	}
}

func mustMarshalV6ClientPayload(t *testing.T, payload v6ClientHandshakePayload) []byte {
	t.Helper()
	encoded, err := marshalV6ClientHandshakePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestV6ServerHandshakePayloadAndNegotiationBinding(t *testing.T) {
	client := v6ClientHandshakePayload{
		Network: "udp",
		Target:  "[2001:db8::1]:5353",
		Offer:   testV6ClientOffer(),
	}
	serverOffer := testV6ServerOffer()
	config, err := negotiateV6SessionConfig(client.Offer, serverOffer)
	if err != nil {
		t.Fatal(err)
	}
	negotiated := configAsOffer(config)
	negotiated.ProtocolVersion = 6
	answer := v6ServerHandshakePayload{
		Network:     client.Network,
		Target:      client.Target,
		ServerOffer: serverOffer,
		Negotiated:  negotiated,
	}
	encoded, err := marshalV6ServerHandshakePayload(answer)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := unmarshalV6ServerHandshakePayload(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := validateV6ServerHandshakeAnswer(client, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if got != config {
		t.Fatalf("negotiated config mismatch: got=%+v want=%+v", got, config)
	}

	decoded.Target = "attacker.example:443"
	if _, err := validateV6ServerHandshakeAnswer(client, decoded); !errors.Is(err, errV6HandshakePayload) {
		t.Fatalf("changed target error = %v", err)
	}
	decoded.Target = client.Target
	decoded.Negotiated.Modes = []string{"poll"}
	if _, err := validateV6ServerHandshakeAnswer(client, decoded); !errors.Is(err, errV6HandshakePayload) {
		t.Fatalf("changed negotiated mode error = %v", err)
	}
}

func TestV6HandshakePayloadRejectsRoleVersionTrailingAndMalformedFields(t *testing.T) {
	payload := v6ClientHandshakePayload{
		Network: "tcp",
		Target:  "127.0.0.1:443",
		Offer:   testV6ClientOffer(),
	}
	encoded, err := marshalV6ClientHandshakePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"trailing": append(append([]byte(nil), encoded...), 0),
		"wrong-role": func() []byte {
			b := append([]byte(nil), encoded...)
			b[5] = v6HandshakeRoleServer
			return b
		}(),
		"wrong-version": func() []byte {
			b := append([]byte(nil), encoded...)
			b[6], b[7] = 0, 5
			return b
		}(),
		"wrong-network": func() []byte {
			b := append([]byte(nil), encoded...)
			b[8] = 9
			return b
		}(),
		"truncated": encoded[:len(encoded)-1],
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := unmarshalV6ClientHandshakePayload(input); !errors.Is(err, errV6HandshakePayload) {
				t.Fatalf("decode error = %v", err)
			}
		})
	}
}

func TestV6HandshakePayloadRequiresEncryptedRequestMetadata(t *testing.T) {
	offer := testV6ClientOffer()
	offer.EncryptRequestMetadata = false
	if _, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{Network: "tcp", Target: "host:443", Offer: offer}); !errors.Is(err, errV6HandshakePayload) {
		t.Fatalf("unencrypted metadata offer error = %v, want %v", err, errV6HandshakePayload)
	}
}

func TestV6HandshakePayloadRejectsInvalidOfferAndTarget(t *testing.T) {
	offer := testV6ClientOffer()
	offer.Modes = []string{"stream", "stream"}
	if _, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{Network: "tcp", Target: "host:443", Offer: offer}); err == nil {
		t.Fatal("duplicate modes accepted")
	}
	offer = testV6ClientOffer()
	if _, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{Network: "icmp", Target: "host:443", Offer: offer}); err == nil {
		t.Fatal("unsupported network accepted")
	}
	if _, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{Network: "tcp", Target: "bad target:443", Offer: offer}); err == nil {
		t.Fatal("whitespace in target accepted")
	}
}
