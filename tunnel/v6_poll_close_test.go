package tunnel

import "testing"

func TestV6PollOpenAcceptsAuthenticatedPeerClose(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	sessionID := [16]byte{0x71, 0x72, 0x73}
	session := newV6ClientSession(
		clientLayer,
		negotiatedSessionConfig{},
		sessionID,
		"example.test:443",
		"tcp",
		nil,
		"http://example.test",
		"/tunnel",
		"",
		nil,
	)
	record, err := serverLayer.Seal(v6RecordTypeClose, nil)
	if err != nil {
		t.Fatalf("seal peer Close: %v", err)
	}
	envelope, err := session.OpenPoll(record)
	if err != nil {
		t.Fatalf("open peer Close: %v", err)
	}
	if !envelope.Closed || envelope.Payload != nil {
		t.Fatalf("peer Close result = %+v, want Closed=true and no payload", envelope)
	}
}
