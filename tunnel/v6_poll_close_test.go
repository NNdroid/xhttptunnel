package tunnel

import (
	"context"
	"testing"
	"time"
)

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


func TestV6ActiveSessionCloseCancelsPollRequestContext(t *testing.T) {
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	active := &activeV6Session{lifetimeCtx: lifetimeCtx, cancelLifetime: cancelLifetime}
	requestCtx, cancelRequest := active.requestContext(context.Background())
	defer cancelRequest()

	active.cancelRequests()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("authenticated session close did not cancel the in-flight Poll context")
	}
}

func TestV6ActiveSessionRequestContextHonorsHTTPRequestCancellation(t *testing.T) {
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	defer cancelLifetime()
	active := &activeV6Session{lifetimeCtx: lifetimeCtx, cancelLifetime: cancelLifetime}
	parent, cancelParent := context.WithCancel(context.Background())
	requestCtx, cancelRequest := active.requestContext(parent)
	defer cancelRequest()

	cancelParent()
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("HTTP request cancellation did not cancel the Poll context")
	}
}
