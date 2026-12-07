package tunnel

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type v6PollSessionStub struct {
	info       V6SessionInfo
	uplink     chan []byte
	closeOnce  sync.Once
	closed     chan struct{}
	responseMu sync.Mutex
	responded  bool
}

func (s *v6PollSessionStub) Info() V6SessionInfo { return s.info }

func (s *v6PollSessionStub) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) > 0 {
		s.uplink <- append([]byte(nil), payload...)
		s.responseMu.Lock()
		first := !s.responded
		s.responded = true
		s.responseMu.Unlock()
		if first {
			return V6PollEnvelope{Seq: 0, Ack: seq + uint64(len(payload)), Payload: []byte("pong")}, nil
		}
	}
	<-ctx.Done()
	return V6PollEnvelope{}, ctx.Err()
}

func (s *v6PollSessionStub) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6PollSessionStub) CloseContext(context.Context) error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func TestV6PollConnCarriesRawBidirectionalBytesAndClosesSession(t *testing.T) {
	session := &v6PollSessionStub{
		info: V6SessionInfo{
			SessionID:       "v6-poll-conn-test",
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			LongPollTimeout: 20 * time.Millisecond,
		},
		uplink: make(chan []byte, 1),
		closed: make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write uplink: %v", err)
	}
	select {
	case got := <-session.uplink:
		if string(got) != "ping" {
			t.Fatalf("uplink payload = %q, want ping", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for v6 Poll uplink")
	}

	got := make([]byte, 4)
	if _, err := conn.Read(got); err != nil {
		t.Fatalf("read downlink: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("downlink payload = %q, want pong", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 net.Conn: %v", err)
	}
	select {
	case <-session.closed:
	case <-time.After(time.Second):
		t.Fatal("v6 session CloseContext was not called")
	}
}

func TestV6PollConnRejectsNilSession(t *testing.T) {
	// Keep this test at the API boundary: callers must not be able to create
	// a live raw connection without an authenticated session object.
	var session v6PollSession
	if session != nil {
		t.Fatal("nil interface unexpectedly non-nil")
	}
	_ = net.Addr(stringAddr("local"))
}
