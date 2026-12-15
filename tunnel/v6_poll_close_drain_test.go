package tunnel

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

type v6ConcurrentCloseRaceSession struct {
	info V6SessionInfo

	mu            sync.Mutex
	idleCalls     int
	secondStarted chan struct{}
	thirdStarted  chan struct{}
	releaseClose  chan struct{}
	releaseData   chan struct{}
}

func (s *v6ConcurrentCloseRaceSession) Info() V6SessionInfo { return s.info }

func (s *v6ConcurrentCloseRaceSession) Poll(ctx context.Context, _, _ uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) != 0 {
		return V6PollEnvelope{}, context.Canceled
	}

	s.mu.Lock()
	s.idleCalls++
	call := s.idleCalls
	s.mu.Unlock()

	switch call {
	case 1:
		// A full-sized first response grows the adaptive downlink prefetch
		// target, causing two more Polls to be admitted concurrently.
		return V6PollEnvelope{Seq: 0, Payload: bytes.Repeat([]byte("a"), 512)}, nil
	case 2:
		close(s.secondStarted)
		select {
		case <-s.releaseClose:
			return V6PollEnvelope{Closed: true}, nil
		case <-ctx.Done():
			return V6PollEnvelope{}, ctx.Err()
		}
	case 3:
		close(s.thirdStarted)
		select {
		case <-s.releaseData:
			return V6PollEnvelope{Seq: 512, Payload: bytes.Repeat([]byte("b"), 512)}, nil
		case <-ctx.Done():
			return V6PollEnvelope{}, ctx.Err()
		}
	default:
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
}

func (s *v6ConcurrentCloseRaceSession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6ConcurrentCloseRaceSession) CloseContext(context.Context) error { return nil }

func TestV6ConcurrentPollDrainsInflightDownlinkBeforeClose(t *testing.T) {
	session := &v6ConcurrentCloseRaceSession{
		info: V6SessionInfo{
			SessionID:                 "v6-concurrent-close-drain-test",
			ChunkSizeBytes:            1024,
			WindowSizeBytes:           4096,
			MaxConcurrentPollRequests: 4,
			MaxPollWorkers:            4,
			LongPollTimeout:           5 * time.Second,
		},
		secondStarted: make(chan struct{}),
		thirdStarted:  make(chan struct{}),
		releaseClose:  make(chan struct{}),
		releaseData:   make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	defer conn.Close()

	first := bytes.Repeat([]byte("a"), 512)
	if _, err := io.ReadFull(conn, first); err != nil {
		t.Fatalf("read first downlink chunk: %v", err)
	}
	if !bytes.Equal(first, bytes.Repeat([]byte("a"), len(first))) {
		t.Fatal("first downlink chunk was corrupted")
	}

	select {
	case <-session.secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second concurrent Poll did not start")
	}
	select {
	case <-session.thirdStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("third concurrent Poll did not start")
	}

	// Deliver Close before the third Poll's already-admitted data response.
	close(session.releaseClose)
	if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	var probe [1]byte
	_, err := conn.Read(probe[:])
	if err == nil {
		t.Fatal("unexpected byte while the final in-flight response is blocked")
	}
	if timeout, ok := err.(interface{ Timeout() bool }); !ok || !timeout.Timeout() {
		t.Fatalf("connection terminated before draining the in-flight response: %v", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear read deadline: %v", err)
	}

	close(session.releaseData)
	second := make([]byte, 512)
	if _, err := io.ReadFull(conn, second); err != nil {
		t.Fatalf("read downlink data that raced with Close: %v", err)
	}
	if !bytes.Equal(second, bytes.Repeat([]byte("b"), len(second))) {
		t.Fatal("in-flight downlink data was corrupted")
	}
}
