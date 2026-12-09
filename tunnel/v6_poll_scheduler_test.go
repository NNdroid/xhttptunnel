package tunnel

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"
)

func TestV6PollConcurrencyControllerRequiresSustainedRTTInflation(t *testing.T) {
	controller := newV6PollConcurrencyController(8)
	controller.srtt = 100 * time.Millisecond
	controller.minRTT = 100 * time.Millisecond

	for i := 0; i < 2; i++ {
		controller.observeSuccess(600 * time.Millisecond)
		if controller.current != 8 {
			t.Fatalf("single RTT spike reduced concurrency to %d before sustained congestion", controller.current)
		}
	}
	controller.observeSuccess(600 * time.Millisecond)
	if controller.current != 4 {
		t.Fatalf("three sustained high-RTT samples left concurrency at %d, want 4", controller.current)
	}

	controller.observeSuccess(100 * time.Millisecond)
	if controller.current != 5 {
		t.Fatalf("healthy response did not additively recover concurrency: got %d, want 5", controller.current)
	}
}

func TestV6PollConcurrencyControllerFailureStillReducesImmediately(t *testing.T) {
	controller := newV6PollConcurrencyController(8)
	controller.observeFailure()
	if controller.current != 4 {
		t.Fatalf("concurrency after transport failure = %d, want 4", controller.current)
	}
	if controller.congestionSamples != 0 {
		t.Fatalf("congestion sample streak = %d, want reset", controller.congestionSamples)
	}
}

type v6DownlinkPrefetchSession struct {
	info V6SessionInfo

	mu             sync.Mutex
	idleCalls      int
	activeIdle     int
	maxActiveIdle  int
	canceledIdle   int
	idleStarted    chan int
	uplinkReceived chan []byte
	closed         chan struct{}
	closeOnce      sync.Once
}

func (s *v6DownlinkPrefetchSession) Info() V6SessionInfo { return s.info }

func (s *v6DownlinkPrefetchSession) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) > 0 {
		s.uplinkReceived <- append([]byte(nil), payload...)
		return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
	}

	s.mu.Lock()
	s.idleCalls++
	call := s.idleCalls
	s.activeIdle++
	if s.activeIdle > s.maxActiveIdle {
		s.maxActiveIdle = s.activeIdle
	}
	s.mu.Unlock()
	select {
	case s.idleStarted <- call:
	default:
	}
	if call == 1 {
		s.mu.Lock()
		s.activeIdle--
		s.mu.Unlock()
		return V6PollEnvelope{Seq: 0, Payload: bytes.Repeat([]byte("d"), 1024)}, nil
	}
	<-ctx.Done()
	s.mu.Lock()
	s.activeIdle--
	s.canceledIdle++
	s.mu.Unlock()
	return V6PollEnvelope{}, ctx.Err()
}

func (s *v6DownlinkPrefetchSession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6DownlinkPrefetchSession) CloseContext(context.Context) error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func TestV6PollConnPrefetchesDownlinkWithoutCancelingIdlePollForUplink(t *testing.T) {
	session := &v6DownlinkPrefetchSession{
		info: V6SessionInfo{
			SessionID:                 "v6-downlink-prefetch-test",
			ChunkSizeBytes:            1024,
			WindowSizeBytes:           1 << 20,
			MaxConcurrentPollRequests: 4,
			MaxPollWorkers:            4,
			LongPollTimeout:           time.Second,
		},
		idleStarted:    make(chan int, 8),
		uplinkReceived: make(chan []byte, 1),
		closed:         make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)

	for want := 1; want <= 3; want++ {
		select {
		case call := <-session.idleStarted:
			if call < want {
				t.Fatalf("idle Poll call = %d, want at least %d", call, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("downlink prefetch did not launch idle Poll %d", want)
		}
	}
	if _, err := conn.Write([]byte("uplink")); err != nil {
		t.Fatalf("queue uplink while prefetch requests are active: %v", err)
	}
	select {
	case got := <-session.uplinkReceived:
		if string(got) != "uplink" {
			t.Fatalf("uplink payload = %q, want uplink", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("uplink was blocked behind parked downlink prefetch requests")
	}

	session.mu.Lock()
	canceled := session.canceledIdle
	maxActive := session.maxActiveIdle
	session.mu.Unlock()
	if canceled != 0 {
		t.Fatalf("scheduler canceled %d idle polls despite free worker slots", canceled)
	}
	if maxActive < 2 {
		t.Fatalf("maximum concurrent idle Polls = %d, want at least 2", maxActive)
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Poll conn: %v", err)
	}
	select {
	case <-session.closed:
	case <-time.After(time.Second):
		t.Fatal("v6 session was not closed")
	}
}
