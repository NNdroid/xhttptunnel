package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestV6PollFailureReplaysDownlinkWhenUplinkWasAlreadyAcked(t *testing.T) {
	if !v6PollFailureNeedsDownlinkReplay(&v6ConcurrentPollJob{seq: 0, end: 64}, 64) {
		t.Fatal("failed data Poll whose range was cumulatively ACKed must replay downlink")
	}
	if v6PollFailureNeedsDownlinkReplay(&v6ConcurrentPollJob{seq: 64, end: 128}, 64) {
		t.Fatal("failed data Poll with an unacknowledged range must retry its payload, not only replay downlink")
	}
	if !v6PollFailureNeedsDownlinkReplay(&v6ConcurrentPollJob{idle: true}, 0) {
		t.Fatal("failed empty Poll must replay downlink")
	}
}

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
	if controller.srtt != 100*time.Millisecond {
		t.Fatalf("congested samples inflated healthy SRTT baseline to %s", controller.srtt)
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
	select {
	case s.idleStarted <- call:
	default:
	}
	s.mu.Unlock()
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

type v6IdleCancelRetrySession struct {
	info V6SessionInfo

	idleStarted       chan int
	idleCanceled      chan struct{}
	firstDataStarted  chan struct{}
	secondDataStarted chan struct{}
	retryIdleStarted  chan struct{}
	releaseIdleCancel chan struct{}
	releaseFirstData  chan struct{}
	releaseSecondData chan struct{}

	mu        sync.Mutex
	idleCalls int
	closed    chan struct{}
	closeOnce sync.Once
}

func (s *v6IdleCancelRetrySession) Info() V6SessionInfo { return s.info }

func (s *v6IdleCancelRetrySession) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		s.mu.Lock()
		s.idleCalls++
		call := s.idleCalls
		s.mu.Unlock()
		select {
		case s.idleStarted <- call:
		default:
		}
		if call == 1 {
			return V6PollEnvelope{Seq: 0, Payload: []byte("down")}, nil
		}
		select {
		case <-ctx.Done():
			select {
			case s.idleCanceled <- struct{}{}:
			default:
			}
			<-s.releaseIdleCancel
			return V6PollEnvelope{}, ctx.Err()
		case <-s.closed:
			return V6PollEnvelope{}, context.Canceled
		}
	}
	if string(payload) == "aaaa" {
		select {
		case s.firstDataStarted <- struct{}{}:
		default:
		}
		select {
		case <-s.releaseFirstData:
			return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
		case <-ctx.Done():
			return V6PollEnvelope{}, ctx.Err()
		}
	}
	if string(payload) == "bbbb" {
		select {
		case s.secondDataStarted <- struct{}{}:
		default:
		}
		select {
		case <-s.releaseSecondData:
			return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
		case <-ctx.Done():
			return V6PollEnvelope{}, ctx.Err()
		}
	}
	return V6PollEnvelope{}, context.Canceled
}

func (s *v6IdleCancelRetrySession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		select {
		case s.retryIdleStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6IdleCancelRetrySession) CloseContext(context.Context) error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func TestV6PollCanceledIdleAlwaysRetriesNextDispatch(t *testing.T) {
	session := &v6IdleCancelRetrySession{
		info: V6SessionInfo{
			SessionID:                 "v6-idle-cancel-retry-test",
			ChunkSizeBytes:            4,
			WindowSizeBytes:           8,
			MaxConcurrentPollRequests: 2,
			MaxPollWorkers:            2,
			LongPollTimeout:           5 * time.Second,
		},
		idleStarted:       make(chan int, 4),
		idleCanceled:      make(chan struct{}, 1),
		firstDataStarted:  make(chan struct{}, 1),
		secondDataStarted: make(chan struct{}, 1),
		retryIdleStarted:  make(chan struct{}, 1),
		releaseIdleCancel: make(chan struct{}),
		releaseFirstData:  make(chan struct{}),
		releaseSecondData: make(chan struct{}),
		closed:            make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)

	// The first empty Poll returns a downlink chunk and grows the prefetch
	// target. The second empty Poll then parks beside the first uplink worker.
	for want := 1; want <= 2; want++ {
		select {
		case call := <-session.idleStarted:
			if call != want {
				t.Fatalf("idle Poll call = %d, want %d", call, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("idle Poll %d did not start", want)
		}
	}
	if _, err := conn.Write([]byte("aaaa")); err != nil {
		t.Fatalf("write first uplink chunk: %v", err)
	}
	select {
	case <-session.firstDataStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first uplink Poll did not start")
	}
	if _, err := conn.Write([]byte("bbbb")); err != nil {
		t.Fatalf("write second uplink chunk: %v", err)
	}
	select {
	case <-session.idleCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("idle Poll was not interrupted to make room for uplink")
	}

	// Let the first data request finish before the canceled idle request
	// reports its error. This empties the local write buffer before recovery
	// is processed, so the next request must itself carry PollRetry.
	close(session.releaseFirstData)
	select {
	case <-session.secondDataStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second uplink Poll did not start")
	}
	close(session.releaseIdleCancel)
	close(session.releaseSecondData)
	select {
	case <-session.retryIdleStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("next empty Poll did not use PollRetry after canceled idle response")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Poll conn: %v", err)
	}
}

type v6BorrowedPayloadRetrySession struct {
	info           V6SessionInfo
	idleStarted    chan struct{}
	firstPayload   chan string
	secondPayload  chan string
	retriedPayload chan string
}

func (s *v6BorrowedPayloadRetrySession) Info() V6SessionInfo { return s.info }

func (s *v6BorrowedPayloadRetrySession) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		select {
		case s.idleStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	switch string(payload) {
	case "aaaa":
		select {
		case s.firstPayload <- string(payload):
		default:
		}
		return V6PollEnvelope{}, errors.New("simulated lost Poll response")
	case "bbbb":
		select {
		case s.secondPayload <- string(payload):
		default:
		}
		return V6PollEnvelope{Ack: 0}, nil
	default:
		return V6PollEnvelope{}, errors.New("unexpected Poll payload")
	}
}

func (s *v6BorrowedPayloadRetrySession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	value := string(payload)
	select {
	case s.retriedPayload <- value:
	default:
	}
	if value == "aaaa" {
		return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
	}
	if value == "bbbb" {
		select {
		case s.secondPayload <- value:
		default:
		}
		return V6PollEnvelope{Ack: 0}, nil
	}
	return V6PollEnvelope{}, errors.New("unexpected retry payload")
}

func (s *v6BorrowedPayloadRetrySession) CloseContext(context.Context) error { return nil }

func TestV6ConcurrentPollRetryRetainsBorrowedSendBuffer(t *testing.T) {
	session := &v6BorrowedPayloadRetrySession{
		info: V6SessionInfo{
			SessionID:                 "v6-borrowed-payload-retry-test",
			ChunkSizeBytes:            4,
			WindowSizeBytes:           8,
			MaxConcurrentPollRequests: 2,
			MaxPollWorkers:            2,
			LongPollTimeout:           5 * time.Second,
		},
		idleStarted:    make(chan struct{}, 2),
		firstPayload:   make(chan string, 1),
		secondPayload:  make(chan string, 1),
		retriedPayload: make(chan string, 4),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	select {
	case <-session.idleStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial idle Poll did not start")
	}
	if _, err := conn.Write([]byte("aaaabbbb")); err != nil {
		t.Fatalf("write two uplink chunks: %v", err)
	}
	select {
	case got := <-session.firstPayload:
		if got != "aaaa" {
			t.Fatalf("first Poll payload = %q, want aaaa", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first data Poll did not start")
	}
	select {
	case got := <-session.secondPayload:
		if got != "bbbb" {
			t.Fatalf("second Poll payload = %q, want bbbb", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second data Poll did not start")
	}

	deadline := time.After(3 * time.Second)
	for {
		select {
		case got := <-session.retriedPayload:
			if got == "aaaa" {
				if err := conn.Close(); err != nil {
					t.Fatalf("close v6 Poll conn: %v", err)
				}
				return
			}
		case <-deadline:
			t.Fatal("lost first Poll payload was not retried intact")
		}
	}
}

type v6SerialPartialAckCall struct {
	seq     uint64
	payload string
	retry   bool
}

type v6SerialPartialAckSession struct {
	info        V6SessionInfo
	idleStarted chan struct{}
	dataCalls   chan v6SerialPartialAckCall
	mu          sync.Mutex
	dataCount   int
}

func (s *v6SerialPartialAckSession) Info() V6SessionInfo { return s.info }

func (s *v6SerialPartialAckSession) poll(ctx context.Context, seq uint64, payload []byte, retry bool) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		select {
		case s.idleStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	s.mu.Lock()
	s.dataCount++
	call := s.dataCount
	s.mu.Unlock()
	s.dataCalls <- v6SerialPartialAckCall{seq: seq, payload: string(payload), retry: retry}
	if call == 1 {
		// Simulate a target bridge that has accepted the request but has not
		// advanced its cumulative receive ACK yet.
		return V6PollEnvelope{Ack: seq}, nil
	}
	return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
}

func (s *v6SerialPartialAckSession) Poll(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, false)
}

func (s *v6SerialPartialAckSession) PollRetry(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, true)
}

func (s *v6SerialPartialAckSession) CloseContext(context.Context) error { return nil }

func TestV6SingleConcurrentPollResendsUnacknowledgedSuffix(t *testing.T) {
	session := &v6SerialPartialAckSession{
		info: V6SessionInfo{
			SessionID:                 "v6-serial-partial-ack-test",
			ChunkSizeBytes:            4,
			WindowSizeBytes:           16,
			MaxConcurrentPollRequests: 1,
			MaxPollWorkers:            1,
			LongPollTimeout:           5 * time.Second,
		},
		idleStarted: make(chan struct{}, 1),
		dataCalls:   make(chan v6SerialPartialAckCall, 2),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	select {
	case <-session.idleStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial idle Poll did not start")
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("data"))
		writeDone <- err
	}()

	select {
	case first := <-session.dataCalls:
		if first.payload != "data" || first.seq != 0 || !first.retry {
			t.Fatalf("first data Poll = %+v, want initial canceled-idle retry for full range", first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first data Poll did not start after interrupting idle Poll")
	}
	select {
	case second := <-session.dataCalls:
		if second.payload != "data" || second.seq != 0 || second.retry {
			t.Fatalf("second data Poll = %+v, want immediate normal Poll of unacknowledged range", second)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("single-slot scheduler parked an empty Poll instead of resending unacknowledged data")
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write after cumulative ACK: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not complete after cumulative ACK advanced")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Poll conn: %v", err)
	}
}

type v6ConcurrentPartialAckCall struct {
	seq     uint64
	payload string
	retry   bool
}

type v6ConcurrentPartialAckSession struct {
	info        V6SessionInfo
	idleStarted chan struct{}
	dataCalls   chan v6ConcurrentPartialAckCall
	mu          sync.Mutex
	dataCount   int
}

func (s *v6ConcurrentPartialAckSession) Info() V6SessionInfo { return s.info }

func (s *v6ConcurrentPartialAckSession) poll(ctx context.Context, seq uint64, payload []byte, retry bool) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		select {
		case s.idleStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	s.mu.Lock()
	s.dataCount++
	call := s.dataCount
	s.mu.Unlock()
	s.dataCalls <- v6ConcurrentPartialAckCall{seq: seq, payload: string(payload), retry: retry}
	if call == 1 {
		// Model a receiver that has not accepted this range yet. The HTTP
		// request succeeds, but its cumulative ACK remains at the range start.
		return V6PollEnvelope{Ack: seq}, nil
	}
	return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
}

func (s *v6ConcurrentPartialAckSession) Poll(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, false)
}

func (s *v6ConcurrentPartialAckSession) PollRetry(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, true)
}

func (s *v6ConcurrentPartialAckSession) CloseContext(context.Context) error { return nil }

func TestV6ConcurrentPollResendsUnacknowledgedSuffix(t *testing.T) {
	for _, concurrency := range []int{2, 4, 8} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			session := &v6ConcurrentPartialAckSession{
				info: V6SessionInfo{
					SessionID:      fmt.Sprintf("v6-concurrent-partial-ack-%d", concurrency),
					ChunkSizeBytes: 4,
					// Keep the flight window to one range so a later range
					// cannot accidentally advance the cumulative ACK over
					// the deliberately partial response.
					WindowSizeBytes:           4,
					MaxConcurrentPollRequests: concurrency,
					MaxPollWorkers:            concurrency,
					LongPollTimeout:           5 * time.Second,
				},
				idleStarted: make(chan struct{}, concurrency),
				dataCalls:   make(chan v6ConcurrentPartialAckCall, 4),
			}
			conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
			select {
			case <-session.idleStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("initial idle Poll did not start")
			}

			writeDone := make(chan error, 1)
			go func() {
				_, err := conn.Write([]byte("data"))
				writeDone <- err
			}()

			var first, second v6ConcurrentPartialAckCall
			select {
			case first = <-session.dataCalls:
			case <-time.After(2 * time.Second):
				t.Fatal("first data Poll did not start")
			}
			select {
			case second = <-session.dataCalls:
			case <-time.After(2 * time.Second):
				t.Fatal("partially acknowledged range was not retransmitted")
			}
			if first.seq != 0 || first.payload != "data" {
				t.Fatalf("first Poll = %+v, want sequence 0 payload data", first)
			}
			if second.seq != first.seq || second.payload != first.payload || second.retry {
				t.Fatalf("second Poll = %+v, want immediate normal resend of %q at sequence %d", second, first.payload, first.seq)
			}
			select {
			case err := <-writeDone:
				if err != nil {
					t.Fatalf("write after cumulative ACK: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("write did not complete after retransmission was acknowledged")
			}
			if err := conn.Close(); err != nil {
				t.Fatalf("close v6 Poll conn: %v", err)
			}
		})
	}
}

type v6ReorderedAckCall struct {
	seq     uint64
	payload string
	retry   bool
}

type v6ReorderedAckSession struct {
	info V6SessionInfo

	firstStarted  chan struct{}
	secondStarted chan struct{}
	calls         chan v6ReorderedAckCall
	releaseFirst  chan struct{}

	mu          sync.Mutex
	secondCount int
}

func (s *v6ReorderedAckSession) Info() V6SessionInfo { return s.info }

func (s *v6ReorderedAckSession) poll(ctx context.Context, seq uint64, payload []byte, retry bool) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	call := v6ReorderedAckCall{seq: seq, payload: string(payload), retry: retry}
	select {
	case s.calls <- call:
	case <-ctx.Done():
		return V6PollEnvelope{}, ctx.Err()
	}
	switch call.payload {
	case "aaaa":
		select {
		case s.firstStarted <- struct{}{}:
		default:
		}
		select {
		case <-s.releaseFirst:
			return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
		case <-ctx.Done():
			return V6PollEnvelope{}, ctx.Err()
		}
	case "bbbb":
		s.mu.Lock()
		s.secondCount++
		count := s.secondCount
		s.mu.Unlock()
		if count == 1 {
			select {
			case s.secondStarted <- struct{}{}:
			default:
			}
			return V6PollEnvelope{Ack: 0}, nil
		}
		return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
	default:
		return V6PollEnvelope{}, fmt.Errorf("unexpected payload %q", payload)
	}
}

func (s *v6ReorderedAckSession) Poll(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, false)
}

func (s *v6ReorderedAckSession) PollRetry(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	return s.poll(ctx, seq, payload, true)
}

func (s *v6ReorderedAckSession) CloseContext(context.Context) error { return nil }

func TestV6ConcurrentPollDefersLaterRangeRetryWhileEarlierRangeIsInFlight(t *testing.T) {
	session := &v6ReorderedAckSession{
		info: V6SessionInfo{
			SessionID:                 "v6-reordered-ack-test",
			ChunkSizeBytes:            4,
			WindowSizeBytes:           8,
			MaxConcurrentPollRequests: 2,
			MaxPollWorkers:            2,
			LongPollTimeout:           3 * time.Second,
		},
		firstStarted:  make(chan struct{}, 1),
		secondStarted: make(chan struct{}, 1),
		calls:         make(chan v6ReorderedAckCall, 8),
		releaseFirst:  make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("aaaabbbb"))
		writeDone <- err
	}()

	select {
	case <-session.firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("earlier uplink range did not start")
	}
	select {
	case <-session.secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("later uplink range did not complete out of order")
	}
	// Drain the two initial dispatch notifications before asserting that no
	// third call (the premature retry) is issued.
	for i := 0; i < 2; i++ {
		select {
		case <-session.calls:
		case <-time.After(time.Second):
			t.Fatal("missing initial Poll dispatch notification")
		}
	}

	select {
	case extra := <-session.calls:
		t.Fatalf("later range was retransmitted while earlier range remained in flight: %+v", extra)
	case <-time.After(100 * time.Millisecond):
	}

	close(session.releaseFirst)
	select {
	case retry := <-session.calls:
		if retry.seq != 4 || retry.payload != "bbbb" {
			t.Fatalf("post-ACK retry = %+v, want sequence 4 payload bbbb", retry)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("later range was not retried after earlier range advanced cumulative ACK")
	}

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write after reordered ACK recovery: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write did not complete after deferred retry was acknowledged")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Poll conn: %v", err)
	}
}

func TestV6PollRetryBlockerDeadlineUsesEarlierUnacknowledgedRange(t *testing.T) {
	started := time.Unix(100, 0)
	earlier := &v6ConcurrentPollJob{seq: 0, end: 4, dispatchedAt: started}
	later := &v6ConcurrentPollJob{seq: 4, end: 8}
	inFlight := map[*v6ConcurrentPollJob]struct{}{earlier: {}}

	deadline, blocked := v6PollRetryBlockerDeadline(later, inFlight, 0, 250*time.Millisecond)
	if !blocked {
		t.Fatal("later range should be blocked by earlier in-flight range")
	}
	if want := started.Add(250 * time.Millisecond); !deadline.Equal(want) {
		t.Fatalf("retry fallback deadline = %s, want %s", deadline, want)
	}
	if _, blocked := v6PollRetryBlockerDeadline(later, inFlight, 4, 250*time.Millisecond); blocked {
		t.Fatal("cumulatively ACKed earlier range must not block later retry")
	}
	delete(inFlight, earlier)
	if _, blocked := v6PollRetryBlockerDeadline(later, inFlight, 0, 250*time.Millisecond); blocked {
		t.Fatal("completed earlier range must not block later retry")
	}
}

type v6IdleInterruptSession struct {
	info        V6SessionInfo
	idleStarted chan struct{}
	firstData   chan struct{}
	secondData  chan struct{}
	releaseData chan struct{}
}

func (s *v6IdleInterruptSession) Info() V6SessionInfo { return s.info }

func (s *v6IdleInterruptSession) Poll(ctx context.Context, seq, _ uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		select {
		case s.idleStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	switch string(payload) {
	case "aaaa":
		select {
		case s.firstData <- struct{}{}:
		default:
		}
	case "bbbb":
		select {
		case s.secondData <- struct{}{}:
		default:
		}
	}
	select {
	case <-s.releaseData:
		return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
	case <-ctx.Done():
		return V6PollEnvelope{}, ctx.Err()
	}
}

func (s *v6IdleInterruptSession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6IdleInterruptSession) CloseContext(context.Context) error { return nil }

func TestV6ConcurrentPollInterruptsParkedIdleAfterFillingWorkerSlot(t *testing.T) {
	session := &v6IdleInterruptSession{
		info: V6SessionInfo{
			SessionID:                 "v6-idle-interrupt-test",
			ChunkSizeBytes:            4,
			WindowSizeBytes:           8,
			MaxConcurrentPollRequests: 2,
			MaxPollWorkers:            2,
			LongPollTimeout:           3 * time.Second,
		},
		idleStarted: make(chan struct{}, 1),
		firstData:   make(chan struct{}, 1),
		secondData:  make(chan struct{}, 1),
		releaseData: make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)

	select {
	case <-session.idleStarted:
	case <-time.After(time.Second):
		t.Fatal("initial idle Poll did not park")
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("aaaabbbb"))
		writeDone <- err
	}()

	select {
	case <-session.firstData:
	case <-time.After(time.Second):
		t.Fatal("first uplink chunk did not dispatch")
	}
	select {
	case <-session.secondData:
	case <-time.After(time.Second):
		t.Fatal("parked idle Poll was not interrupted after first uplink chunk filled worker slots")
	}

	close(session.releaseData)
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not finish")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 Poll conn: %v", err)
	}
}

func TestPollFailureThresholdRespectsBudgetAndBounds(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		want    int
	}{
		{name: "short", timeout: time.Second, want: pollFailureThresholdMax},
		{name: "normal", timeout: 45 * time.Second, want: 4},
		{name: "long", timeout: 90 * time.Second, want: pollFailureThresholdMin},
		{name: "unknown", timeout: 0, want: pollFailureThresholdMin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pollFailureThreshold(tc.timeout); got != tc.want {
				t.Fatalf("pollFailureThreshold(%s) = %d, want %d", tc.timeout, got, tc.want)
			}
		})
	}
}

func TestV6PollHTTPErrorClassification(t *testing.T) {
	cases := []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, errAuthRejected},
		{http.StatusProxyAuthRequired, errAuthRejected},
		{http.StatusForbidden, errTargetDenied},
		{http.StatusNotFound, errServerSessionGone},
		{http.StatusGone, errServerSessionGone},
		{http.StatusBadRequest, errV6PollRejected},
		{http.StatusMethodNotAllowed, errV6PollRejected},
		{http.StatusUpgradeRequired, errV6PollRejected},
	}
	for _, tc := range cases {
		err := classifyV6PollHTTPError(tc.status, errors.New("test response"))
		if !errors.Is(err, tc.want) {
			t.Errorf("status %d classified as %v, want errors.Is(_, %v)", tc.status, err, tc.want)
		}
		if got, ok := v6PollHTTPStatus(err); !ok || got != tc.status {
			t.Errorf("status extraction = (%d, %t), want (%d, true)", got, ok, tc.status)
		}
	}
}

func TestV6Poll429DoesNotReduceConcurrency(t *testing.T) {
	if v6PollFailureReducesConcurrency(classifyV6PollHTTPError(http.StatusTooManyRequests, errors.New("throttled"))) {
		t.Fatal("HTTP 429 must back off without immediately reducing active workers")
	}
	if !v6PollFailureReducesConcurrency(classifyV6PollHTTPError(http.StatusServiceUnavailable, errors.New("unavailable"))) {
		t.Fatal("HTTP 503 should remain eligible for congestion reduction")
	}
	if !v6PollFailureReducesConcurrency(errors.New("connection reset")) {
		t.Fatal("transport failures should remain eligible for congestion reduction")
	}
}
