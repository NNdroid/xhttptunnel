package tunnel

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

func TestWindowValidationAndClientIsolation(t *testing.T) {
	for _, mb := range []int{-1, 65} {
		if _, err := NewClient(ClientConfig{ServerURL: "http://example.com/stream", WindowSizeMB: mb}); err == nil {
			t.Fatalf("client accepted %d", mb)
		}
		if _, err := NewServer(ServerConfig{WindowSizeMB: mb}); err == nil {
			t.Fatalf("server accepted %d", mb)
		}
	}
	for _, budget := range []int{-1, 1, 65537} {
		if _, err := NewServer(ServerConfig{BufferBudgetMB: budget}); err == nil {
			t.Fatalf("server accepted budget %d", budget)
		}
	}
	for _, mb := range []int{0, 1, 16, 64} {
		c, err := NewClient(ClientConfig{ServerURL: "http://example.com/stream", PSK: "window-test-psk", WindowSizeMB: mb})
		if err != nil {
			t.Fatal(err)
		}
		if c.dialCfg.WindowSizeMB != mb {
			t.Fatal("lost per-client window")
		}
		c.Close()
	}
}

func TestBufferBudgetConcurrentReservations(t *testing.T) {
	b := &bufferBudget{limit: 10}
	var wg sync.WaitGroup
	accepted := make(chan struct{}, 100)
	for i := 0; i < 100; i++ {
		wg.Go(func() {
			if b.reserve(1) {
				accepted <- struct{}{}
			}
		})
	}
	wg.Wait()
	if len(accepted) != 10 || b.used.Load() != 10 {
		t.Fatalf("admission overshot budget: %d / %d", len(accepted), b.used.Load())
	}
}

func TestServerBufferBudgetReleasedOnClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	window := 16
	clientWindow := window // reserve enough for exactly one negotiated session
	reservation := bufferReservation(clientWindow << 20)
	budgetMB := int((bufferReservation(window<<20) + (1 << 20) - 1) >> 20)
	s, u, dial := newHardenedServer(t, ctx, ServerConfig{
		WindowSizeMB: window, BufferBudgetMB: budgetMB,
		Handler: func(c *XHTTPConn) { defer c.Close(); _, _ = io.Copy(c, c) },
	})
	defer s.Close()
	dial.WindowSizeMB = clientWindow // server must reserve the negotiated peer window
	c1, err := DialXHTTP(ctx, u, dial, "x:1", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if s.state.bufferBudget.used.Load() != reservation {
		t.Fatal("session did not reserve configured buffers")
	}
	if stats := s.Stats(); stats.BufferReservedBytes != reservation || stats.BufferBudgetBytes != int64(budgetMB)<<20 {
		t.Fatalf("budget stats mismatch: %+v", stats)
	}
	c2, err := DialXHTTP(ctx, u, dial, "x:2", "tcp")
	if err == nil {
		c2.Close()
		t.Fatal("second session exceeded the budget")
	}
	_ = c1.Close()
	deadline := time.Now().Add(3 * time.Second)
	for s.state.bufferBudget.used.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.state.bufferBudget.used.Load() != 0 {
		t.Fatal("closed session leaked budget")
	}
	c3, err := DialXHTTP(ctx, u, dial, "x:3", "tcp")
	if err != nil {
		t.Fatalf("capacity did not recover: %v", err)
	}
	c3.Close()
}

func TestStreamReconnectBackoffBounds(t *testing.T) {
	for _, failures := range []int{1, 2, 4, 8, 1000000} {
		base := 300 * time.Millisecond
		for i := 1; i < failures && base < reconnectBackoffCap; i++ {
			base *= 2
		}
		if base > reconnectBackoffCap {
			base = reconnectBackoffCap
		}
		values := make(map[time.Duration]bool)
		for i := 0; i < 100; i++ {
			d := streamReconnectBackoff(failures)
			if d < base/2 || d > base {
				t.Fatalf("failure %d: delay %s outside [%s,%s]", failures, d, base/2, base)
			}
			values[d] = true
		}
		if len(values) == 1 {
			t.Fatal("retry delays have no jitter")
		}
	}
}

func TestReceiveBufferLimitTracksWindow(t *testing.T) {
	for _, tc := range []struct {
		window int
		want   int
	}{
		{window: 1 << 20, want: defaultMaxReassemblyBytes},
		{window: 8 << 20, want: defaultMaxReassemblyBytes},
		{window: 16 << 20, want: 8 << 20},
		{window: 64 << 20, want: 32 << 20},
	} {
		if got := receiveBufferLimit(tc.window); got != tc.want {
			t.Errorf("receiveBufferLimit(%d) = %d, want %d", tc.window, got, tc.want)
		}
	}
}

func TestVirtualConnReceiveWindowConfiguresBothBounds(t *testing.T) {
	vc := newMeekVirtualConn("receive-window", nil, nil, nil)
	defer vc.Close()
	vc.setReceiveWindow(32 << 20)
	vc.readCond.L.Lock()
	gotRead, gotOOO := vc.maxReadBytes, vc.maxOOOBytes
	vc.readCond.L.Unlock()
	if gotRead != 16<<20 || gotOOO != 16<<20 {
		t.Fatalf("receive limits = %d/%d, want 16 MiB each", gotRead, gotOOO)
	}
}

func TestBufferReservationScalesWithReceiveWindow(t *testing.T) {
	if got, base := bufferReservation(64<<20), bufferReservation(8<<20); got <= base {
		t.Fatalf("64 MiB window reservation %d did not exceed 8 MiB reservation %d", got, base)
	}
}

func TestInOrderOOORetransmissionDoesNotDoubleCountBytes(t *testing.T) {
	vc := newMeekVirtualConn("ooo-in-order-retransmit", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 6
	vc.maxOOOBytes = 5
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("full!")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("abc")); err != nil {
		t.Fatalf("cache in-order chunk: %v", err)
	}
	vc.readCond.L.Lock()
	got := vc.oooBytes
	vc.readCond.L.Unlock()
	if got != 3 {
		t.Fatalf("initial OOO bytes = %d, want 3", got)
	}

	for i := 0; i < 10; i++ {
		if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("abc")); err != nil {
			t.Fatalf("duplicate %d: %v", i, err)
		}
	}
	vc.readCond.L.Lock()
	got = vc.oooBytes
	vc.readCond.L.Unlock()
	if got != 3 {
		t.Fatalf("duplicate retransmissions inflated OOO bytes to %d, want 3", got)
	}

	if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("abcde")); err != nil {
		t.Fatalf("extend cached chunk: %v", err)
	}
	vc.readCond.L.Lock()
	got = vc.oooBytes
	vc.readCond.L.Unlock()
	if got != 5 {
		t.Fatalf("extended OOO bytes = %d, want 5", got)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("abcde")); err != nil {
		t.Fatalf("repeat extended chunk: %v", err)
	}
	vc.readCond.L.Lock()
	got = vc.oooBytes
	vc.readCond.L.Unlock()
	if got != 5 {
		t.Fatalf("repeated extended chunk inflated OOO bytes to %d, want 5", got)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("abcdef")); err != nil {
		t.Fatalf("over-budget extension: %v", err)
	}
	vc.readCond.L.Lock()
	got = vc.oooBytes
	vc.readCond.L.Unlock()
	if got != 5 {
		t.Fatalf("over-budget extension changed OOO bytes to %d, want 5", got)
	}
}
