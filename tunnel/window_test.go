package tunnel

import (
	"bytes"
	"context"
	"fmt"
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

func TestOutOfOrderOOORetransmissionAccountingAndDrain(t *testing.T) {
	vc := newMeekVirtualConn("ooo-out-of-order-retransmit", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 6
	vc.maxOOOBytes = 5
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("full!")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	put := func(seq uint64, payload string) {
		t.Helper()
		if _, err := vc.PutReadDataContext(context.Background(), seq, []byte(payload)); err != nil {
			t.Fatalf("PutReadDataContext(%d, %q): %v", seq, payload, err)
		}
	}
	oooState := func() (int, string) {
		t.Helper()
		vc.readCond.L.Lock()
		defer vc.readCond.L.Unlock()
		var payload string
		for _, data := range vc.oooBuf {
			payload = string(data)
		}
		return vc.oooBytes, payload
	}

	put(6, "abc")
	if got, payload := oooState(); got != 3 || payload != "abc" {
		t.Fatalf("initial OOO state = %d bytes, %q; want 3, abc", got, payload)
	}
	for i := 0; i < 10; i++ {
		put(6, "abc")
	}
	if got, _ := oooState(); got != 3 {
		t.Fatalf("duplicate OOO retransmissions inflated accounting to %d, want 3", got)
	}

	// A growth that exceeds the remaining budget must leave the original
	// entry intact. A later, smaller retransmission that fits must still be
	// accepted rather than being blocked by stale accounting.
	put(6, "abc123")
	if got, payload := oooState(); got != 3 || payload != "abc" {
		t.Fatalf("rejected extension changed OOO state = %d bytes, %q; want 3, abc", got, payload)
	}
	put(6, "abc12")
	if got, payload := oooState(); got != 5 || payload != "abc12" {
		t.Fatalf("smaller retry extension state = %d bytes, %q; want 5, abc12", got, payload)
	}

	// A same-length conflicting retransmission replaces the cached bytes,
	// without changing the amount of reserved OOO capacity.
	put(6, "xyz12")
	if got, payload := oooState(); got != 5 || payload != "xyz12" {
		t.Fatalf("same-length replacement state = %d bytes, %q; want 5, xyz12", got, payload)
	}
	// A shorter retransmission must not truncate the already cached chunk.
	put(6, "x")
	if got, payload := oooState(); got != 5 || payload != "xyz12" {
		t.Fatalf("short retransmission changed cached state = %d bytes, %q", got, payload)
	}
	// A repeated full-length retransmission does not reserve bytes again.
	put(6, "xyz12")
	if got, payload := oooState(); got != 5 || payload != "xyz12" {
		t.Fatalf("repeated full-length retransmission changed state = %d bytes, %q", got, payload)
	}
	put(6, "xyz123") // over budget: preserve the existing bounded prefix.
	if got, payload := oooState(); got != 5 || payload != "xyz12" {
		t.Fatalf("over-budget extension changed OOO state = %d bytes, %q", got, payload)
	}

	// Close the gap. The OOO chunk cannot drain until the reader frees space.
	put(5, "g")
	buf := make([]byte, 6)
	if n, err := vc.Read(buf); err != nil || n != 6 || string(buf) != "full!g" {
		t.Fatalf("read in-order prefix = %d, %q, %v; want 6, full!g", n, buf[:n], err)
	}
	if got, payload := oooState(); got != 0 || payload != "" {
		t.Fatalf("drained OOO state = %d bytes, %q; want empty", got, payload)
	}
	buf = make([]byte, 5)
	if n, err := vc.Read(buf); err != nil || n != 5 || string(buf) != "xyz12" {
		t.Fatalf("read drained OOO payload = %d, %q, %v; want 5, xyz12", n, buf[:n], err)
	}
}

func TestOutOfOrderChunkLimitAndCancellation(t *testing.T) {
	vc := newMeekVirtualConn("ooo-chunk-limit", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 1
	vc.maxOOOBytes = maxOutOfOrderChunks
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("x")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	for i := 0; i < maxOutOfOrderChunks; i++ {
		seq := uint64(2 + 2*i)
		if _, err := vc.PutReadDataContext(context.Background(), seq, []byte("x")); err != nil {
			t.Fatalf("insert OOO chunk %d: %v", i, err)
		}
	}

	vc.readCond.L.Lock()
	entries, reserved := len(vc.oooBuf), vc.oooBytes
	vc.readCond.L.Unlock()
	if entries != maxOutOfOrderChunks || reserved != maxOutOfOrderChunks {
		t.Fatalf("OOO cache = %d entries / %d bytes, want %d / %d",
			entries, reserved, maxOutOfOrderChunks, maxOutOfOrderChunks)
	}

	// Retransmitting an existing slot must not wait for a free slot.
	if _, err := vc.PutReadDataContext(context.Background(), 2, []byte("y")); err != nil {
		t.Fatalf("same-slot retransmission at capacity: %v", err)
	}

	// A new slot must wait at the hard chunk limit and be released by
	// context cancellation without mutating the bounded cache.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := vc.PutReadDataContext(ctx, uint64(2+2*maxOutOfOrderChunks), []byte("z")); err != context.DeadlineExceeded {
		t.Fatalf("insertion beyond chunk limit error = %v, want context deadline exceeded", err)
	}
	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != maxOutOfOrderChunks || vc.oooBytes != maxOutOfOrderChunks {
		t.Fatalf("cache changed after cancelled insertion: %d entries / %d bytes",
			len(vc.oooBuf), vc.oooBytes)
	}
	if got := string(vc.oooBuf[2]); got != "y" {
		t.Fatalf("existing slot after retransmission = %q, want y", got)
	}
}

func TestOverlappingOOOChunksReconcileBudgetAndDrain(t *testing.T) {
	vc := newMeekVirtualConn("ooo-overlap-drain", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 6
	vc.maxOOOBytes = 12
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("full!")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 5, []byte("g")); err != nil {
		t.Fatalf("complete read buffer: %v", err)
	}

	// Insert the later range first, then a range that overlaps its prefix.
	// Once the gap closes, the earlier range wins and only the uncovered
	// suffix of the later range remains queued.
	if _, err := vc.PutReadDataContext(context.Background(), 8, []byte("uvwxyz")); err != nil {
		t.Fatalf("insert later OOO range: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 6, []byte("ABCDEF")); err != nil {
		t.Fatalf("insert earlier overlapping range: %v", err)
	}

	vc.readCond.L.Lock()
	if got := vc.oooBytes; got != 12 {
		vc.readCond.L.Unlock()
		t.Fatalf("OOO bytes before drain = %d, want 12", got)
	}
	vc.readCond.L.Unlock()

	buf := make([]byte, 6)
	if n, err := vc.Read(buf); err != nil || n != 6 || string(buf) != "full!g" {
		t.Fatalf("read prefix = %d, %q, %v; want 6, full!g", n, buf[:n], err)
	}
	vc.readCond.L.Lock()
	remaining, entries := vc.oooBytes, len(vc.oooBuf)
	vc.readCond.L.Unlock()
	if remaining != 2 || entries != 1 {
		t.Fatalf("partially reconciled OOO state = %d bytes / %d entries, want 2 / 1", remaining, entries)
	}

	buf = make([]byte, 6)
	if n, err := vc.Read(buf); err != nil || n != 6 || string(buf) != "ABCDEF" {
		t.Fatalf("read earlier range = %d, %q, %v; want 6, ABCDEF", n, buf[:n], err)
	}
	buf = make([]byte, 2)
	if n, err := vc.Read(buf); err != nil || n != 2 || string(buf) != "yz" {
		t.Fatalf("read uncovered suffix = %d, %q, %v; want 2, yz", n, buf[:n], err)
	}

	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 {
		t.Fatalf("OOO cache not empty after drain: %d entries / %d bytes", len(vc.oooBuf), vc.oooBytes)
	}
}

func TestCloseReleasesOutOfOrderReceiveBudget(t *testing.T) {
	vc := newMeekVirtualConn("ooo-close-release", nil, nil, nil)
	vc.readCond.L.Lock()
	vc.maxReadBytes = 6
	vc.maxOOOBytes = 5
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("full!")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 6, []byte("abc")); err != nil {
		t.Fatalf("cache OOO chunk: %v", err)
	}
	vc.readCond.L.Lock()
	before := vc.oooBytes
	vc.readCond.L.Unlock()
	if before != 3 {
		t.Fatalf("OOO bytes before close = %d, want 3", before)
	}

	if err := vc.Close(); err != nil {
		t.Fatal(err)
	}
	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 || vc.oooMinValid {
		t.Fatalf("OOO state survived close: entries=%d bytes=%d minValid=%v", len(vc.oooBuf), vc.oooBytes, vc.oooMinValid)
	}
}

func TestConcurrentOutOfOrderWritersDrainInSequence(t *testing.T) {
	const (
		readWindow = 64
		chunkSize  = 4
		chunkCount = 256
	)
	vc := newMeekVirtualConn("ooo-concurrent-drain", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = readWindow
	vc.maxOOOBytes = chunkSize * chunkCount
	vc.readCond.L.Unlock()

	initial := make([]byte, readWindow)
	for i := range initial {
		initial[i] = byte(i)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 0, initial); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}

	expected := append([]byte(nil), initial...)
	var wg sync.WaitGroup
	errs := make(chan error, chunkCount)
	start := make(chan struct{})
	for i := 0; i < chunkCount; i++ {
		i := i
		payload := []byte{
			byte(i >> 8),
			byte(i),
			byte(i ^ 0x5a),
			byte(i ^ 0xa5),
		}
		expected = append(expected, payload...)
		wg.Go(func() {
			<-start
			_, err := vc.PutReadDataContext(
				context.Background(),
				uint64(readWindow+i*chunkSize),
				payload,
			)
			if err != nil {
				errs <- fmt.Errorf("writer %d: %w", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		return
	}

	got := make([]byte, len(expected))
	offset := 0
	for offset < len(got) {
		n, err := vc.Read(got[offset:])
		if err != nil {
			t.Fatalf("read at offset %d: %v", offset, err)
		}
		if n == 0 {
			t.Fatalf("read made no progress at offset %d", offset)
		}
		offset += n
	}
	if !bytes.Equal(got, expected) {
		t.Fatal("concurrent OOO writers produced missing, duplicated, or reordered stream bytes")
	}

	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 {
		t.Fatalf("OOO cache not empty after concurrent drain: %d entries / %d bytes",
			len(vc.oooBuf), vc.oooBytes)
	}
	if vc.nextReadSeq != uint64(len(expected)) {
		t.Fatalf("next read sequence = %d, want %d", vc.nextReadSeq, len(expected))
	}
}

func TestOverlappingStaleOOORangesMergeInSequenceOrder(t *testing.T) {
	vc := newMeekVirtualConn("ooo-overlap-order", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 8
	vc.maxOOOBytes = 24
	vc.readCond.L.Unlock()

	initial := []byte("12345678")
	if _, err := vc.PutReadDataContext(context.Background(), 0, initial); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	for _, chunk := range []struct {
		seq  uint64
		data string
	}{
		{seq: 8, data: "ABCD"},
		{seq: 9, data: "abcdef"},
		{seq: 10, data: "uvwxyz"},
		{seq: 12, data: "QRSTUV"},
	} {
		if _, err := vc.PutReadDataContext(context.Background(), chunk.seq, []byte(chunk.data)); err != nil {
			t.Fatalf("cache OOO range at %d: %v", chunk.seq, err)
		}
	}

	buf := make([]byte, len(initial))
	if n, err := vc.Read(buf); err != nil || n != len(initial) || string(buf) != string(initial) {
		t.Fatalf("read initial prefix = %d, %q, %v", n, buf[:n], err)
	}

	vc.readCond.L.Lock()
	entries, reserved := len(vc.oooBuf), vc.oooBytes
	merged := string(vc.oooBuf[12])
	minSeq, minValid := vc.oooMinSeq, vc.oooMinValid
	vc.readCond.L.Unlock()
	// The earliest range (seq 9) wins [12,15), seq 10 contributes
	// only its uncovered byte at [15,16), and seq 12 extends the tail.
	if entries != 1 || reserved != 6 || merged != "defzUV" {
		t.Fatalf("merged OOO state = %d entries / %d bytes / %q, want 1 / 6 / defzUV",
			entries, reserved, merged)
	}
	if !minValid || minSeq != 12 {
		t.Fatalf("cached minimum = %d / %v, want 12 / true", minSeq, minValid)
	}

	buf = make([]byte, 4)
	if n, err := vc.Read(buf); err != nil || n != 4 || string(buf) != "ABCD" {
		t.Fatalf("read in-order OOO prefix = %d, %q, %v", n, buf[:n], err)
	}
	buf = make([]byte, 6)
	if n, err := vc.Read(buf); err != nil || n != 6 || string(buf) != "defzUV" {
		t.Fatalf("read merged OOO suffix = %d, %q, %v", n, buf[:n], err)
	}

	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 || vc.oooMinValid {
		t.Fatalf("OOO cache not empty after drain: entries=%d bytes=%d minValid=%v",
			len(vc.oooBuf), vc.oooBytes, vc.oooMinValid)
	}
}

func TestConcurrentReaderReleasesBlockedOOOWriter(t *testing.T) {
	vc := newMeekVirtualConn("ooo-reader-writer-backpressure", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 4
	vc.maxOOOBytes = 4
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("HEAD")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 8, []byte("TAIL")); err != nil {
		t.Fatalf("fill OOO budget: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	writerResult := make(chan error, 1)
	writerStarted := make(chan struct{})
	go func() {
		close(writerStarted)
		_, err := vc.PutReadDataContext(ctx, 12, []byte("NEXT"))
		writerResult <- err
	}()
	<-writerStarted

	// The OOO byte budget is exhausted, so a new sequence must remain
	// blocked until the reader advances the gap and drains the cached tail.
	select {
	case err := <-writerResult:
		t.Fatalf("writer returned before reader released OOO capacity: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	readChunk := func(want string) {
		t.Helper()
		buf := make([]byte, len(want))
		n, err := vc.Read(buf)
		if err != nil || n != len(want) || string(buf) != want {
			t.Fatalf("Read() = %d, %q, %v; want %q", n, buf[:n], err, want)
		}
	}

	readChunk("HEAD")
	if _, err := vc.PutReadDataContext(context.Background(), 4, []byte("GAP!")); err != nil {
		t.Fatalf("fill missing sequence gap: %v", err)
	}
	// Consuming GAP! gives drainContiguous room to move TAIL out of OOO,
	// which releases the budget and wakes the blocked writer.
	readChunk("GAP!")

	select {
	case err := <-writerResult:
		if err != nil {
			t.Fatalf("blocked writer after reader drain: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("blocked writer was not awakened after reader released OOO capacity")
	}

	readChunk("TAIL")
	readChunk("NEXT")

	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 || vc.nextReadSeq != 16 {
		t.Fatalf("final OOO state: entries=%d bytes=%d nextReadSeq=%d",
			len(vc.oooBuf), vc.oooBytes, vc.nextReadSeq)
	}
}

func TestCloseUnblocksBlockedOOOWriter(t *testing.T) {
	vc := newMeekVirtualConn("ooo-close-unblocks-writer", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 4
	vc.maxOOOBytes = 4
	vc.readCond.L.Unlock()

	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("HEAD")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 8, []byte("TAIL")); err != nil {
		t.Fatalf("fill OOO budget: %v", err)
	}

	writerResult := make(chan error, 1)
	writerStarted := make(chan struct{})
	go func() {
		close(writerStarted)
		_, err := vc.PutReadDataContext(context.Background(), 12, []byte("NEXT"))
		writerResult <- err
	}()
	<-writerStarted

	// The new range cannot be admitted while the OOO budget is full.
	select {
	case err := <-writerResult:
		t.Fatalf("writer returned before close: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	if err := vc.Close(); err != nil {
		t.Fatalf("close virtual connection: %v", err)
	}
	select {
	case err := <-writerResult:
		if err != io.ErrClosedPipe {
			t.Fatalf("blocked writer error after close = %v, want %v", err, io.ErrClosedPipe)
		}
	case <-time.After(time.Second):
		t.Fatal("closing the connection did not wake the blocked OOO writer")
	}

	vc.readCond.L.Lock()
	defer vc.readCond.L.Unlock()
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 || vc.oooMinValid {
		t.Fatalf("OOO state survived close: entries=%d bytes=%d minValid=%v",
			len(vc.oooBuf), vc.oooBytes, vc.oooMinValid)
	}
}
