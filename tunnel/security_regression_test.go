package tunnel

import (
	"context"
	"io"
	"math"
	"testing"
	"time"
)

func TestReliableBufferRejectsExtremeOffsets(t *testing.T) {
	for _, seq := range []uint64{math.MaxUint64, 1 << 63, 1 << 32, 1 << 31} {
		t.Run(fmtUint(seq), func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("peer offset panicked: %v", p)
				}
			}()
			rb := newReliableBuffer(16)
			_, _ = rb.Write([]byte("abc"))
			data, _, ptr := rb.GetSlice(seq, seq, 16)
			safelyPutSendBuf(ptr)
			if len(data) != 0 || rb.Len() != 3 {
				t.Fatalf("invalid offset consumed queued data: len=%d buffered=%d", len(data), rb.Len())
			}
			if rb.undispatched(seq) != 0 {
				t.Fatal("invalid dispatch reported pending data")
			}
			rb.mu.Lock()
			pending := rb.pendingBeyond(seq)
			rb.mu.Unlock()
			if pending {
				t.Fatal("overflow created phantom data")
			}
			if rb.validAck(seq) {
				t.Fatal("extreme acknowledgement was accepted")
			}
		})
	}
}

type observedDoneContext struct {
	context.Context
	doneCalled chan struct{}
}

func (c observedDoneContext) Done() <-chan struct{} {
	select {
	case c.doneCalled <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestPutReadDataContextCancellationKeepsSessionUsable(t *testing.T) {
	vc := newMeekVirtualConn("backpressure", nil, nil, nil)
	defer vc.Close()
	// Fill the in-order window and disable OOO admission so the next
	// contiguous byte must wait for reader capacity rather than being cached.
	vc.readCond.L.Lock()
	vc.maxReadBytes = maxReassemblyBytes
	vc.maxOOOBytes = 0
	vc.readCond.L.Unlock()
	if ack, err := vc.PutReadDataContext(context.Background(), 0, make([]byte, maxReassemblyBytes)); err != nil || ack != maxReassemblyBytes {
		t.Fatalf("fill reassembly buffer: ack=%d err=%v", ack, err)
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := observedDoneContext{
		Context:    baseCtx,
		doneCalled: make(chan struct{}, 1),
	}
	done := make(chan error, 1)
	go func() {
		_, err := vc.PutReadDataContext(ctx, maxReassemblyBytes, []byte{1})
		done <- err
	}()

	// Done is queried only after admission fails and the producer enters the
	// condition-variable wait path. Cancel only after observing that point.
	select {
	case <-ctx.doneCalled:
	case <-time.After(time.Second):
		t.Fatal("producer did not reach the backpressure wait path")
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("blocked producer returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled producer remained blocked")
	}
	if vc.isClosed() {
		t.Fatal("request cancellation closed the healthy session")
	}

	buf := make([]byte, maxReassemblyBytes)
	if n, err := io.ReadFull(vc, buf); err != nil || n != len(buf) {
		t.Fatalf("session unusable after cancellation: n=%d err=%v", n, err)
	}
	if ack, err := vc.PutReadDataContext(context.Background(), maxReassemblyBytes, []byte{1}); err != nil || ack != maxReassemblyBytes+1 {
		t.Fatalf("reuse after cancellation: ack=%d err=%v", ack, err)
	}
}

func TestPutReadDataContextAcceptsPartialRetransmission(t *testing.T) {
	vc := newMeekVirtualConn("overlap", nil, nil, nil)
	defer vc.Close()
	if ack, err := vc.PutReadDataContext(context.Background(), 0, []byte("abc")); err != nil || ack != 3 {
		t.Fatalf("first chunk: ack=%d err=%v", ack, err)
	}
	if ack, err := vc.PutReadDataContext(context.Background(), 1, []byte("bcdef")); err != nil || ack != 6 {
		t.Fatalf("overlap chunk: ack=%d err=%v", ack, err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(vc, got); err != nil || string(got) != "abcdef" {
		t.Fatalf("reassembled %q, err=%v", got, err)
	}
}

func TestPutReadDataContextPrunesCoveredOutOfOrderData(t *testing.T) {
	vc := newMeekVirtualConn("overlap-ooo", nil, nil, nil)
	defer vc.Close()
	if ack, err := vc.PutReadDataContext(context.Background(), 4, []byte("efgh")); err != nil || ack != 0 {
		t.Fatalf("cache ahead: ack=%d err=%v", ack, err)
	}
	if ack, err := vc.PutReadDataContext(context.Background(), 0, []byte("abcdef")); err != nil || ack != 8 {
		t.Fatalf("cover cached prefix: ack=%d err=%v", ack, err)
	}
	if len(vc.oooBuf) != 0 || vc.oooBytes != 0 {
		t.Fatalf("stale OOO state: entries=%d bytes=%d", len(vc.oooBuf), vc.oooBytes)
	}
	got := make([]byte, 8)
	if _, err := io.ReadFull(vc, got); err != nil || string(got) != "abcdefgh" {
		t.Fatalf("reassembled %q, err=%v", got, err)
	}
	if ack, err := vc.PutReadDataContext(context.Background(), 10, []byte("kl")); err != nil || ack != 8 {
		t.Fatalf("later OOO insert blocked or failed: ack=%d err=%v", ack, err)
	}
}

func TestPutReadDataContextExtendsSameStartChunk(t *testing.T) {
	vc := newMeekVirtualConn("same-start", nil, nil, nil)
	defer vc.Close()
	_, _ = vc.PutReadDataContext(context.Background(), 2, []byte("cd"))
	_, _ = vc.PutReadDataContext(context.Background(), 2, []byte("cdef"))
	if ack, err := vc.PutReadDataContext(context.Background(), 0, []byte("ab")); err != nil || ack != 6 {
		t.Fatalf("same-start extension: ack=%d err=%v", ack, err)
	}
	got := make([]byte, 6)
	if _, err := io.ReadFull(vc, got); err != nil || string(got) != "abcdef" {
		t.Fatalf("reassembled %q, err=%v", got, err)
	}
}

func TestMultipleBlockedOOOWritersCancelIndependently(t *testing.T) {
	vc := newMeekVirtualConn("ooo-multiple-cancel", nil, nil, nil)
	defer vc.Close()

	vc.readCond.L.Lock()
	vc.maxReadBytes = 4
	vc.maxOOOBytes = 1
	vc.readCond.L.Unlock()
	if _, err := vc.PutReadDataContext(context.Background(), 0, []byte("full")); err != nil {
		t.Fatalf("fill read buffer: %v", err)
	}
	if _, err := vc.PutReadDataContext(context.Background(), 8, []byte("x")); err != nil {
		t.Fatalf("fill OOO budget: %v", err)
	}

	type blockedWriter struct {
		cancel context.CancelFunc
		done   chan error
		ready  chan struct{}
	}
	writers := make([]blockedWriter, 2)
	for i, seq := range []uint64{9, 10} {
		base, cancel := context.WithCancel(context.Background())
		observed := observedDoneContext{Context: base, doneCalled: make(chan struct{}, 1)}
		writers[i] = blockedWriter{cancel: cancel, done: make(chan error, 1), ready: observed.doneCalled}
		go func(seq uint64, ctx observedDoneContext, result chan<- error) {
			_, err := vc.PutReadDataContext(ctx, seq, []byte{byte(seq)})
			result <- err
		}(seq, observed, writers[i].done)
	}

	// Both producers must reach the condition-variable wait path before
	// cancellation; this avoids relying on scheduler timing or sleeps.
	for i := range writers {
		select {
		case <-writers[i].ready:
		case <-time.After(time.Second):
			t.Fatalf("writer %d did not reach OOO backpressure", i)
		}
	}
	for _, writer := range writers {
		writer.cancel()
	}
	for i, writer := range writers {
		select {
		case err := <-writer.done:
			if err != context.Canceled {
				t.Errorf("writer %d returned %v, want context.Canceled", i, err)
			}
		case <-time.After(time.Second):
			t.Errorf("writer %d remained blocked after cancellation", i)
		}
	}

	vc.readCond.L.Lock()
	entries, reserved, closed := len(vc.oooBuf), vc.oooBytes, vc.isClosed()
	vc.readCond.L.Unlock()
	if entries != 1 || reserved != 1 {
		t.Fatalf("cancelled writers changed OOO cache: %d entries / %d bytes, want 1 / 1", entries, reserved)
	}
	if closed {
		t.Fatal("cancelling blocked producers closed the session")
	}

	buf := make([]byte, 4)
	if n, err := io.ReadFull(vc, buf); err != nil || n != 4 || string(buf) != "full" {
		t.Fatalf("session unusable after concurrent cancellation: n=%d data=%q err=%v", n, buf, err)
	}
}

func fmtUint(v uint64) string { // keep test names architecture-independent
	if v == math.MaxUint64 {
		return "max-uint64"
	}
	if v == 1<<63 {
		return "sign64"
	}
	if v == 1<<32 {
		return "wrap32"
	}
	return "sign32"
}
