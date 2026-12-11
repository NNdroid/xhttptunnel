package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

const (
	// defaultChunkSize is the largest upstream payload carried by a single
	// poll request. It is deliberately well below the 1MB default of
	// nginx's client_max_body_size so tunnels survive CDNs and WAFs that
	// cap request bodies at 1MB. Raise it only if the whole path is known
	// to allow bigger bodies.
	defaultChunkSize = 256 * 1000
	// framePaddingBudget is headroom added on top of a chunk so that a frame
	// header plus random padding always fits into the wire buffer.
	framePaddingBudget = 90 * 1000

	// maxOutOfOrderChunks bounds the number of slots in the out-of-order
	// reassembly cache. When it is full the producer blocks (see
	// waitForOutOfOrderRoom) instead of dropping the chunk: the peer hands
	// bytes out from its dispatch cursor, which has already moved past a
	// dropped chunk, so nothing would ever resend it — dropping silently
	// corrupts the stream.
	maxOutOfOrderChunks = 1024

	// maxReassemblyBytes caps how much in-order payload may sit in the
	// reassembly buffer waiting for the local reader. Without a cap a peer
	// whose target has stalled can grow it without limit — one slow session
	// was enough to take the whole process down.
	defaultMaxReassemblyBytes = 4 * 1024 * 1024
	maxReassemblyBytes        = defaultMaxReassemblyBytes // default/test compatibility

	// maxOutOfOrderBytes caps the total size of the out-of-order cache.
	// Counting chunks alone is not a bound: a single chunk can be hundreds
	// of KB, so 1024 of them would be ~350MB per session.
	defaultMaxOutOfOrderBytes = 4 * 1024 * 1024
	maxOutOfOrderBytes        = defaultMaxOutOfOrderBytes // default/test compatibility

	// readBufShrinkThreshold is the reassembly buffer capacity above which an
	// idle session is worth releasing. Freeing anything smaller costs more in
	// re-growth than it saves.
	readBufShrinkThreshold = 1 << 20
	// readBufIdleGrace is how long the reassembly buffer must sit drained
	// before its backing array is released.
	readBufIdleGrace = 5 * time.Second
)

var (
	// maxsendBufSize is configured once during normal startup, but tests and
	// embedders may reconfigure it while HTTP transports are still returning
	// pooled request bodies. Keep the hot-path read lock-free and race-free.
	maxsendBufSize atomic.Int64

	// sendBuf: sized to fit GetSlice's max request length. The chunk — not
	// currentMaxFrameSize — is the right scale: GetSlice never hands out a
	// frame header, so the frame padding budget in the frame size was pure
	// slack in every pooled slot. bufferReservation stays on the frame scale
	// and still covers this pool with room to spare.
	sendBuf = sync.Pool{
		New: func() interface{} {
			b := make([]byte, currentMaxSendBufSize()+framePaddingBudget)
			return &b
		},
	}
	// bytesBufPool: replaces the frequent and expensive io.ReadAll
	bytesBufPool = sync.Pool{
		New: func() interface{} {
			return new(bytes.Buffer)
		},
	}

	// relayCopyBufferSize is the bulk copy granularity of the local forwarder
	// and the server target bridge. Above io.Copy's 32 KB default: fewer ring
	// writes, frame headers and lock round trips per byte, at a memory cost
	// the pool bounds by concurrency rather than by session count.
	relayCopyBufferSize = 64 * 1024
)

// relayBufPool recycles the bulk copy buffers used by the client's local
// forwarder and the server's target bridge. Pooled rather than allocated per
// connection: a high-concurrency deployment would otherwise pin one large
// buffer per session on both sides of the tunnel.
var relayBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, relayCopyBufferSize)
		return &b
	},
}

// onlyWriter hides everything but Write from io.CopyBuffer: a *net.TCPConn
// destination would take its ReaderFrom path and silently ignore the caller's
// buffer, falling back to io.Copy's own 32 KB pool.
type onlyWriter struct{ io.Writer }

func init() {
	maxsendBufSize.Store(defaultChunkSize)
}

func currentMaxSendBufSize() int {
	return int(maxsendBufSize.Load())
}

func currentMaxFrameSize() int {
	return currentMaxSendBufSize() + framePaddingBudget
}

// getSendBuf returns a pooled receive buffer with at least minSize bytes.
// Pool entries may predate a runtime chunk-size change, and per-client chunk
// sizes intentionally do not mutate the process-wide setting, so capacity
// must be checked on every checkout rather than trusted from sync.Pool.
func getSendBuf(minSize int) *[]byte {
	if minSize < currentMaxSendBufSize() {
		minSize = currentMaxSendBufSize()
	}
	ptr := sendBuf.Get().(*[]byte)
	if cap(*ptr) < minSize {
		*ptr = make([]byte, minSize)
	} else {
		*ptr = (*ptr)[:minSize]
	}
	return ptr
}

func safelyPutSendBuf(bufPtr *[]byte) {
	if bufPtr != nil && cap(*bufPtr) >= currentMaxSendBufSize() {
		sendBuf.Put(bufPtr)
	}
}

// ==========================================
// High-performance reliable-transfer ring buffer (Ring Buffer + Seq/Ack)
// ==========================================

type reliableBuffer struct {
	mu            sync.Mutex
	cond          *sync.Cond
	buf           []byte // pre-allocated fixed-size array, never grows
	head          int    // write cursor
	tail          int    // read/cleanup cursor
	count         int    // current number of valid bytes in the buffer
	baseOffset    uint64 // absolute network sequence number (Seq) that tail maps to
	maxSize       int
	closed        bool
	changed       chan struct{} // coalesced notifications for stream writers
	writeDeadline time.Time
	writeTimer    *time.Timer
}

func newReliableBuffer(maxSize int) *reliableBuffer {
	rb := &reliableBuffer{
		maxSize: maxSize,
		changed: make(chan struct{}, 1),
	}
	rb.cond = sync.NewCond(&rb.mu)
	return rb
}

func (rb *reliableBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return 0, io.ErrClosedPipe
	}
	if deadlineExpired(rb.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	// Most sessions spend their lifetime waiting on a long poll. Allocate the
	// backing ring only for sessions that actually upload data; eagerly
	// reserving this multi-megabyte buffer for every admitted session makes a
	// high-concurrency CDN deployment run out of memory while idle.
	if rb.buf == nil {
		rb.buf = make([]byte, rb.maxSize)
	}

	written := 0
	pLen := len(p)
	// Frames that fit in the window are enqueued atomically. A deadline
	// midway through a frame would otherwise leave its peer parser awaiting
	// a suffix that the application's next Write cannot reconstruct.
	if pLen <= rb.maxSize {
		for rb.maxSize-rb.count < pLen {
			rb.cond.Wait()
			if rb.closed {
				return 0, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}

	// If the data exceeds the available space, write in blocking batches (backpressure)
	for written < pLen {
		// The initial checks cover the first batch without a wait. Check again
		// after every wake and before subsequent batches, where time can pass.
		if written > 0 {
			if rb.closed {
				return written, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return written, os.ErrDeadlineExceeded
			}
		}
		for rb.count >= rb.maxSize {
			rb.cond.Wait()
			if rb.closed {
				return written, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return written, os.ErrDeadlineExceeded
			}
		}

		avail := rb.maxSize - rb.count
		toWrite := pLen - written
		if toWrite > avail {
			toWrite = avail
		}

		rb.copyInLocked(p[written : written+toWrite])

		written += toWrite
		// Publish each batch before waiting for space. A Write larger than
		// the window must let the dispatcher drain its first batch.
		rb.signalLocked()
	}

	return written, nil
}

// copyInLocked appends p at the write cursor, wrapping the ring as needed.
// Caller must hold rb.mu and have already checked that rb.count+len(p) fits.
func (rb *reliableBuffer) copyInLocked(p []byte) {
	firstPart := rb.maxSize - rb.head
	if len(p) <= firstPart {
		copy(rb.buf[rb.head:], p)
		rb.head += len(p)
		if rb.head == rb.maxSize {
			rb.head = 0
		}
	} else {
		copy(rb.buf[rb.head:], p[:firstPart])
		copy(rb.buf[0:], p[firstPart:])
		rb.head = len(p) - firstPart
	}
	rb.count += len(p)
}

// Write2 enqueues two segments as one batch: the bytes land contiguously in
// the ring under a single lock acquisition, with the same per-batch
// atomicity, backpressure and deadline semantics as Write. A writer that
// prefixes every payload with a fixed header — the frame layer's six-byte
// prefix — uses this instead of copying header and payload into an
// intermediate full-frame buffer first, which is one bulk memcpy fewer per
// frame on the downlink, where every byte the tunnel carries passes through.
//
// A close or deadline partway through returns after the batches that did
// land, exactly like Write: a frame split by a deadline leaves the peer's
// parser awaiting a suffix the next call cannot reconstruct, so the caller's
// framing has to treat a short return the same way Write's callers already
// do.
func (rb *reliableBuffer) Write2(a, b []byte) (int, error) {
	total := len(a) + len(b)
	if total == 0 {
		return 0, nil
	}

	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return 0, io.ErrClosedPipe
	}
	if deadlineExpired(rb.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if rb.buf == nil {
		rb.buf = make([]byte, rb.maxSize)
	}

	written := 0
	// A batch that fits in the window is enqueued atomically, so a deadline
	// can never split the frame the header belongs to.
	if total <= rb.maxSize {
		for rb.maxSize-rb.count < total {
			rb.cond.Wait()
			if rb.closed {
				return 0, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}

	for written < total {
		if written > 0 {
			if rb.closed {
				return written, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return written, os.ErrDeadlineExceeded
			}
		}
		for rb.count >= rb.maxSize {
			rb.cond.Wait()
			if rb.closed {
				return written, io.ErrClosedPipe
			}
			if deadlineExpired(rb.writeDeadline) {
				return written, os.ErrDeadlineExceeded
			}
		}

		avail := rb.maxSize - rb.count
		toWrite := total - written
		if toWrite > avail {
			toWrite = avail
		}

		// Copy toWrite bytes from logical offset `written` of a||b.
		if written >= len(a) {
			off := written - len(a)
			rb.copyInLocked(b[off : off+toWrite])
		} else if written+toWrite <= len(a) {
			rb.copyInLocked(a[written : written+toWrite])
		} else {
			rb.copyInLocked(a[written:])
			rb.copyInLocked(b[:toWrite-(len(a)-written)])
		}

		written += toWrite
		rb.signalLocked()
	}

	return written, nil
}

// GetSlice returns data starting at the given offset and discards old data
// already acknowledged (Ack) by the peer.
func (rb *reliableBuffer) GetSlice(remoteAck uint64, dispatchSeq uint64, maxLen int) ([]byte, uint64, *[]byte) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	seq, length, start := rb.sliceRangeLocked(remoteAck, dispatchSeq, maxLen)
	if length == 0 {
		return nil, seq, nil
	}
	ptr := sendBuf.Get().(*[]byte)
	if cap(*ptr) < length {
		*ptr = make([]byte, length)
	}
	res := (*ptr)[:length]
	rb.copyRangeLocked(res, start)
	if !rb.pendingBeyond(seq + uint64(length)) {
		rb.cond.Broadcast()
	}
	return res, seq, ptr
}

func (rb *reliableBuffer) copyRangeLocked(dst []byte, start int) {
	n := copy(dst, rb.buf[start:])
	if n < len(dst) {
		copy(dst[n:], rb.buf[:len(dst)-n])
	}
}

// getStreamFrame copies from the reliable ring straight into the wire frame,
// avoiding the intermediate pooled payload and its second bulk copy.
func (rb *reliableBuffer) getStreamFrame(remoteAck, dispatchSeq, ack uint64, maxLen int, scratch []byte) ([]byte, uint64, error) {
	return rb.getStreamFrameWithTrailer(remoteAck, dispatchSeq, ack, maxLen, scratch, 0)
}

func (rb *reliableBuffer) getStreamFrameWithTrailer(remoteAck, dispatchSeq, ack uint64, maxLen int, scratch []byte, trailer int) ([]byte, uint64, error) {
	rb.mu.Lock()
	seq, length, start := rb.sliceRangeLocked(remoteAck, dispatchSeq, maxLen)
	if length == 0 {
		rb.mu.Unlock()
		return nil, seq, nil
	}
	// The band measures the wire object, envelope header included: with the
	// frame layer no longer padding (padInTransport), this is the only pad a
	// streamed frame carries and it must account for all 22 header bytes.
	pad := padLenFor(streamEnvelopeHeader + length + trailer)
	frame := streamFrameStorageWithTrailer(scratch, seq, ack, length, pad, trailer)
	rb.copyRangeLocked(frame[streamEnvelopeHeader+pad:], start)
	if !rb.pendingBeyond(seq + uint64(length)) {
		rb.cond.Broadcast()
	}
	rb.mu.Unlock()
	_, err := rand.Read(frame[streamEnvelopeHeader : streamEnvelopeHeader+pad])
	return frame, seq, err
}

// getAuthenticatedStreamFrame builds a reliable-buffer frame and appends its
// directional authentication tag. The payload is MACed in place without an
// intermediate copy; the returned buffer owns both payload and tag.
func (rb *reliableBuffer) getAuthenticatedStreamFrame(remoteAck, dispatchSeq, ack uint64, maxLen int, scratch, key []byte) ([]byte, uint64, error) {
	state, err := newStreamFrameMACState(key)
	if err != nil {
		return nil, dispatchSeq, err
	}
	return rb.getAuthenticatedStreamFrameWithState(remoteAck, dispatchSeq, ack, maxLen, scratch, state)
}

func (rb *reliableBuffer) getAuthenticatedStreamFrameWithState(remoteAck, dispatchSeq, ack uint64, maxLen int, scratch []byte, state *streamFrameMACState) ([]byte, uint64, error) {
	frame, seq, err := rb.getStreamFrameWithTrailer(remoteAck, dispatchSeq, ack, maxLen, scratch, streamFrameAuthTagSize)
	if err != nil || len(frame) == 0 {
		return frame, seq, err
	}
	frame, err = appendStreamFrameMACWithState(frame, state)
	return frame, seq, err
}

func (rb *reliableBuffer) sliceRangeLocked(remoteAck uint64, dispatchSeq uint64, maxLen int) (uint64, int, int) {
	// Discard data the peer has already acknowledged (advance the tail cursor)
	freed := false
	if remoteAck > rb.baseOffset && remoteAck-rb.baseOffset <= uint64(rb.count) {
		skip := int(remoteAck - rb.baseOffset)
		if skip > 0 {
			rb.tail = (rb.tail + skip) % rb.maxSize
			rb.count -= skip
			rb.baseOffset += uint64(skip)
			freed = true
		}
	}

	if freed {
		rb.cond.Broadcast()
	}

	if dispatchSeq < rb.baseOffset {
		dispatchSeq = rb.baseOffset
	}

	delta := dispatchSeq - rb.baseOffset
	if delta >= uint64(rb.count) || maxLen <= 0 {
		return dispatchSeq, 0, 0
	}
	offsetInBuf := int(delta)

	availLen := rb.count - offsetInBuf
	length := availLen
	if length > maxLen {
		length = maxLen
	}

	return dispatchSeq, length, (rb.tail + offsetInBuf) % rb.maxSize
}

func (rb *reliableBuffer) Len() int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.count
}

func (rb *reliableBuffer) validAck(ack uint64) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	// Subtract only after the lower bound check so an attacker-controlled
	// acknowledgement cannot wrap around and appear to be in range.
	return ack <= rb.baseOffset || ack-rb.baseOffset <= uint64(rb.count)
}

// undispatched reports how many buffered bytes have not been handed out by
// GetSlice yet. GetSlice moves the dispatch cursor independently of the Ack
// cursor, so Len() alone cannot tell whether the peer has been given
// everything we hold.
func (rb *reliableBuffer) undispatched(dispatchSeq uint64) int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if dispatchSeq < rb.baseOffset {
		dispatchSeq = rb.baseOffset
	}
	delta := dispatchSeq - rb.baseOffset
	if delta >= uint64(rb.count) {
		return 0
	}
	return rb.count - int(delta)
}

// broadcast wakes every goroutine parked on the condition variable. Callers
// that do not already hold rb.mu must use this instead of touching cond
// directly, otherwise a waiter sitting between its predicate check and Wait()
// can miss the signal.
func (rb *reliableBuffer) broadcast() {
	rb.mu.Lock()
	rb.signalLocked()
	rb.mu.Unlock()
}

func (rb *reliableBuffer) signalLocked() {
	rb.cond.Broadcast()
	select {
	case rb.changed <- struct{}{}:
	default:
	}
}

// acknowledge releases capacity immediately, even while the dispatcher is
// asleep. ACK progress must not depend on another application write or tick.
func (rb *reliableBuffer) acknowledge(ack uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if ack > rb.baseOffset && ack-rb.baseOffset <= uint64(rb.count) {
		skip := int(ack - rb.baseOffset)
		rb.tail = (rb.tail + skip) % rb.maxSize
		rb.count -= skip
		rb.baseOffset = ack
		rb.signalLocked()
	}
}

// wait parks the caller until something broadcasts (typically new data being
// written or a close). The caller MUST re-check its predicate afterwards — a
// spurious wakeup is always possible. Encapsulates the lock+Wait so callers
// never touch rb.cond directly.
func (rb *reliableBuffer) wait() {
	rb.mu.Lock()
	rb.cond.Wait()
	rb.mu.Unlock()
}

// waitLongPoll parks the caller until the buffer is non-empty, the context is
// cancelled, or the timeout elapses. The caller MUST re-run its fetch logic
// after this returns (a wakeup does not guarantee data is available). This
// centralises the cond + timer + context wakeup dance so callers never have to
// touch rb.cond or rb.mu directly, which previously invited the same
// lost-wakeup class of bug that broadcast() was introduced to prevent.
func (rb *reliableBuffer) waitLongPoll(ctx context.Context, timeout time.Duration) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.count != 0 || rb.closed || ctx.Err() != nil {
		return
	}
	stopCtx := context.AfterFunc(ctx, func() { rb.broadcast() })
	timer := time.AfterFunc(timeout, func() { rb.broadcast() })
	rb.cond.Wait()
	timer.Stop()
	stopCtx()
}

// waitDispatchable parks the caller until bytes exist beyond the given
// dispatch cursor (i.e. the peer has NOT yet been sent everything buffered),
// the context is cancelled, or the timeout elapses. Unlike waitLongPoll, data
// that is buffered-but-already-dispatched (sitting in flight, awaiting the
// peer's ack) does NOT wake the caller — that state drains via acks, and
// waking on it would busy-loop a streaming writer.
func (rb *reliableBuffer) waitDispatchable(ctx context.Context, timeout time.Duration, dispatchSeq uint64) {
	rb.mu.Lock()
	rb.waitDispatchableLocked(ctx, timeout, dispatchSeq)
}

// waitDispatchableLocked is waitDispatchable with rb.mu already held. It
// always releases rb.mu before returning.
func (rb *reliableBuffer) waitDispatchableLocked(ctx context.Context, timeout time.Duration, dispatchSeq uint64) {
	defer rb.mu.Unlock()
	if rb.pendingBeyond(dispatchSeq) || rb.closed || ctx.Err() != nil {
		return
	}
	stopCtx := context.AfterFunc(ctx, func() { rb.broadcast() })
	timer := time.AfterFunc(timeout, func() { rb.broadcast() })
	rb.cond.Wait()
	timer.Stop()
	stopCtx()
}

// waitDownlinkDispatchable atomically snapshots the Poll dispatch cursor and
// registers the ring-buffer wait. Taking downWindowMu before writeBuf.mu
// matches the dispatch path's lock order and prevents another Poll from
// advancing the cursor between the snapshot and waiter registration.
func (c *meekVirtualConn) waitDownlinkDispatchable(ctx context.Context, timeout time.Duration) {
	c.downWindowMu.Lock()
	dispatchSeq := c.downDispatchSeq
	c.writeBuf.mu.Lock()
	c.downWindowMu.Unlock()
	c.writeBuf.waitDispatchableLocked(ctx, timeout, dispatchSeq)
}

// pendingBeyond reports whether bytes exist beyond dispatchSeq. Caller must
// hold rb.mu.
func (rb *reliableBuffer) pendingBeyond(dispatchSeq uint64) bool {
	if dispatchSeq < rb.baseOffset {
		dispatchSeq = rb.baseOffset
	}
	return dispatchSeq-rb.baseOffset < uint64(rb.count)
}

// waitDrained parks until every byte buffered at call time has been handed out
// past dispatchSeq, the buffer is closed, or the timeout elapses. It replaces
// a polling loop: GetSlice and Close both broadcast, so the waiter wakes the
// instant the queue empties instead of up to one poll interval later.
func (rb *reliableBuffer) waitDrained(timeout time.Duration, dispatchSeq uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if !rb.pendingBeyond(dispatchSeq) || rb.closed {
		return
	}
	deadline := time.Now().Add(timeout)
	timer := time.AfterFunc(time.Until(deadline), func() { rb.broadcast() })
	defer timer.Stop()
	for rb.pendingBeyond(dispatchSeq) && !rb.closed && time.Now().Before(deadline) {
		rb.cond.Wait()
	}
}

func (rb *reliableBuffer) Close() {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.closed = true
	if rb.writeTimer != nil {
		rb.writeTimer.Stop()
	}
	rb.signalLocked()
}

func deadlineExpired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

func (rb *reliableBuffer) setWriteDeadline(t time.Time) error {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return net.ErrClosed
	}
	rb.writeDeadline = t
	if rb.writeTimer != nil {
		rb.writeTimer.Stop()
	}
	if !t.IsZero() {
		rb.writeTimer = time.AfterFunc(time.Until(t), rb.broadcast)
	}
	rb.signalLocked()
	return nil
}

// ==========================================
// Meek virtual connection (reliable transfer + sliding window integrated)
// ==========================================

type meekVirtualConn struct {
	sessionID string
	// sessionConfig is installed before this connection is published in the
	// server registry and is immutable thereafter. It is zero-valued for
	// sessions created by peers that do not implement config negotiation.
	sessionConfig    negotiatedSessionConfig
	hasSessionConfig bool
	local            net.Addr
	remote           net.Addr

	// namer resolves this session's protocol header names. Only the client uses
	// this field: it is set once at dial time. The server deliberately keeps no
	// namer on the session — with multiple PSKs, each request can authenticate
	// under a different key, and that request's response must use its own
	// namer. Server stream handlers take the namer as an argument instead.
	namer headerNamer

	readCond *sync.Cond
	readBuf  bytes.Buffer
	// readBufBusyAt is the last time readBuf held data. bytes.Buffer never
	// returns its backing array, so a session that once peaked at
	// maxReassemblyBytes would pin that memory for its whole lifetime even
	// while completely idle. Read releases the array when the buffer has been
	// drained and quiet for readBufIdleGrace. Guarded by readCond.L.
	readBufBusyAt time.Time
	maxReadBytes  int       // in-order receive budget, guarded by readCond.L
	maxOOOBytes   int       // out-of-order receive budget, guarded by readCond.L
	readDeadline  time.Time // guarded by readCond.L
	readTimer     *time.Timer
	nextReadSeq   uint64            // next Seq we expect to receive
	oooBuf        map[uint64][]byte // out-of-order cache
	oooBytes      int               // total bytes held by oooBuf
	// oooMinSeq caches the smallest key in oooBuf so drainContiguous can skip
	// its cleanup scan whenever nothing sits behind the read cursor — the
	// common case, since out-of-order chunks almost always arrive ahead of it.
	// oooMinValid is false when the cached value is unknown (after removing
	// the minimum, or on an empty cache) and must be recomputed on the next
	// scan. Callers must hold readCond.L.
	oooMinSeq   uint64
	oooMinValid bool

	writeBuf *reliableBuffer

	logField       *zap.Logger
	closedFlag     atomic.Bool // set once Close() wins; safe to read without the lock
	readClosed     atomic.Bool // client has half-closed its uplink; queued bytes remain readable
	closeRequested atomic.Bool // graceful stop: ship what is queued, then exit
	kicked         atomic.Bool // set by Kick: the downlink must NOT send a close marker, so the client re-establishes
	// padInTransport means the wire form itself carries the padding — the
	// streaming envelope's pad field, or a poll body's leading pad — so the
	// frame layer must not pad as well. One pad per wire object, otherwise
	// the two stack and the total overshoots the band.
	//
	// False is the conservative default: the frame layer pads (its pad field
	// is understood by every peer, so this costs nothing on compatibility) and
	// the transport adds none. It flips only once the peer is known to read
	// the transport-level pad.
	padInTransport atomic.Bool
	closedCh       chan struct{}
	closedOnce     sync.Once
	receiveChanged chan struct{} // receive/ACK progress, independent of send data
	// lastActive must stay an atomic.Int64, never a plain int64: on 32-bit
	// targets (386/arm) a plain int64 deep inside this struct lands on a
	// 4-byte boundary, and atomic.LoadInt64/StoreInt64 on it traps with
	// "unaligned 64-bit atomic operation". atomic.Int64 carries the
	// compiler's align64 marker, so it is 8-byte aligned wherever placed.
	lastActive atomic.Int64
	// closeErr is kept next to the aligned atomic state so its offset also
	// remains 8-byte aligned on 32-bit targets.
	closeErr atomic.Pointer[closeErrValue]
	// upConsumed mirrors nextReadSeq for lock-free reads. It is updated
	// (under readCond.L) whenever nextReadSeq advances, so the stream
	// downlink dispatch loop can read it without contending with the
	// uplink ingestion path.
	upConsumed      atomic.Uint64
	downDispatchSeq uint64     // server->client dispatch cursor
	downWindowMu    sync.Mutex // guards concurrent access to the dispatch cursor
	// downWriter is the exclusive owner of the downlink dispatch cursor. A
	// streaming downlink response holds it for the session's lifetime; poll
	// responses acquire it briefly and release. Acquiring evicts the previous
	// owner and rewinds the cursor to the peer's last acknowledged byte, so
	// nothing the old owner had in flight can be lost (the peer dedups
	// re-sent bytes by sequence number).
	downWriter   atomic.Pointer[downWriterTicket]
	downPeerAck  atomic.Uint64 // peer's ack of our downlink stream (client-reported)
	uploads      atomic.Int32  // admitted bounded poll producers
	streamUp     atomic.Int32  // retained for compatibility with existing alignment tests
	streamUplink atomic.Pointer[streamUplinkTicket]
	streamReady  chan struct{} // initial stream POST passed authentication/admission
	streamOnce   sync.Once

	budget      *bufferBudget
	reservation int64
}

// closeErrValue boxes an error so it can live in an atomic.Pointer.
type closeErrValue struct{ err error }

// setCloseErr records the session's death reason (first writer wins).
func (c *meekVirtualConn) setCloseErr(err error) {
	c.closeErr.CompareAndSwap(nil, &closeErrValue{err: err})
}

// getCloseErr returns the recorded death reason, or nil for a clean close.
func (c *meekVirtualConn) getCloseErr() error {
	if v := c.closeErr.Load(); v != nil {
		return v.err
	}
	return nil
}

// downWriterTicket identifies one downlink writer. Pointer identity lets a
// returning writer detect that a newer one replaced it.
type downWriterTicket struct{ identity byte }

// streamUplinkTicket identifies one active stream-mode uplink request. The
// cancel function interrupts any PutReadDataContext blocked on backpressure;
// closing the body unblocks a goroutine waiting for the next frame from the
// old HTTP request.
type streamUplinkTicket struct {
	body   io.ReadCloser
	cancel context.CancelFunc
}

// AcquireStreamUplink atomically takes uplink ownership. A reconnecting POST
// replaces the previous request instead of receiving HTTP 429 while that
// request is still blocked on a half-open body.
func (c *meekVirtualConn) AcquireStreamUplink(body io.ReadCloser, cancel context.CancelFunc) *streamUplinkTicket {
	t := &streamUplinkTicket{body: body, cancel: cancel}
	previous := c.streamUplink.Swap(t)
	if previous != nil {
		if previous.cancel != nil {
			previous.cancel()
		}
		if previous.body != nil {
			_ = previous.body.Close()
		}
	}
	return t
}

// ReleaseStreamUplink releases ownership only if t is still the active
// request. A displaced handler cannot clear the replacement's ticket.
func (c *meekVirtualConn) ReleaseStreamUplink(t *streamUplinkTicket) {
	c.streamUplink.CompareAndSwap(t, nil)
}

func (c *meekVirtualConn) holdsStreamUplink(t *streamUplinkTicket) bool {
	return c.streamUplink.Load() == t
}

// AcquireDownWriter evicts any previous downlink writer and takes ownership.
// The cursor is rewound to the peer's acknowledged byte so bytes the evicted
// writer had dispatched-but-unacknowledged are re-sent by the new owner.
func (c *meekVirtualConn) AcquireDownWriter(t *downWriterTicket) {
	c.downWindowMu.Lock()
	if ack := c.downPeerAck.Load(); ack < c.downDispatchSeq {
		c.downDispatchSeq = ack
	}
	c.downWriter.Store(t)
	c.downWindowMu.Unlock()
	c.writeBuf.broadcast() // wake the evicted owner so it observes the loss
}

// ReleaseDownWriter gives ownership up if the caller still holds it.
func (c *meekVirtualConn) ReleaseDownWriter(t *downWriterTicket) {
	if c.downWriter.CompareAndSwap(t, nil) {
		c.writeBuf.broadcast()
	}
}

// holdsDownWriter reports whether t is still the current downlink owner.
func (c *meekVirtualConn) holdsDownWriter(t *downWriterTicket) bool {
	return c.downWriter.Load() == t
}

// downWriterActive reports whether any streaming owner holds the downlink.
func (c *meekVirtualConn) downWriterActive() bool {
	return c.downWriter.Load() != nil
}

func newMeekVirtualConn(sessionID string, local, remote net.Addr, lg *zap.Logger) *meekVirtualConn {
	c := &meekVirtualConn{
		sessionID:      sessionID,
		local:          local,
		remote:         remote,
		logField:       lg,
		closedCh:       make(chan struct{}),
		streamReady:    make(chan struct{}),
		receiveChanged: make(chan struct{}, 1),
		readCond:       sync.NewCond(&sync.Mutex{}),
		writeBuf:       newReliableBuffer(defaultWindowBytes),
		oooBuf:         make(map[uint64][]byte),
		maxReadBytes:   defaultMaxReassemblyBytes,
		maxOOOBytes:    defaultMaxOutOfOrderBytes,
	}
	c.lastActive.Store(time.Now().Unix())
	return c
}

// setReceiveWindow scales bounded receive reassembly with the local window.
// Each direction remains independently backpressured; the 4 MiB floor keeps
// default and small-window sessions compatible with the historical limits.
func (c *meekVirtualConn) setReceiveWindow(window int) {
	limit := receiveBufferLimit(window)
	c.readCond.L.Lock()
	c.maxReadBytes = limit
	c.maxOOOBytes = limit
	c.readCond.L.Unlock()
}

func (c *meekVirtualConn) signalStreamReady() {
	c.streamOnce.Do(func() { close(c.streamReady) })
}

// closedSignal is a channel closed when the session is fully closed. Callers
// with long blocking operations (stream probes) select on it to abort.
func (c *meekVirtualConn) closedSignal() <-chan struct{} { return c.closedCh }

// log returns the session's logger, falling back to the package logger when
// the owner did not thread one in (tests, low-level construction).
func (c *meekVirtualConn) log() *zap.Logger {
	if c.logField != nil {
		return c.logField
	}
	return logger
}

func (c *meekVirtualConn) Read(p []byte) (int, error) {
	c.readCond.L.Lock()
	defer c.readCond.L.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for c.readBuf.Len() == 0 && !c.isClosed() && !c.readClosed.Load() && !c.closeRequested.Load() && !deadlineExpired(c.readDeadline) {
		// About to park with nothing to hand over: give back a peak-sized
		// reassembly array if the session has been quiet for a while. The
		// grace period keeps a bursty-but-active session from trading its
		// buffer for a fresh allocation on every short lull.
		if c.readBuf.Cap() >= readBufShrinkThreshold && time.Since(c.readBufBusyAt) > readBufIdleGrace {
			c.readBuf = bytes.Buffer{}
		}
		c.readCond.Wait()
	}
	if (c.isClosed() || c.readClosed.Load() || c.closeRequested.Load()) && c.readBuf.Len() == 0 {
		if closeErr := c.getCloseErr(); closeErr != nil {
			return 0, closeErr
		}
		return 0, io.EOF
	}
	if deadlineExpired(c.readDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := c.readBuf.Read(p)
	// Wake any producer parked on backpressure in PutReadData.
	if n > 0 {
		before := c.nextReadSeq
		c.drainContiguous()
		c.readCond.Broadcast()
		if c.nextReadSeq != before {
			c.notifyReceive()
		}
	}
	return n, err
}

func (c *meekVirtualConn) isClosed() bool { return c.closedFlag.Load() }

// CloseRead half-closes the client-to-target direction. Bytes already accepted
// remain readable by the target bridge; subsequent reads return EOF once they
// are drained, while the target-to-client write direction remains available.
func (c *meekVirtualConn) CloseRead() error {
	if c == nil {
		return nil
	}
	if c.readClosed.CompareAndSwap(false, true) {
		c.readCond.L.Lock()
		c.readCond.Broadcast()
		c.readCond.L.Unlock()
	}
	return nil
}

// requestClose asks the polling goroutines to hand over whatever is still
// queued — most importantly an EOF/close frame — and then stop. Resources are
// not released here; Close() still has to run once the pump has exited.
func (c *meekVirtualConn) requestClose() {
	if c.closeRequested.CompareAndSwap(false, true) {
		// Fire the shutdown signal so long-blocking operations (stream
		// negotiation probes) abort instead of idling out their windows.
		c.closedOnce.Do(func() {
			if c.closedCh != nil {
				close(c.closedCh)
			}
		})
		c.readCond.L.Lock()
		c.readCond.Broadcast()
		c.readCond.L.Unlock()
		c.writeBuf.broadcast()
	}
}

func (c *meekVirtualConn) closePending() bool { return c.closeRequested.Load() }

// waitDrained blocks until every buffered downlink byte has been handed to the
// peer, or the timeout expires. The server uses it before dropping a session so
// the final close frame is not lost to a request that never got sent.
func (c *meekVirtualConn) waitDrained(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		if c.isClosed() {
			return
		}
		c.downWindowMu.Lock()
		dispatchSeq := c.downDispatchSeq
		pending := c.writeBuf.undispatched(dispatchSeq)
		c.downWindowMu.Unlock()
		if pending == 0 {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.log().Warn("[Session] downlink drain timed out, closing with data still queued", zap.String("session", c.sessionID))
			return
		}
		// Park on the ring buffer's condition variable rather than sleeping
		// in 20ms increments: the dispatch path broadcasts as soon as the
		// queue empties, so this returns immediately instead of adding up to
		// 20ms of latency to every session teardown.
		c.writeBuf.waitDrained(remaining, dispatchSeq)
	}
}

func (c *meekVirtualConn) Write(p []byte) (int, error) {
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	return c.writeBuf.Write(p)
}

// Write2 enqueues a header and its payload as one batch in the reliable
// buffer — see reliableBuffer.Write2 for the why and for the short-return
// semantics. The close check mirrors Write.
func (c *meekVirtualConn) Write2(a, b []byte) (int, error) {
	if c.isClosed() {
		return 0, io.ErrClosedPipe
	}
	return c.writeBuf.Write2(a, b)
}

// PutReadData reorders out-of-order data and returns the cumulative Ack: the
// next sequence number the peer must send from.
//
// Both buffers it touches are bounded, and hitting a bound blocks the producer
// instead of dropping the chunk. Dropping looks cheaper but silently corrupts
// the stream: the sender hands out bytes from its dispatch cursor, which has
// already moved past a dropped chunk, so nothing would ever resend it. Parking
// the producer instead pushes the backpressure all the way out to the local
// socket, which is what a real transport does.
func (c *meekVirtualConn) PutReadData(seq uint64, data []byte) uint64 {
	ack, _ := c.PutReadDataContext(context.Background(), seq, data)
	return ack
}

// PutReadDataContext bounds the lifetime of a request waiting for receive
// capacity. Cancellation releases its payload without closing the session;
// the peer can retransmit from the returned cumulative acknowledgement.
func (c *meekVirtualConn) PutReadDataContext(ctx context.Context, seq uint64, data []byte) (uint64, error) {
	return c.putReadDataContext(ctx, seq, data, false)
}

// PutReadDataContextStrict additionally rejects conflicting overlapping
// retransmissions while their original bytes remain in the bounded receive
// buffers. The authenticated v6 Poll path uses this to make replay handling
// deterministic without changing legacy transport overlap semantics.
func (c *meekVirtualConn) PutReadDataContextStrict(ctx context.Context, seq uint64, data []byte) (uint64, error) {
	return c.putReadDataContext(ctx, seq, data, true)
}

func (c *meekVirtualConn) putReadDataContext(ctx context.Context, seq uint64, data []byte, strictOverlap bool) (uint64, error) {
	c.readCond.L.Lock()
	before := c.nextReadSeq
	defer func() {
		progress := c.nextReadSeq != before
		c.readCond.L.Unlock()
		if progress {
			c.notifyReceive()
		}
	}()
	if uint64(len(data)) > ^uint64(0)-seq || len(data) > c.maxReadBytes {
		return c.nextReadSeq, fmt.Errorf("invalid receive sequence or payload size")
	}
	// Register a wakeup only on the slow path; normal ingestion needs no
	// timer, goroutine or cancellation allocation.
	var stop func() bool
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return c.nextReadSeq, err
		}
		if c.isClosed() || c.readClosed.Load() {
			return c.nextReadSeq, io.ErrClosedPipe
		}
		if strictOverlap {
			if err := c.validateReceiveOverlapLocked(seq, data); err != nil {
				return c.nextReadSeq, err
			}
		}
		if seq < c.nextReadSeq {
			skip := c.nextReadSeq - seq
			if skip >= uint64(len(data)) {
				return c.nextReadSeq, nil
			}
			data = data[int(skip):]
			seq = c.nextReadSeq
		}
		if len(data) == 0 {
			return c.nextReadSeq, nil
		}
		switch {
		case seq == c.nextReadSeq && c.readBuf.Len()+len(data) <= c.maxReadBytes:
			c.readBuf.Write(data)
			c.readBufBusyAt = time.Now()
			c.nextReadSeq += uint64(len(data))
			c.upConsumed.Store(c.nextReadSeq)
			c.drainContiguous()
			c.readCond.Broadcast()
			return c.nextReadSeq, nil
		case seq == c.nextReadSeq:
			// readBuf is full; park the in-order chunk in OOO so the
			// sender is not stalled while the reader drains. The ack
			// stays at nextReadSeq (data not yet consumed), and
			// drainContiguous — called by Read and by the next
			// successful write — moves it to readBuf when capacity
			// returns.
			if existing, dup := c.oooBuf[seq]; dup {
				// Retransmissions must not reserve the same bytes twice.
				// Preserve the existing prefix if the retransmission is
				// shorter; account only for any newly appended suffix.
				if len(data) <= len(existing) {
					if len(data) == len(existing) && !bytes.Equal(data, existing) {
						c.oooBuf[seq] = bytes.Clone(data)
					}
					return c.nextReadSeq, nil
				}
				growth := len(data) - len(existing)
				if c.oooBytes+growth <= c.maxOOOBytes {
					extended := make([]byte, len(data))
					copy(extended, existing)
					copy(extended[len(existing):], data[len(existing):])
					c.oooBuf[seq] = extended
					c.oooBytes += growth
				}
				return c.nextReadSeq, nil
			}
			if len(c.oooBuf) < maxOutOfOrderChunks && c.oooBytes+len(data) <= c.maxOOOBytes {
				dataCopy := bytes.Clone(data)
				c.oooBuf[seq] = dataCopy
				c.oooBytes += len(dataCopy)
				if !c.oooMinValid || seq < c.oooMinSeq {
					c.oooMinSeq = seq
					c.oooMinValid = true
				}
				return c.nextReadSeq, nil
			}
		case seq > c.nextReadSeq:
			if existing, dup := c.oooBuf[seq]; dup {
				if len(data) == len(existing) {
					if !bytes.Equal(data, existing) {
						c.oooBuf[seq] = bytes.Clone(data)
					}
					return c.nextReadSeq, nil
				}
				if len(data) < len(existing) {
					return c.nextReadSeq, nil
				}
				growth := len(data) - len(existing)
				if c.oooBytes+growth <= c.maxOOOBytes {
					extended := make([]byte, len(data))
					copy(extended, existing)
					copy(extended[len(existing):], data[len(existing):])
					c.oooBuf[seq] = extended
					c.oooBytes += growth
					return c.nextReadSeq, nil
				}
				// Keep the already bounded prefix. Once the missing gap arrives,
				// its cumulative ACK asks the sender for any remaining suffix.
				return c.nextReadSeq, nil
			}
			if len(c.oooBuf) < maxOutOfOrderChunks && c.oooBytes+len(data) <= c.maxOOOBytes {
				dataCopy := bytes.Clone(data)
				c.oooBuf[seq] = dataCopy
				c.oooBytes += len(dataCopy)
				if !c.oooMinValid || seq < c.oooMinSeq {
					c.oooMinSeq = seq
					c.oooMinValid = true
				}
				return c.nextReadSeq, nil
			}
		}
		if stop == nil && ctx.Done() != nil {
			stop = context.AfterFunc(ctx, func() {
				c.readCond.L.Lock()
				c.readCond.Broadcast()
				c.readCond.L.Unlock()
			})
		}
		c.readCond.Wait()
	}
}

// validateReceiveOverlapLocked rejects conflicting retransmissions while the
// original bytes are still retained in the unread buffer or OOO cache.
// Bytes already consumed by the application are intentionally outside this
// bounded comparison window.
func (c *meekVirtualConn) validateReceiveOverlapLocked(seq uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	end := seq + uint64(len(data))

	readEnd := c.nextReadSeq
	readStart := readEnd - uint64(c.readBuf.Len())
	if overlapStart := max(seq, readStart); overlapStart < min(end, readEnd) {
		overlapEnd := min(end, readEnd)
		incoming := data[int(overlapStart-seq):int(overlapEnd-seq)]
		buffered := c.readBuf.Bytes()[int(overlapStart-readStart):int(overlapEnd-readStart)]
		if !bytes.Equal(incoming, buffered) {
			return fmt.Errorf("tunnel: conflicting retransmission at sequence %d", overlapStart)
		}
	}

	for existingSeq, existing := range c.oooBuf {
		existingEnd := existingSeq + uint64(len(existing))
		overlapStart := max(seq, existingSeq)
		overlapEnd := min(end, existingEnd)
		if overlapStart >= overlapEnd {
			continue
		}
		incoming := data[int(overlapStart-seq):int(overlapEnd-seq)]
		buffered := existing[int(overlapStart-existingSeq):int(overlapEnd-existingSeq)]
		if !bytes.Equal(incoming, buffered) {
			return fmt.Errorf("tunnel: conflicting retransmission at sequence %d", overlapStart)
		}
	}
	return nil
}

func (c *meekVirtualConn) notifyReceive() {
	select {
	case c.receiveChanged <- struct{}{}:
	default:
	}
}

// reapStaleOOO drops out-of-order entries the read cursor has already passed
// and re-keys a partially covered tail at the cursor. It refreshes the cached
// minimum on the way out, so the next call is O(1) instead of another scan.
// Caller must hold readCond.L.
func (c *meekVirtualConn) reapStaleOOO() {
	// Process stale ranges in sequence order. Map iteration is deliberately
	// randomized by Go; allowing it to choose the winner of overlapping bytes
	// makes the reconstructed stream nondeterministic.
	keys := make([]uint64, 0, len(c.oooBuf))
	for seq := range c.oooBuf {
		keys = append(keys, seq)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	// An entry already keyed at the cursor starts later than every stale
	// range. Merge it last so earlier sequence ranges retain precedence over
	// their overlap while later ranges can still extend the uncovered tail.
	cursorData := c.oooBuf[c.nextReadSeq]
	if cursorData != nil {
		delete(c.oooBuf, c.nextReadSeq)
		c.oooBytes -= len(cursorData)
	}

	var merged []byte
	for _, seq := range keys {
		if seq >= c.nextReadSeq {
			continue
		}
		data := c.oooBuf[seq]
		if data == nil {
			continue
		}
		delete(c.oooBuf, seq)
		c.oooBytes -= len(data)
		end := seq + uint64(len(data)) // insertion rejects overflow
		if end <= c.nextReadSeq {
			continue
		}
		suffix := data[int(c.nextReadSeq-seq):]
		if len(suffix) > len(merged) {
			merged = append(merged, suffix[len(merged):]...)
		}
	}
	if len(cursorData) > len(merged) {
		merged = append(merged, cursorData[len(merged):]...)
	}
	if len(merged) > 0 {
		c.oooBuf[c.nextReadSeq] = merged
		c.oooBytes += len(merged)
	}

	// Refresh the cached minimum after re-keying. This is the only full scan
	// on the stale-entry path; the steady-state drain remains O(1).
	min, valid := uint64(0), false
	for seq := range c.oooBuf {
		if !valid || seq < min {
			min, valid = seq, true
		}
	}
	c.oooMinSeq = min
	c.oooMinValid = valid
}

// drainContiguous flushes every cached chunk that now sits immediately after
// the read cursor. Caller must hold readCond.L.
func (c *meekVirtualConn) drainContiguous() {
	for {
		// An in-order chunk may cover all or part of previously cached data.
		// Remove fully covered entries and re-key a surviving suffix at the
		// current cursor; otherwise stale entries can consume the OOO budget
		// forever because their original key is now behind nextReadSeq.
		//
		// The cached minimum makes this O(1) in the common case: when it is
		// already ahead of the read cursor nothing can be stale, so the full
		// scan — which is O(len(oooBuf)) and runs on every single delivered
		// chunk — is skipped entirely.
		if !c.oooMinValid || c.oooMinSeq < c.nextReadSeq {
			c.reapStaleOOO()
		}
		nextData, ok := c.oooBuf[c.nextReadSeq]
		if !ok {
			return
		}
		// Never wait while draining: readers must be able to consume the
		// prefix just appended. Read resumes draining when capacity returns.
		if c.isClosed() || c.readBuf.Len()+len(nextData) > c.maxReadBytes {
			return
		}
		// Dropping the smallest key invalidates the cached minimum: the next
		// iteration re-scans and recomputes it.
		if c.oooMinValid && c.oooMinSeq == c.nextReadSeq {
			c.oooMinValid = false
		}
		delete(c.oooBuf, c.nextReadSeq)
		c.oooBytes -= len(nextData)
		c.readBuf.Write(nextData)
		c.readBufBusyAt = time.Now()
		c.nextReadSeq += uint64(len(nextData))
		c.upConsumed.Store(c.nextReadSeq)
	}
}

func (c *meekVirtualConn) updateActive() {
	c.lastActive.Store(time.Now().Unix())
}

func (c *meekVirtualConn) Close() error {
	c.closedOnce.Do(func() {
		if c.closedCh != nil {
			close(c.closedCh)
		}
	})
	if !c.closedFlag.CompareAndSwap(false, true) {
		return nil
	}
	if c.budget != nil {
		c.budget.used.Add(-c.reservation)
	}
	c.readCond.L.Lock()
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	c.oooBuf = nil
	c.oooBytes = 0
	c.oooMinSeq = 0
	c.oooMinValid = false
	c.readCond.Broadcast()
	c.readCond.L.Unlock()

	if c.writeBuf != nil {
		c.writeBuf.Close()
	}
	return nil
}

func (c *meekVirtualConn) LocalAddr() net.Addr  { return c.local }
func (c *meekVirtualConn) RemoteAddr() net.Addr { return c.remote }
func (c *meekVirtualConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *meekVirtualConn) SetReadDeadline(t time.Time) error {
	c.readCond.L.Lock()
	defer c.readCond.L.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	c.readDeadline = t
	if c.readTimer != nil {
		c.readTimer.Stop()
	}
	if !t.IsZero() {
		c.readTimer = time.AfterFunc(time.Until(t), func() {
			c.readCond.L.Lock()
			c.readCond.Broadcast()
			c.readCond.L.Unlock()
		})
	}
	c.readCond.Broadcast()
	return nil
}
func (c *meekVirtualConn) SetWriteDeadline(t time.Time) error { return c.writeBuf.setWriteDeadline(t) }

func (c *meekVirtualConn) readDeadlineError() error {
	c.readCond.L.Lock()
	defer c.readCond.L.Unlock()
	if deadlineExpired(c.readDeadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}
