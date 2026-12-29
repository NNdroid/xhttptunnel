package tunnel

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"
)

const maxDownlinkPrefetch = 8

// ValidateConcurrentPollRequests validates the public v6 Poll concurrency
// setting. Zero selects the default; explicit values from 1 through 32 are
// accepted, with one preserving the serial single-flight behavior.
func ValidateConcurrentPollRequests(n int) error {
	if n == 0 || (n >= 1 && n <= maxPollWorkersLimit) {
		return nil
	}
	return fmt.Errorf("max_concurrent_poll_requests must be 0 or 1-%d", maxPollWorkersLimit)
}

func resolveV6PollConcurrency(requested, legacy int) (int, error) {
	if legacy != 0 {
		if err := ValidatePollWorkers(legacy); err != nil {
			return 0, err
		}
	}
	if requested == 0 {
		requested = legacy
	}
	if err := ValidateConcurrentPollRequests(requested); err != nil {
		return 0, err
	}
	return pollConcurrencyLimit(requested), nil
}

func pollConcurrency(info V6SessionInfo) int {
	if info.MaxConcurrentPollRequests > 0 {
		return pollConcurrencyLimit(info.MaxConcurrentPollRequests)
	}
	if info.MaxPollWorkers > 0 {
		return pollConcurrencyLimit(info.MaxPollWorkers)
	}
	return maxPumpWorkers
}

func pollConcurrencyLimit(n int) int {
	if n <= 0 {
		return maxPumpWorkers
	}
	if n > maxPollWorkersLimit {
		return maxPollWorkersLimit
	}
	if n < 1 {
		return 1
	}
	return n
}

// v6PollConcurrencyController adapts the active Poll request count between
// one and the authenticated negotiated ceiling. It starts at the negotiated
// ceiling, recovers additively after failures, and requires three consecutive
// RTT inflation samples before reducing the active request count. Congested
// samples do not inflate the healthy RTT baseline.
type v6PollConcurrencyController struct {
	current           int
	ceiling           int
	srtt              time.Duration
	minRTT            time.Duration
	congestionSamples int
}

func newV6PollConcurrencyController(ceiling int) *v6PollConcurrencyController {
	if ceiling < 1 {
		ceiling = 1
	}
	if ceiling > maxPollWorkersLimit {
		ceiling = maxPollWorkersLimit
	}
	return &v6PollConcurrencyController{current: ceiling, ceiling: ceiling}
}

func (c *v6PollConcurrencyController) observeSuccess(rtt time.Duration) {
	if c == nil || rtt <= 0 {
		return
	}
	if c.minRTT == 0 || rtt < c.minRTT {
		c.minRTT = rtt
	}
	congested := false
	if c.srtt > 0 && c.minRTT > 0 {
		threshold := c.minRTT * 3
		if srttThreshold := c.srtt * 5 / 2; srttThreshold > threshold {
			threshold = srttThreshold
		}
		congested = rtt > threshold && rtt-c.minRTT > 50*time.Millisecond
	}
	if congested {
		c.congestionSamples++
	} else {
		c.congestionSamples = 0
		if c.srtt == 0 {
			c.srtt = rtt
		} else {
			c.srtt = (7*c.srtt + rtt) / 8
		}
	}
	if c.congestionSamples >= 3 {
		c.current = decreaseV6PollConcurrency(c.current)
		c.congestionSamples = 0
		return
	}
	c.current = increaseV6PollConcurrency(c.current, c.ceiling)
}

func (c *v6PollConcurrencyController) observeFailure() {
	if c != nil {
		c.current = decreaseV6PollConcurrency(c.current)
		c.congestionSamples = 0
	}
}

func increaseV6PollConcurrency(current, ceiling int) int {
	if ceiling < 1 {
		return 1
	}
	if current < 1 {
		current = 1
	}
	if current >= ceiling {
		return ceiling
	}
	return current + 1
}

func decreaseV6PollConcurrency(current int) int {
	if current <= 1 {
		return 1
	}
	next := current / 2
	if next < 1 {
		return 1
	}
	return next
}

type v6ConcurrentPollJob struct {
	seq                  uint64
	end                  uint64
	payload              []byte
	payloadBuf           *[]byte
	retry                bool
	idle                 bool
	interruptedForUplink bool
	interruptedForGap    bool
	gapRepair            bool
	cancel               context.CancelFunc
	dispatchedAt         time.Time
}

type v6ConcurrentPollResult struct {
	job    *v6ConcurrentPollJob
	result V6PollEnvelope
	err    error
}

func enqueueV6PollRetry(retries []*v6ConcurrentPollJob, job *v6ConcurrentPollJob) []*v6ConcurrentPollJob {
	if job == nil {
		return retries
	}
	index := len(retries)
	for i, queued := range retries {
		if queued == nil || job.seq < queued.seq {
			index = i
			break
		}
	}
	retries = append(retries, nil)
	copy(retries[index+1:], retries[index:])
	retries[index] = job
	return retries
}

// v6PollRetryBlockerDeadline delays retransmitting a later range while an
// earlier unacknowledged range is still in flight. The earlier request's
// bounded request timeout is the RTO fallback.
func v6PollRetryBlockerDeadline(job *v6ConcurrentPollJob, inFlight map[*v6ConcurrentPollJob]struct{}, acked uint64, requestTimeout time.Duration) (time.Time, bool) {
	if job == nil {
		return time.Time{}, false
	}
	var blocker *v6ConcurrentPollJob
	for candidate := range inFlight {
		if candidate == nil || candidate.idle || candidate.seq >= job.seq || candidate.end <= acked {
			continue
		}
		if blocker == nil || candidate.seq < blocker.seq {
			blocker = candidate
		}
	}
	if blocker == nil {
		return time.Time{}, false
	}
	return blocker.dispatchedAt.Add(requestTimeout), true
}

func releaseV6PollJobPayload(job *v6ConcurrentPollJob) {
	if job == nil {
		return
	}
	if job.payloadBuf != nil {
		safelyPutSendBuf(job.payloadBuf)
		job.payloadBuf = nil
	}
	job.payload = nil
}

// v6PollFailureNeedsDownlinkReplay reports whether a failed response must
// force the next Poll to rewind the server's downlink dispatch cursor. An
// idle Poll always needs this recovery; a data Poll needs it when another
// concurrent response has already cumulatively ACKed its uplink range.
func v6PollFailureNeedsDownlinkReplay(job *v6ConcurrentPollJob, acked uint64) bool {
	return job != nil && (job.idle || job.end <= acked)
}

// v6PollFailureReducesConcurrency keeps explicit origin throttling (429)
// separate from transport/congestion failures. A 429 asks the client to slow
// down, not to halve its worker count on the first response.
func v6PollFailureReducesConcurrency(err error) bool {
	status, ok := v6PollHTTPStatus(err)
	return !ok || status != 429
}

type v6ConcurrentPollDownlinkResult struct {
	bytes int
	err   error
}

type v6PollSchedulerTimingObserver interface {
	pollSchedulerTimingEnabled() bool
	observePollScheduler(stage string, elapsed time.Duration)
}

type v6PollSchedulerStateObserver interface {
	pollSchedulerStateEnabled() bool
	observePollSchedulerState(state string)
}

func observeV6PollScheduler(session v6PollSession, stage string, started time.Time) {
	if observer, ok := session.(v6PollSchedulerTimingObserver); ok && observer.pollSchedulerTimingEnabled() {
		observer.observePollScheduler(stage, time.Since(started))
	}
}

// runV6ConcurrentPollPump keeps a bounded set of authenticated Poll requests
// in flight. The scheduler alone allocates byte ranges; workers only execute
// immutable jobs. HTTP completion order therefore cannot change uplink
// sequence allocation or downlink delivery order.
func runV6ConcurrentPollPump(
	ctx context.Context,
	vc *meekVirtualConn,
	session v6PollSession,
	info V6SessionInfo,
	chunkSize int,
	lg *zap.Logger,
) {
	workers := info.MaxConcurrentPollRequests
	if workers == 0 {
		workers = info.MaxPollWorkers
	}
	if workers <= 0 {
		workers = maxPumpWorkers
	}
	if workers > maxPollWorkersLimit {
		workers = maxPollWorkersLimit
	}
	if workers < 1 {
		workers = 1
	}
	concurrency := newV6PollConcurrencyController(workers)
	activeWorkers := concurrency.current

	vc.readCond.L.Lock()
	oooBudget := vc.maxOOOBytes
	vc.readCond.L.Unlock()

	// The byte flight window is independent of the request-count limit. A
	// completed HTTP request frees a worker even when the cumulative ACK has
	// not advanced yet; continue filling that worker until the negotiated
	// receive/window budget is exhausted.
	maxInFlightBytes := workers * chunkSize
	if info.WindowSizeBytes > 0 {
		maxInFlightBytes = int(info.WindowSizeBytes)
	}
	if maxInFlightBytes < chunkSize {
		maxInFlightBytes = chunkSize
	}

	requestTimeout := pollRequestTimeout(info.LongPollTimeout)
	results := make(chan v6ConcurrentPollResult, workers)
	downlinkDone := make(chan v6ConcurrentPollDownlinkResult, workers*4)
	downlinkPending := 0
	downlinkPendingBytes := 0
	if lg != nil {
		lg.Debug("v6 adaptive Poll scheduler started",
			zap.Int("negotiated_request_ceiling", workers),
			zap.Int("initial_active_requests", activeWorkers),
			zap.Int("max_in_flight_bytes", maxInFlightBytes))
	}
	inFlight := make(map[*v6ConcurrentPollJob]struct{}, workers)
	retries := make([]*v6ConcurrentPollJob, 0, workers)
	idleJobs := make(map[*v6ConcurrentPollJob]struct{}, workers)
	var workersWG sync.WaitGroup
	defer func() {
		for job := range inFlight {
			if job.cancel != nil {
				job.cancel()
			}
		}
		workersWG.Wait()
		for job := range inFlight {
			releaseV6PollJobPayload(job)
		}
		for _, job := range retries {
			releaseV6PollJobPayload(job)
		}
	}()
	downlinkPrefetchTarget := 1
	retryNext := false
	gapRepairActive := false
	var acked, dispatchSeq uint64
	ackStarted := make(map[uint64]time.Time, workers*2)
	var retryAt, idleRetryAt time.Time
	failures := 0
	failureThreshold := pollFailureThreshold(requestTimeout)
	recordPollFailure := func(err error) (time.Duration, bool) {
		status, hasStatus := v6PollHTTPStatus(err)
		throttled := hasStatus && status == 429
		if v6PollFailureReducesConcurrency(err) {
			concurrency.observeFailure()
			activeWorkers = concurrency.current
		}
		failures++
		if failures >= failureThreshold {
			vc.setCloseErr(fmt.Errorf("tunnel: v6 Poll failed %d consecutive times (budget %s): %w",
				failures, pollFailureBudget, err))
			return 0, true
		}
		if throttled || failures > 1 {
			return pollRestartBackoff(failures), false
		}
		return pollFailureRetryInterval, false
	}
	// A terminal Close can race with other concurrent Poll responses that
	// already carry downlink bytes. Stop dispatching new work, but drain every
	// admitted response and its receive-buffer write before closing the stream.
	closeReceived := false

	publishState := func() {}
	if observer, ok := session.(v6PollSchedulerStateObserver); ok && observer.pollSchedulerStateEnabled() {
		publishState = func() {
			var outstanding uint64
			if dispatchSeq > acked {
				outstanding = dispatchSeq - acked
			}
			retryBytes := uint64(0)
			for _, job := range retries {
				if job != nil && job.end > job.seq {
					retryBytes += job.end - job.seq
				}
			}
			dataInFlight := len(inFlight) - len(idleJobs)
			state := fmt.Sprintf(
				"dispatch=%d acked=%d outstanding=%d write_buf=%d undispatched=%d max_flight=%d active=%d ceiling=%d in_flight=%d data_in_flight=%d idle=%d retries=%d retry_bytes=%d downlink_pending=%d downlink_pending_bytes=%d retry_next=%t failures=%d",
				dispatchSeq, acked, outstanding, vc.writeBuf.Len(), vc.writeBuf.undispatched(dispatchSeq),
				maxInFlightBytes, activeWorkers, workers, len(inFlight), dataInFlight, len(idleJobs),
				len(retries), retryBytes, downlinkPending, downlinkPendingBytes, retryNext, failures,
			)
			observer.observePollSchedulerState(state)
		}
	}

	launch := func(job *v6ConcurrentPollJob) {
		requestCtx, cancel := context.WithTimeout(ctx, requestTimeout)
		job.cancel = cancel
		inFlight[job] = struct{}{}
		launchedAt := time.Now()
		job.dispatchedAt = launchedAt
		if job.end > job.seq {
			ackStarted[job.end] = launchedAt
		}
		if job.idle {
			idleJobs[job] = struct{}{}
		}
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			observeV6PollScheduler(session, "worker_start_delay", launchedAt)
			var result V6PollEnvelope
			var err error
			if job.retry {
				result, err = session.PollRetry(requestCtx, job.seq, vc.upConsumed.Load(), job.payload)
			} else {
				result, err = session.Poll(requestCtx, job.seq, vc.upConsumed.Load(), job.payload)
			}
			cancel()
			select {
			case results <- v6ConcurrentPollResult{job: job, result: result, err: err}:
			case <-ctx.Done():
			}
		}()
	}

	removeAckedRetries := func() {
		kept := retries[:0]
		for _, job := range retries {
			if job.end <= acked {
				if job.retry {
					retryNext = true
				}
				releaseV6PollJobPayload(job)
				continue
			}
			if job.seq < acked {
				skip := acked - job.seq
				job.payload = job.payload[int(skip):]
				job.seq = acked
			}
			kept = append(kept, job)
		}
		retries = kept
	}

	for ctx.Err() == nil && !vc.isClosed() {
		// A later downlink range can be buffered while the earliest range is
		// permanently missing. Once all data Polls and receive-buffer writes
		// have drained, cancel parked idle Polls so one PollRetry can rewind
		// the server to the client's contiguous receive ACK.
		vc.readCond.L.Lock()
		downlinkGap := vc.oooMinValid && vc.oooMinSeq > vc.nextReadSeq
		vc.readCond.L.Unlock()
		dataInFlight := len(inFlight) - len(idleJobs)
		if downlinkGap && downlinkPending == 0 && dataInFlight == 0 && !gapRepairActive && !closeReceived {
			gapRepairActive = true
			if len(idleJobs) == 0 && len(inFlight) == 0 {
				retryNext = true
			} else {
				for job := range idleJobs {
					job.interruptedForGap = true
					job.cancel()
				}
			}
		}
		if closeReceived && len(inFlight) == 0 && downlinkPending == 0 {
			return
		}
		downlinkBackpressured := downlinkPending >= activeWorkers*4 ||
			(oooBudget > 0 && downlinkPendingBytes >= oooBudget)
		if vc.closePending() {
			for job := range idleJobs {
				job.interruptedForUplink = true
				job.cancel()
			}
		}

		// Fill every available slot with a retry or a fresh, non-overlapping
		// range. The outstanding byte span is bounded independently of the
		// ring's total capacity, so delayed ACKs cannot grow the flight window.
		var retryWaitUntil time.Time
		if len(retries) > 0 {
			if deadline, blocked := v6PollRetryBlockerDeadline(retries[0], inFlight, acked, requestTimeout); blocked {
				retryWaitUntil = deadline
			}
		}
		for !closeReceived && len(inFlight) < activeWorkers {
			now := time.Now()
			if len(retries) > 0 {
				job := retries[0]
				if job.end <= acked {
					if job.retry {
						retryNext = true
					}
					retries = retries[1:]
					releaseV6PollJobPayload(job)
					continue
				}
				if deadline, blocked := v6PollRetryBlockerDeadline(job, inFlight, acked, requestTimeout); blocked && now.Before(deadline) {
					retryWaitUntil = deadline
					break
				}
				if !retryAt.IsZero() && now.Before(retryAt) {
					break
				}
				retries = retries[1:]
				retryAt = time.Time{}
				job.gapRepair = gapRepairActive && retryNext
				launch(job)
				if retryNext {
					retryNext = false
				}
				continue
			}

			if dispatchSeq < acked {
				dispatchSeq = acked
			}
			outstanding := dispatchSeq - acked
			if outstanding < uint64(maxInFlightBytes) {
				remaining := maxInFlightBytes - int(outstanding)
				if remaining > chunkSize {
					remaining = chunkSize
				}
				payload, seq, buf := vc.writeBuf.GetSlice(acked, dispatchSeq, remaining)
				if len(payload) > 0 {
					if buf == nil {
						payload = append([]byte(nil), payload...)
					}
					dispatchSeq = seq + uint64(len(payload))
					launch(&v6ConcurrentPollJob{
						seq: seq, end: seq + uint64(len(payload)), payload: payload, payloadBuf: buf, retry: retryNext,
						gapRepair: gapRepairActive && retryNext,
					})
					retryNext = false
					continue
				}
				if buf != nil {
					safelyPutSendBuf(buf)
				}
			}

			// Maintain an adaptive pool of empty Polls for downlink. For
			// concurrency > 1, reserve at least one request slot for uplink.
			if !vc.closePending() && len(retries) == 0 && !downlinkBackpressured &&
				(vc.maxOOOBytes <= 0 || downlinkPendingBytes < vc.maxOOOBytes) {
				dataInFlight := len(inFlight) - len(idleJobs)
				prefetchLimit := activeWorkers - dataInFlight - 1
				if activeWorkers == 1 && dataInFlight == 0 {
					// Preserve serial long-poll operation when there is no
					// separate uplink worker to reserve.
					prefetchLimit = 1
				}
				if prefetchLimit < 0 {
					prefetchLimit = 0
				}
				if prefetchLimit > maxDownlinkPrefetch {
					prefetchLimit = maxDownlinkPrefetch
				}
				// Bound the number of outstanding chunk-sized responses by the
				// receive-side OOO budget as well as the worker count.
				if oooBudget > 0 && chunkSize > 0 {
					budgetLimit := oooBudget / chunkSize
					if budgetLimit < 1 {
						budgetLimit = 1
					}
					if prefetchLimit > budgetLimit {
						prefetchLimit = budgetLimit
					}
				}
				effectivePrefetchTarget := downlinkPrefetchTarget
				if effectivePrefetchTarget > prefetchLimit {
					effectivePrefetchTarget = prefetchLimit
				}
				if (idleRetryAt.IsZero() || !now.Before(idleRetryAt)) && (!gapRepairActive || len(inFlight) == 0) {
					for (len(idleJobs) < effectivePrefetchTarget || retryNext) && len(inFlight) < activeWorkers {
						launch(&v6ConcurrentPollJob{seq: dispatchSeq, idle: true, retry: retryNext, gapRepair: gapRepairActive && retryNext})
						retryNext = false
					}
				}
			}
			if vc.closePending() && vc.writeBuf.Len() == 0 {
				for job := range idleJobs {
					if job.cancel != nil {
						job.interruptedForUplink = true
						job.cancel()
					}
				}
				if len(inFlight) == 0 && downlinkPending == 0 {
					return
				}
				break
			}
			break
		}

		// Re-check after filling available slots: dispatching one chunk can
		// bring len(inFlight) up to activeWorkers while a parked idle Poll still
		// blocks further uplink chunks or ready retries.
		if !closeReceived && !vc.closePending() && len(inFlight) >= activeWorkers && len(idleJobs) > 0 {
			effectiveDispatch := dispatchSeq
			if effectiveDispatch < acked {
				effectiveDispatch = acked
			}
			outstanding := effectiveDispatch - acked
			uplinkReady := outstanding < uint64(maxInFlightBytes) &&
				vc.writeBuf.undispatched(effectiveDispatch) > 0
			retryReady := retryNext
			if !retryReady && len(retries) > 0 && (retryAt.IsZero() || !time.Now().Before(retryAt)) {
				deadline, blocked := v6PollRetryBlockerDeadline(retries[0], inFlight, acked, requestTimeout)
				retryReady = !blocked || !time.Now().Before(deadline)
			}
			alreadyInterrupting := false
			for job := range idleJobs {
				if job.interruptedForUplink || job.interruptedForGap {
					alreadyInterrupting = true
					break
				}
			}
			if (uplinkReady || retryReady) && !alreadyInterrupting {
				for job := range idleJobs {
					job.interruptedForUplink = true
					job.cancel()
					break
				}
			}
		}

		var timerC <-chan time.Time
		var timer *time.Timer
		var due time.Time
		if len(retries) > 0 && !retryAt.IsZero() {
			due = retryAt
		}
		if len(idleJobs) == 0 && len(inFlight) == 0 && len(retries) == 0 && !idleRetryAt.IsZero() &&
			(due.IsZero() || idleRetryAt.Before(due)) {
			due = idleRetryAt
		}
		if !retryWaitUntil.IsZero() && (due.IsZero() || retryWaitUntil.After(due)) {
			due = retryWaitUntil
		}
		if !due.IsZero() {
			delay := time.Until(due)
			if delay < 0 {
				delay = 0
			}
			timer = time.NewTimer(delay)
			timerC = timer.C
		}

		stopTimer := func() {
			if timer != nil {
				timer.Stop()
			}
		}
		publishState()
		waitStarted := time.Now()
		select {
		case completed := <-results:
			stopTimer()
			job := completed.job
			delete(inFlight, job)
			delete(idleJobs, job)
			if job.cancel != nil {
				job.cancel()
			}
			if completed.err != nil {
				if job.gapRepair {
					gapRepairActive = false
				}
				if ctx.Err() != nil {
					releaseV6PollJobPayload(job)
					return
				}
				if closeReceived {
					releaseV6PollJobPayload(job)
					continue
				}
				if errors.Is(completed.err, errServerSessionGone) || errors.Is(completed.err, errAuthRejected) ||
					errors.Is(completed.err, errTargetDenied) || errors.Is(completed.err, errV6PollRejected) {
					releaseV6PollJobPayload(job)
					vc.setCloseErr(completed.err)
					return
				}
				if job.idle {
					if vc.closePending() && vc.writeBuf.Len() == 0 {
						continue
					}
					if v6PollFailureNeedsDownlinkReplay(job, acked) {
						retryNext = true
					}
					if job.interruptedForUplink || job.interruptedForGap {
						idleRetryAt = time.Time{}
					} else {
						delay, terminal := recordPollFailure(completed.err)
						if terminal {
							releaseV6PollJobPayload(job)
							return
						}
						idleRetryAt = time.Now().Add(delay)
					}
					continue
				}
				delay, terminal := recordPollFailure(completed.err)
				if terminal {
					releaseV6PollJobPayload(job)
					return
				}
				if job.end > acked {
					job.retry = true
					retries = enqueueV6PollRetry(retries, job)
					retryAt = time.Now().Add(delay)
				} else {
					// Another concurrent response already ACKed this uplink
					// range, so retransmitting its payload is unnecessary. The
					// failed response may still have carried downlink bytes;
					// force the next Poll to replay from the current peer ACK.
					if v6PollFailureNeedsDownlinkReplay(job, acked) {
						retryNext = true
					}
					releaseV6PollJobPayload(job)
				}
				continue
			}
			if completed.result.Ack > dispatchSeq || !vc.writeBuf.validAck(completed.result.Ack) {
				releaseV6PollJobPayload(job)
				vc.setCloseErr(fmt.Errorf("tunnel: invalid v6 uplink acknowledgement %d (dispatched through %d)", completed.result.Ack, dispatchSeq))
				return
			}
			if job.gapRepair {
				gapRepairActive = false
			}
			keepJobForAck := false
			if !job.idle {
				concurrency.observeSuccess(time.Since(job.dispatchedAt))
				activeWorkers = concurrency.current
				// A successful HTTP response does not imply that the peer has
				// cumulatively accepted the entire uplink range. This can happen
				// when an earlier range is delayed and the receive side reports
				// the first missing sequence. Retain and resend the unacknowledged
				// suffix for every concurrency level; otherwise dispatchSeq can
				// move beyond a permanent hole and no later request can fill it.
				if completed.result.Ack < job.end {
					retrySeq := completed.result.Ack
					if retrySeq < acked {
						retrySeq = acked
					}
					if retrySeq < job.seq {
						retrySeq = job.seq
					}
					if retrySeq < job.end {
						job.payload = job.payload[int(retrySeq-job.seq):]
						job.seq = retrySeq
						job.retry = false
						retries = enqueueV6PollRetry(retries, job)
						retryAt = time.Time{}
						keepJobForAck = true
					}
				}
			} else if len(completed.result.Payload) >= chunkSize/2 {
				if downlinkPrefetchTarget < maxDownlinkPrefetch {
					downlinkPrefetchTarget++
				}
			} else if len(completed.result.Payload) == 0 {
				downlinkPrefetchTarget = 1
			}
			failures = 0
			retryAt = time.Time{}
			idleRetryAt = time.Time{}
			// Concurrent responses may carry an older cumulative ACK than a
			// response already processed. Such a response is stale, not fatal.
			if completed.result.Ack > acked {
				acked = completed.result.Ack
				now := time.Now()
				for end, dispatchedAt := range ackStarted {
					if end <= acked {
						if observer, ok := session.(v6PollSchedulerTimingObserver); ok && observer.pollSchedulerTimingEnabled() {
							observer.observePollScheduler("dispatch_to_ack", now.Sub(dispatchedAt))
						}
						delete(ackStarted, end)
					}
				}
				vc.writeBuf.acknowledge(acked)
				removeAckedRetries()
			}
			if len(completed.result.Payload) > 0 {
				seq := completed.result.Seq
				payload := completed.result.Payload
				downlinkPending++
				downlinkPendingBytes += len(payload)
				payloadBytes := len(payload)
				go func() {
					started := time.Now()
					_, err := vc.PutReadDataContext(ctx, seq, payload)
					observeV6PollScheduler(session, "downlink_buffer_admission", started)
					select {
					case downlinkDone <- v6ConcurrentPollDownlinkResult{bytes: payloadBytes, err: err}:
					case <-ctx.Done():
					}
				}()
			}
			if !keepJobForAck {
				releaseV6PollJobPayload(job)
			}
			if completed.result.Closed {
				closeReceived = true
				// Record the authenticated terminal Close immediately, but do
				// not request local shutdown yet: other admitted Polls may
				// still carry downlink bytes that must be delivered first.
				vc.markPeerClose()
			}
			vc.updateActive()

		case completed := <-downlinkDone:
			stopTimer()
			downlinkPending--
			downlinkPendingBytes -= completed.bytes
			if downlinkPendingBytes < 0 {
				downlinkPendingBytes = 0
			}
			if completed.err != nil {
				if ctx.Err() != nil || vc.isClosed() {
					return
				}
				vc.setCloseErr(fmt.Errorf("tunnel: accept v6 downlink: %w", completed.err))
				return
			}
		case <-vc.writeBuf.changed:
			stopTimer()
			observeV6PollScheduler(session, "uplink_buffer_wait", waitStarted)
		case <-timerC:
			stopTimer()
		case <-ctx.Done():
			stopTimer()
			return
		}
		if timer != nil {
			timer.Stop()
		}
	}
}
