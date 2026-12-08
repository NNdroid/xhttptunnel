package tunnel

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"
)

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
// one and the authenticated negotiated ceiling. It starts at the client's
// requested/server-negotiated ceiling; successful low-latency responses
// recover slots additively after a failure or RTT spike halves the active
// limit. A 20ms floor avoids treating small scheduling jitter as congestion.
type v6PollConcurrencyController struct {
	current int
	ceiling int
	srtt    time.Duration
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
	if c == nil {
		return
	}
	congested := rtt > 0 && c.srtt > 0 && rtt > c.srtt*2 && rtt-c.srtt > 20*time.Millisecond
	if rtt > 0 && c.srtt == 0 {
		c.srtt = rtt
	} else if rtt > 0 {
		c.srtt = (7*c.srtt + rtt) / 8
	}
	if congested {
		c.current = decreaseV6PollConcurrency(c.current)
		return
	}
	c.current = increaseV6PollConcurrency(c.current, c.ceiling)
}

func (c *v6PollConcurrencyController) observeFailure() {
	if c != nil {
		c.current = decreaseV6PollConcurrency(c.current)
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
	seq          uint64
	end          uint64
	payload      []byte
	retry        bool
	idle         bool
	cancel       context.CancelFunc
	dispatchedAt time.Time
}

type v6ConcurrentPollResult struct {
	job    *v6ConcurrentPollJob
	result V6PollEnvelope
	err    error
}

type v6ConcurrentPollDownlinkResult struct {
	bytes int
	err   error
}

type v6PollSchedulerTimingObserver interface {
	pollSchedulerTimingEnabled() bool
	observePollScheduler(stage string, elapsed time.Duration)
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
	if oooBudget > 0 && maxInFlightBytes > oooBudget {
		maxInFlightBytes = oooBudget
	}
	if maxInFlightBytes < chunkSize {
		maxInFlightBytes = chunkSize
	}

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
	var idle *v6ConcurrentPollJob
	var acked, dispatchSeq uint64
	ackStarted := make(map[uint64]time.Time, workers*2)
	var retryAt, idleRetryAt time.Time
	failures := 0

	launch := func(job *v6ConcurrentPollJob) {
		requestCtx, cancel := context.WithTimeout(ctx, pollRequestTimeout(info.LongPollTimeout))
		job.cancel = cancel
		inFlight[job] = struct{}{}
		launchedAt := time.Now()
		job.dispatchedAt = launchedAt
		if job.end > job.seq {
			ackStarted[job.end] = launchedAt
		}
		if job.idle {
			idle = job
		}
		go func() {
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
				continue
			}
			if job.seq < acked {
				skip := acked - job.seq
				job.payload = append([]byte(nil), job.payload[int(skip):]...)
				job.seq = acked
			}
			kept = append(kept, job)
		}
		retries = kept
	}

	for ctx.Err() == nil && !vc.isClosed() {
		downlinkBackpressured := downlinkPending >= activeWorkers*4 ||
			(oooBudget > 0 && downlinkPendingBytes >= oooBudget)
		if idle != nil && (vc.writeBuf.Len() > 0 || vc.closePending()) {
			idle.cancel()
		}

		// Fill every available slot with a retry or a fresh, non-overlapping
		// range. The outstanding byte span is bounded independently of the
		// ring's total capacity, so delayed ACKs cannot grow the flight window.
		for len(inFlight) < activeWorkers {
			now := time.Now()
			if len(retries) > 0 && (retryAt.IsZero() || !now.Before(retryAt)) {
				job := retries[0]
				retries = retries[1:]
				if job.end <= acked {
					continue
				}
				launch(job)
				continue
			}

			if !vc.closePending() && !downlinkBackpressured {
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
						owned := append([]byte(nil), payload...)
						dispatchSeq = seq + uint64(len(owned))
						if buf != nil {
							safelyPutSendBuf(buf)
						}
						launch(&v6ConcurrentPollJob{
							seq: seq, end: seq + uint64(len(owned)), payload: owned,
						})
						continue
					}
					if buf != nil {
						safelyPutSendBuf(buf)
					}
				}
			}

			// Keep one long poll parked only when no data-bearing request is
			// currently active. A new write cancels it and immediately fills
			// the freed slot with data.
			if len(inFlight) == 0 && idle == nil && len(retries) == 0 && (vc.maxOOOBytes <= 0 || downlinkPendingBytes < vc.maxOOOBytes) {
				if vc.closePending() && vc.writeBuf.Len() == 0 {
					if downlinkPending == 0 {
						return
					}
					break
				}
				if idleRetryAt.IsZero() || !now.Before(idleRetryAt) {
					launch(&v6ConcurrentPollJob{seq: dispatchSeq, idle: true})
				}
			}
			break
		}

		var timerC <-chan time.Time
		var timer *time.Timer
		var due time.Time
		if len(retries) > 0 && !retryAt.IsZero() {
			due = retryAt
		}
		if idle == nil && len(inFlight) == 0 && len(retries) == 0 && !idleRetryAt.IsZero() &&
			(due.IsZero() || idleRetryAt.Before(due)) {
			due = idleRetryAt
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
		waitStarted := time.Now()
		select {
		case completed := <-results:
			stopTimer()
			job := completed.job
			delete(inFlight, job)
			if idle == job {
				idle = nil
			}
			if job.cancel != nil {
				job.cancel()
			}
			if completed.err != nil {
				if ctx.Err() != nil {
					if timer != nil {
						timer.Stop()
					}
					return
				}
				if job.idle && (vc.writeBuf.Len() > 0 || vc.closePending()) {
					// This is the expected wake-up path when local data or
					// Close interrupts an otherwise empty long poll.
					idleRetryAt = time.Time{}
					continue
				}
				if !job.idle {
					concurrency.observeFailure()
					activeWorkers = concurrency.current
				}
				failures++
				delay := pollFailureRetryInterval
				if failures > 1 {
					delay = pollRestartBackoff(failures)
				}
				if job.idle {
					idleRetryAt = time.Now().Add(delay)
				} else if job.end > acked {
					job.retry = true
					retries = append(retries, job)
					retryAt = time.Now().Add(delay)
				}
				continue
			}

			if !job.idle {
				concurrency.observeSuccess(time.Since(job.dispatchedAt))
				activeWorkers = concurrency.current
			}
			failures = 0
			retryAt = time.Time{}
			idleRetryAt = time.Time{}
			if completed.result.Ack > dispatchSeq || !vc.writeBuf.validAck(completed.result.Ack) {
				vc.setCloseErr(fmt.Errorf("tunnel: invalid v6 uplink acknowledgement %d (dispatched through %d)", completed.result.Ack, dispatchSeq))
				return
			}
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
			if completed.result.Closed {
				return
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
			if idle != nil {
				idle.cancel()
			}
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
