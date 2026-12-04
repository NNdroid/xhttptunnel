package tunnel

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

func TestIdlePollerLimit(t *testing.T) {
	maxLimit := maxIdlePollers
	if strconv.IntSize == 32 {
		maxLimit = 2
	}
	want3, want4 := 2, 3
	if maxLimit < 3 {
		want4 = maxLimit
	}
	if maxLimit < 2 {
		want3 = maxLimit
	}
	for _, tc := range []struct {
		workers int
		want    int
	}{
		{workers: 0, want: 1},
		{workers: 1, want: 1},
		{workers: 2, want: 1},
		{workers: 3, want: want3},
		{workers: 4, want: want4},
		{workers: 5, want: maxLimit},
		{workers: 8, want: maxLimit},
		{workers: 32, want: maxLimit},
	} {
		if got := idlePollerLimit(tc.workers); got != tc.want {
			t.Errorf("idlePollerLimit(%d) = %d, want %d", tc.workers, got, tc.want)
		}
	}
}

func TestReserveIdlePollerIsBoundedUnderConcurrency(t *testing.T) {
	const limit = 4
	var count int32
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if reserveIdlePoller(&count, limit) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := accepted.Load(); got != limit {
		t.Fatalf("reserved %d idle pollers, want %d", got, limit)
	}
	if got := atomic.LoadInt32(&count); got != limit {
		t.Fatalf("idle poller counter = %d, want %d", got, limit)
	}
}
