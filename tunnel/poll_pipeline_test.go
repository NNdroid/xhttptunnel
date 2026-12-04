package tunnel

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestIdlePollerLimit(t *testing.T) {
	for _, tc := range []struct {
		workers int
		want    int
	}{
		{workers: 0, want: 1},
		{workers: 1, want: 1},
		{workers: 2, want: 1},
		{workers: 3, want: 2},
		{workers: 4, want: 2},
		{workers: 5, want: 2},
		{workers: 8, want: 2},
		{workers: 32, want: 2},
	} {
		if got := idlePollerLimit(tc.workers); got != tc.want {
			t.Errorf("idlePollerLimit(%d) = %d, want %d", tc.workers, got, tc.want)
		}
	}
}

func TestReserveIdlePollerIsBoundedUnderConcurrency(t *testing.T) {
	const limit = maxIdlePollers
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
