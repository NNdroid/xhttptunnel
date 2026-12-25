package tunnel

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func waitForInflightWaiters(t *testing.T, g *inflightGroup, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		c := g.m[key]
		got := 0
		if c != nil {
			got = c.waiters
		}
		g.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("inflight waiter count did not reach %d", want)
}

func TestInflightGroupWaiterCancellationIsIndependent(t *testing.T) {
	var g inflightGroup
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	var calls atomic.Int32

	fn := func(ctx context.Context) (interface{}, error) {
		calls.Add(1)
		started <- ctx
		<-release
		return "shared", nil
	}
	leaderResult := make(chan error, 1)
	go func() {
		v, err := g.Do(context.Background(), "key", fn)
		if err == nil && v != "shared" {
			err = errors.New("unexpected shared result")
		}
		leaderResult <- err
	}()
	<-started

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	waiterResult := make(chan error, 1)
	go func() {
		_, err := g.Do(waiterCtx, "key", fn)
		waiterResult <- err
	}()
	waitForInflightWaiters(t, &g, "key", 2)
	cancelWaiter()

	select {
	case err := <-waiterResult:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled waiter remained blocked")
	}

	select {
	case sharedCtx := <-started:
		t.Fatalf("probe unexpectedly started more than once: %v", sharedCtx)
	default:
	}
	close(release)
	if err := <-leaderResult; err != nil {
		t.Fatalf("leader result: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probe calls = %d, want 1", got)
	}
}

func TestInflightGroupLeaderCancellationDoesNotCancelOtherWaiter(t *testing.T) {
	var g inflightGroup
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	fn := func(ctx context.Context) (interface{}, error) {
		started <- ctx
		<-release
		return "ok", nil
	}

	leaderResult := make(chan error, 1)
	go func() {
		_, err := g.Do(leaderCtx, "key", fn)
		leaderResult <- err
	}()
	sharedCtx := <-started

	waiterResult := make(chan error, 1)
	go func() {
		v, err := g.Do(context.Background(), "key", fn)
		if err == nil && v != "ok" {
			err = errors.New("unexpected shared result")
		}
		waiterResult <- err
	}()
	waitForInflightWaiters(t, &g, "key", 2)
	cancelLeader()

	select {
	case err := <-leaderResult:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("leader error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled leader remained blocked")
	}
	if err := sharedCtx.Err(); err != nil {
		t.Fatalf("shared probe context cancelled while another waiter remained: %v", err)
	}

	close(release)
	if err := <-waiterResult; err != nil {
		t.Fatalf("remaining waiter result: %v", err)
	}
}

func TestInflightGroupCancelsWorkWhenLastWaiterLeaves(t *testing.T) {
	var g inflightGroup
	ctx, cancel := context.WithCancel(context.Background())
	workCancelled := make(chan struct{})
	result := make(chan error, 1)

	go func() {
		_, err := g.Do(ctx, "key", func(workCtx context.Context) (interface{}, error) {
			<-workCtx.Done()
			close(workCancelled)
			return nil, workCtx.Err()
		})
		result <- err
	}()
	waitForInflightWaiters(t, &g, "key", 1)
	cancel()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("last cancelled waiter remained blocked")
	}
	select {
	case <-workCancelled:
	case <-time.After(time.Second):
		t.Fatal("shared probe was not cancelled after its last waiter left")
	}
}
