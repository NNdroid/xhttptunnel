package tunnel

import (
	"context"
	"errors"
	"testing"
	"time"
)

func testV6StreamID(seed byte) [16]byte {
	var id [16]byte
	id[0] = seed
	return id
}

func TestV6StreamCoordinatorPairsOneDownlinkAndUplink(t *testing.T) {
	for _, firstRole := range []struct {
		name string
		role v6StreamRole
	}{
		{name: "downlink-first", role: v6StreamDownlink},
		{name: "uplink-first", role: v6StreamUplink},
	} {
		t.Run(firstRole.name, func(t *testing.T) {
			coordinator := newV6StreamCoordinator(context.Background())
			id := testV6StreamID(1)
			first, err := coordinator.Attach(id, firstRole.role)
			if err != nil {
				t.Fatal(err)
			}
			secondRole := v6StreamDownlink
			if firstRole.role == v6StreamDownlink {
				secondRole = v6StreamUplink
			}
			second, err := coordinator.Attach(id, secondRole)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := first.WaitPair(ctx); err != nil {
				t.Fatalf("first direction wait for pair: %v", err)
			}
			if err := second.WaitPair(ctx); err != nil {
				t.Fatalf("second direction wait for pair: %v", err)
			}
		})
	}
}

func TestV6StreamCoordinatorRejectsDuplicateAndMismatchedAttach(t *testing.T) {
	coordinator := newV6StreamCoordinator(context.Background())
	id := testV6StreamID(2)
	if _, err := coordinator.Attach(id, v6StreamDownlink); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.Attach(id, v6StreamDownlink); !errors.Is(err, errV6StreamBusy) {
		t.Fatalf("duplicate downlink error = %v, want %v", err, errV6StreamBusy)
	}
	if _, err := coordinator.Attach(testV6StreamID(3), v6StreamUplink); !errors.Is(err, errV6StreamMismatch) {
		t.Fatalf("mismatched stream ID error = %v, want %v", err, errV6StreamMismatch)
	}
}

func TestV6StreamCoordinatorWaitPairHonorsProbeCancellation(t *testing.T) {
	coordinator := newV6StreamCoordinator(context.Background())
	lease, err := coordinator.Attach(testV6StreamID(4), v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := lease.WaitPair(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitPair error = %v, want context.Canceled", err)
	}
	lease.Abort()
}

func TestV6StreamCoordinatorAbortCancelsCompanion(t *testing.T) {
	coordinator := newV6StreamCoordinator(context.Background())
	id := testV6StreamID(5)
	down, err := coordinator.Attach(id, v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	up, err := coordinator.Attach(id, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	down.Abort()
	select {
	case <-up.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("aborting one direction did not cancel its companion")
	}
	if _, err := coordinator.Attach(id, v6StreamDownlink); !errors.Is(err, errV6StreamTerminated) {
		t.Fatalf("attach after abort error = %v, want %v", err, errV6StreamTerminated)
	}
}

func TestV6StreamCoordinatorUplinkHalfCloseKeepsDownlinkAlive(t *testing.T) {
	coordinator := newV6StreamCoordinator(context.Background())
	id := testV6StreamID(6)
	down, err := coordinator.Attach(id, v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	up, err := coordinator.Attach(id, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	up.Complete()
	select {
	case <-down.Context().Done():
		t.Fatal("uplink half-close cancelled the downlink")
	default:
	}
	down.Complete()
	select {
	case <-up.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("both directional Close records did not terminate the stream")
	}
}
