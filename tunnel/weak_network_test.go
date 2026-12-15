package tunnel

import (
	"testing"
	"time"
)

// TestPollRestartBackoffIsJittered pins the rule that the recovery backoff
// must not be deterministic.
func TestPollRestartBackoffIsJittered(t *testing.T) {
	// Every round must produce more than one distinct value over enough
	// draws, and every value must stay inside its half-open interval.
	for round := 1; round <= 6; round++ {
		seen := make(map[time.Duration]bool)
		for i := 0; i < 64; i++ {
			d := pollRestartBackoff(round)
			seen[d] = true
			if d <= 0 {
				t.Fatalf("pollRestartBackoff(%d) = %v, want a positive delay", round, d)
			}
			if d > pollRestartBackoffCap {
				t.Fatalf("pollRestartBackoff(%d) = %v, which exceeds the cap %v", round, d, pollRestartBackoffCap)
			}
		}
		if len(seen) < 2 {
			t.Fatalf("pollRestartBackoff(%d) returned a single value %v across 64 draws: the delay is not jittered", round, seen)
		}
	}
}

// TestPollRestartBackoffGrowsAndCaps pins the shape of the curve: it starts
// small, grows, and stops at the cap. A backoff that never grows hammers the
// edge; one that never caps never comes back.
func TestPollRestartBackoffGrowsAndCaps(t *testing.T) {
	// The nominal sequence behind the jitter: 2s, 4s, 8s, 16s, 30s, 30s.
	// The jittered value is drawn from the upper half of each interval, so
	// the minimum observable delay is half the nominal one.
	nominal := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for i, want := range nominal {
		round := i + 1
		min := want / 2
		for draw := 0; draw < 32; draw++ {
			got := pollRestartBackoff(round)
			if got < min || got > want {
				t.Fatalf("pollRestartBackoff(%d) = %v, want it within [%v, %v]", round, got, min, want)
			}
		}
	}
}
