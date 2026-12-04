package tunnel

import (
	"testing"
	"time"
)

func TestPollCloseFlushTimeout(t *testing.T) {
	for _, tc := range []struct {
		name string
		wait time.Duration
		want time.Duration
	}{
		{name: "legacy fallback", wait: 0, want: 6 * time.Second},
		{name: "configured short poll", wait: 2 * time.Second, want: 3 * time.Second},
		{name: "configured long poll", wait: 45 * time.Second, want: 46 * time.Second},
		{name: "reject out of range hint", wait: 61 * time.Second, want: 6 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pollCloseFlushTimeout(tc.wait); got != tc.want {
				t.Fatalf("pollCloseFlushTimeout(%s) = %s, want %s", tc.wait, got, tc.want)
			}
		})
	}
}
