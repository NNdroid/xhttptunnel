package tunnel

import (
	"io"
	"testing"
	"time"

	"go.uber.org/zap"
)

// A graceful Stream shutdown must wake an application goroutine parked in
// Read immediately; waiting for the HTTP close handshake first can otherwise
// leave the local socket blocked for the full close grace period.
func TestMeekVirtualConnRequestCloseUnblocksRead(t *testing.T) {
	conn := newMeekVirtualConn("request-close-read", nil, nil, zap.NewNop())
	readStarted := make(chan struct{})
	readResult := make(chan error, 1)
	go func() {
		close(readStarted)
		_, err := conn.Read(make([]byte, 1))
		readResult <- err
	}()
	<-readStarted

	// Give Read a chance to park on readCond before requesting shutdown.
	select {
	case err := <-readResult:
		t.Fatalf("Read returned before shutdown: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	conn.requestClose()
	select {
	case err := <-readResult:
		if err == nil || err == io.EOF {
			if err != io.EOF {
				t.Fatalf("Read error = %v, want EOF", err)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("requestClose did not wake the blocked Read")
	}
	_ = conn.Close()
}
