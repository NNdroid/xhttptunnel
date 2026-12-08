package tunnel

import (
	"io"
	"testing"
	"time"

	"go.uber.org/zap"
)

// A graceful Stream shutdown must wake an application goroutine parked in
// Read before the HTTP close handshake finishes.
func TestV6StreamCloseUnblocksReadBeforeCloserReturns(t *testing.T) {
	vc := newMeekVirtualConn("request-close-read", nil, nil, zap.NewNop())
	finishCloser := make(chan struct{})
	conn := newRawXHTTPConn(vc, vc, func() error {
		vc.requestClose()
		<-finishCloser
		return nil
	}, nil, nil, vc)

	readStarted := make(chan struct{})
	readResult := make(chan error, 1)
	go func() {
		close(readStarted)
		_, err := conn.Read(make([]byte, 1))
		readResult <- err
	}()
	<-readStarted

	// Give Read a chance to park on readCond before starting Close.
	select {
	case err := <-readResult:
		t.Fatalf("Read returned before Close: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	closeResult := make(chan error, 1)
	go func() { closeResult <- conn.Close() }()
	select {
	case err := <-readResult:
		if err != io.EOF {
			t.Fatalf("Read error = %v, want EOF", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake the blocked Read before its closer returned")
	}

	close(finishCloser)
	select {
	case err := <-closeResult:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not return after the closer was released")
	}
	_ = vc.Close()
}
