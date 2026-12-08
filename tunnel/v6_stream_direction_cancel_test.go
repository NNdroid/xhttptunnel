package tunnel

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// v6DirectionalCancelTransport gives each HTTP direction an independently
// cancellable child context while preserving cancellation from the parent
// Stream session. It exercises the actual net/http transport, not a fake
// RoundTripper response.
type v6DirectionalCancelTransport struct {
	base    http.RoundTripper
	started chan string
	mu      sync.Mutex
	cancel  map[string]context.CancelFunc
}

func (t *v6DirectionalCancelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	t.mu.Lock()
	if t.cancel == nil {
		t.cancel = make(map[string]context.CancelFunc)
	}
	t.cancel[req.Method] = cancel
	t.mu.Unlock()
	t.started <- req.Method
	return t.base.RoundTrip(req.Clone(ctx))
}

func (t *v6DirectionalCancelTransport) cancelMethod(method string) bool {
	t.mu.Lock()
	cancel := t.cancel[method]
	t.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// TestV6StreamClientSingleDirectionRequestCancellationRetiresPairH1 isolates
// GET and POST cancellation on the HTTP/1.1 transport. H2/H3 coverage belongs
// in the real-server transport matrix, not this httptest.Server fixture.
func TestV6StreamClientSingleDirectionRequestCancellationRetiresPairH1(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
			defer stop()

			const basePath = "/tunnel"
			psk := [pskSize]byte{0x51, 0x62, 0x73, 0x84}
			encodedPSK := encodePSK(psk)
			state := newServerState(8)
			defer state.stop()
			listener := &XHTTPListener{
				connCh:        make(chan *XHTTPConn, 1),
				expectedToken: encodedPSK,
			}
			handler := buildSessionHandler(listener, state, basePath, encodedPSK, "")
			server := httptest.NewServer(handler)
			defer server.Close()

			targetDone := make(chan struct{})
			go func() {
				defer close(targetDone)
				select {
				case targetConn := <-listener.connCh:
					_, _ = io.Copy(io.Discard, targetConn)
					_ = targetConn.Close()
				case <-ctx.Done():
				}
			}()

			offer := sessionConfigOffer{
				ProtocolVersion:        6,
				ChunkSizeBytes:         64 * 1024,
				WindowSizeBytes:        8 << 20,
				MaxPollWorkers:         2,
				LongPollTimeout:        5 * time.Second,
				Modes:                  []string{"stream"},
				PadBody:                true,
				EncryptRequestMetadata: true,
			}
			layer, negotiated, sessionID, err := performV6NoiseHandshakeHTTP(
				ctx, server.Client(), server.URL, basePath, encodedPSK,
				"example.test:443", "tcp", offer,
			)
			if err != nil {
				t.Fatalf("v6 Noise handshake: %v", err)
			}
			if negotiated.Mode != "stream" {
				t.Fatalf("negotiated mode = %q, want stream", negotiated.Mode)
			}

			directional := &v6DirectionalCancelTransport{
				base:    server.Client().Transport,
				started: make(chan string, 2),
			}
			session := newV6ClientSession(
				layer, negotiated, sessionID, "example.test:443", "tcp",
				&http.Client{Transport: directional}, server.URL, basePath, "", nil,
			)
			session.routeKey = deriveV6RouteKey(psk)
			conn, err := newV6StreamXHTTPConn(
				ctx, session, stringAddr("stream-local"), stringAddr("stream-remote"), zap.NewNop(),
			)
			if err != nil {
				t.Fatalf("open v6 Stream adapter: %v", err)
			}
			defer conn.Close()

			seen := make(map[string]bool, 2)
			for len(seen) != 2 {
				select {
				case got := <-directional.started:
					seen[got] = true
				case <-ctx.Done():
					_ = conn.Close()
					t.Fatalf("GET/POST requests did not both start: seen=%v err=%v", seen, ctx.Err())
				}
			}
			if !directional.cancelMethod(method) {
				_ = conn.Close()
				t.Fatalf("no cancellation handle for %s request", method)
			}

			_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
			if _, readErr := conn.Read(make([]byte, 1)); readErr == nil {
				t.Fatalf("client Stream remained readable after cancelling only the %s request", method)
			} else {
				var timeoutErr net.Error
				if errors.As(readErr, &timeoutErr) && timeoutErr.Timeout() {
					t.Fatalf("cancelling only %s left the Stream blocked until its read deadline: %v", method, readErr)
				}
				xconn, ok := conn.(*XHTTPConn)
				if !ok {
					t.Fatalf("unexpected connection type %T", conn)
				}
				if xconn.Err() == nil {
					t.Fatalf("cancelling only %s returned a read error without recording a terminal Stream failure: read=%v", method, readErr)
				}
			}

			id := hex.EncodeToString(sessionID[:])
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				state.sessionsMu.RLock()
				active := state.activeV6Sessions[id]
				state.sessionsMu.RUnlock()
				if active == nil {
					break
				}
				select {
				case <-ticker.C:
				case <-deadline.C:
					t.Fatalf("cancelling only %s did not retire the paired server session", method)
				}
			}
			_ = conn.Close()
			select {
			case <-targetDone:
			case <-time.After(2 * time.Second):
				t.Fatal("target bridge did not close after one HTTP direction was cancelled")
			}
		})
	}
}
