package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// waitForV6HandshakeBudget keeps this integration test within the same
// per-source handshake/confirm/close budget enforced in production. HTTP/3
// completes the setup quickly enough that all cancellation sessions can
// otherwise hit the fixed-window limit in one burst.
func waitForV6HandshakeBudget(ctx context.Context, t *testing.T, server *Server, source string, cost int) {
	t.Helper()
	for {
		limiter := server.state.v6HandshakeLimiter
		if limiter == nil {
			return
		}
		limiter.mu.Lock()
		bucket, ok := limiter.buckets[source]
		var wait time.Duration
		if ok && bucket.count+cost > v6HandshakeRateLimit {
			wait = time.Until(bucket.start.Add(v6HandshakeRateWindow))
		}
		limiter.mu.Unlock()
		if wait <= 0 {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatalf("waiting for v6 handshake rate-limit window: %v", ctx.Err())
		case <-timer.C:
		}
	}
}

func TestV6StreamE2E_H1H2H3(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scheme string
		alpn   string
	}{
		{name: "http1", scheme: "tcp://127.0.0.1:0", alpn: "h1"},
		{name: "http2", scheme: "tcp://127.0.0.1:0", alpn: "h2"},
		{name: "http3", scheme: "tcp+udp://127.0.0.1:0", alpn: "h3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()

			certDir := t.TempDir()
			certFile := filepath.Join(certDir, "cert.pem")
			keyFile := filepath.Join(certDir, "key.pem")
			if err := GenerateSelfSignedCert(certFile, keyFile, "localhost"); err != nil {
				t.Fatalf("generate test certificate: %v", err)
			}

			echoAddr, closeEcho := startTCPEchoServer(t)
			logCore, observedLogs := observer.New(zap.DebugLevel)
			serverLogger := zap.New(logCore)
			defer closeEcho()

			var psk [pskSize]byte
			for i := range psk {
				psk[i] = byte(i + len(tc.alpn) + 17)
			}
			secret := encodePSK(psk)

			server, err := NewServer(ServerConfig{
				Listen:         tc.scheme,
				Path:           "/stream",
				PSK:            secret,
				CertFile:       certFile,
				KeyFile:        keyFile,
				AllowedTargets: []string{"tcp://" + echoAddr},
				MaxSessions:    16,
				Logger:         serverLogger,
			})
			if err != nil {
				t.Fatalf("create %s origin: %v", tc.name, err)
			}
			defer server.Close()

			serverCtx, stopServer := context.WithCancel(ctx)
			defer stopServer()
			serverErr := make(chan error, 1)
			go func() { serverErr <- server.ListenAndServe(serverCtx) }()

			var addr net.Addr
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for addr == nil {
				select {
				case err := <-serverErr:
					t.Fatalf("start %s origin: %v", tc.name, err)
				case <-ctx.Done():
					t.Fatalf("start %s origin: %v", tc.name, ctx.Err())
				case <-ticker.C:
					addr = server.Addr()
				}
			}

			serverURL, err := url.Parse("https://" + addr.String() + "/stream")
			if err != nil {
				t.Fatalf("parse %s URL: %v", tc.name, err)
			}
			client, err := NewClient(ClientConfig{
				ServerURL:       serverURL.String(),
				PSK:             secret,
				ProtocolVersion: 6,
				SNI:             "localhost",
				ALPN:            tc.alpn,
				Fingerprint:     testCertificateFingerprint(t, certFile),
				StreamMode:      "stream",
				ChunkSizeKB:     64,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			})
			if err != nil {
				t.Fatalf("create v6 %s client: %v", tc.name, err)
			}
			defer client.Close()

			conn, err := client.DialV6Context(ctx, "tcp", echoAddr)
			if err != nil {
				t.Fatalf("dial v6 %s Stream tunnel: %v", tc.name, err)
			}

			payload := make([]byte, 256<<10)
			for i := range payload {
				payload[i] = byte(i*37 + 11)
			}
			if _, err := conn.Write(payload); err != nil {
				_ = conn.Close()
				t.Fatalf("write %s payload: %v", tc.name, err)
			}
			got, err := readFullBefore(conn, len(payload), 25*time.Second)
			if err != nil {
				var connErr error
				if xconn, ok := conn.(*XHTTPConn); ok {
					connErr = xconn.Err()
				}
				t.Fatalf("read %s echo: %v; client conn error: %v; server stats: %+v; server logs: %+v", tc.name, err, connErr, server.Stats(), observedLogs.All())
			}
			if !bytes.Equal(got, payload) {
				_ = conn.Close()
				t.Fatalf("%s Stream echo mismatch", tc.name)
			}
			if err := conn.Close(); err != nil {
				t.Fatalf("close %s Stream connection: %v", tc.name, err)
			}
			// Do not overlap the graceful-close case with the cancellation case:
			// the server registry is the externally observable ownership oracle.
			retireDeadline := time.Now().Add(3 * time.Second)
			for server.Stats().ActiveSessions != 0 && time.Now().Before(retireDeadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := server.Stats().ActiveSessions; got != 0 {
				t.Fatalf("%s graceful close left %d active server sessions", tc.name, got)
			}

			// Cancel several independently paired sessions at once. This exercises
			// concurrent GET/POST teardown on a shared H1/H2/H3 transport; H2/H3
			// in particular must reset only the affected request streams without
			// stranding sibling sessions on the same connection.
			type cancelCase struct {
				cancel context.CancelFunc
				conn   net.Conn
			}
			const cancelFanout = 4
			cases := make([]cancelCase, 0, cancelFanout)
			for i := 0; i < cancelFanout; i++ {
				waitForV6HandshakeBudget(ctx, t, server, "127.0.0.1", 2)
				cancelCtx, cancelSession := context.WithCancel(ctx)
				cancelConn, dialErr := client.DialV6Context(cancelCtx, "tcp", echoAddr)
				if dialErr != nil {
					cancelSession()
					for _, established := range cases {
						established.cancel()
						_ = established.conn.Close()
					}
					t.Fatalf("dial %s cancellation session %d: %v", tc.name, i, dialErr)
				}
				cases = append(cases, cancelCase{cancel: cancelSession, conn: cancelConn})
			}
			// Prove every pair is established and carrying bidirectional data
			// before cancellation; an immediate cancel could test only setup.
			for i, established := range cases {
				payload := []byte{byte(i + 1)}
				if n, writeErr := established.conn.Write(payload); writeErr != nil || n != len(payload) {
					for _, item := range cases {
						item.cancel()
						_ = item.conn.Close()
					}
					t.Fatalf("%s cancellation session %d setup write = %d, %v", tc.name, i, n, writeErr)
				}
				echo, readErr := readFullBefore(established.conn, len(payload), 3*time.Second)
				if readErr != nil || !bytes.Equal(echo, payload) {
					for _, item := range cases {
						item.cancel()
						_ = item.conn.Close()
					}
					t.Fatalf("%s cancellation session %d setup echo = %x, %v", tc.name, i, echo, readErr)
				}
			}
			// Release all four contexts together to expose teardown races.
			for _, established := range cases {
				established.cancel()
			}
			for i, established := range cases {
				_ = established.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, readErr := established.conn.Read(make([]byte, 1)); readErr == nil {
					for _, item := range cases {
						_ = item.conn.Close()
					}
					t.Fatalf("%s cancellation session %d remained readable after context cancellation", tc.name, i)
				} else {
					var timeoutErr net.Error
					if errors.As(readErr, &timeoutErr) && timeoutErr.Timeout() {
						for _, item := range cases {
							_ = item.conn.Close()
						}
						t.Fatalf("%s cancellation session %d only stopped at its read deadline: %v", tc.name, i, readErr)
					}
					xconn, ok := established.conn.(*XHTTPConn)
					if !ok {
						t.Fatalf("%s cancellation session %d has unexpected connection type %T", tc.name, i, established.conn)
					}
					// Context cancellation is observed by an AfterFunc callback.
					// The transport may wake Read with EOF just before that
					// callback records the terminal cause; wait for the callback
					// rather than treating this scheduling window as a failure.
					if xconn.Err() == nil {
						errDeadline := time.Now().Add(time.Second)
						for xconn.Err() == nil && time.Now().Before(errDeadline) {
							time.Sleep(time.Millisecond)
						}
					}
					if xconn.Err() == nil {
						for _, item := range cases {
							_ = item.conn.Close()
						}
						t.Fatalf("%s cancellation session %d returned an error without recording terminal failure: %v", tc.name, i, readErr)
					}
				}
				if closeErr := established.conn.Close(); closeErr != nil {
					t.Errorf("%s cancellation session %d close: %v", tc.name, i, closeErr)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for server.Stats().ActiveSessions != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := server.Stats().ActiveSessions; got != 0 {
				t.Fatalf("%s concurrent cancellation leaked %d active server sessions; logs: %+v", tc.name, got, observedLogs.All())
			}

		})
	}
}
