package tunnel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TestV6StreamSingleDirectionCancellation_H1H2H3 cancels exactly one of the
// paired HTTP requests while leaving the parent session context alive. The
// underlying transport is the real H1/H2/H3 transport selected by Client.
func TestV6StreamSingleDirectionCancellation_H1H2H3(t *testing.T) {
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
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()

			certDir := t.TempDir()
			certFile := filepath.Join(certDir, "cert.pem")
			keyFile := filepath.Join(certDir, "key.pem")
			if err := GenerateSelfSignedCert(certFile, keyFile, "localhost"); err != nil {
				t.Fatalf("generate certificate: %v", err)
			}
			echoAddr, closeEcho := startTCPEchoServer(t)
			defer closeEcho()

			var psk [pskSize]byte
			for i := range psk {
				psk[i] = byte(i + len(tc.alpn) + 73)
			}
			secret := encodePSK(psk)
			server, err := NewServer(ServerConfig{
				Listen: tc.scheme, Path: "/stream-cancel", PSK: secret,
				CertFile: certFile, KeyFile: keyFile,
				AllowedTargets: []string{"tcp://" + echoAddr},
				MaxSessions:    8, MaxSessionsPerIP: 8,
			})
			if err != nil {
				t.Fatalf("create %s server: %v", tc.name, err)
			}
			defer server.Close()
			go func() { _ = server.ListenAndServe(ctx) }()
			deadline := time.Now().Add(5 * time.Second)
			for server.Addr() == nil && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if server.Addr() == nil {
				t.Fatal("server did not start")
			}
			serverURL, err := url.Parse("https://" + server.Addr().String() + "/stream-cancel")
			if err != nil {
				t.Fatalf("parse server URL: %v", err)
			}
			client, err := NewClient(ClientConfig{
				ServerURL: serverURL.String(), PSK: secret, ProtocolVersion: 6,
				SNI: "localhost", ALPN: tc.alpn,
				Fingerprint: testCertificateFingerprint(t, certFile),
				StreamMode:  "stream", ChunkSizeKB: 64,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			})
			if err != nil {
				t.Fatalf("create %s client: %v", tc.name, err)
			}
			defer client.Close()

			for _, method := range []string{http.MethodGet, http.MethodPost} {
				t.Run(method, func(t *testing.T) {
					session, err := client.OpenV6Session(ctx, "tcp", echoAddr)
					if err != nil {
						t.Fatalf("open v6 session: %v", err)
					}
					directional := &v6DirectionalCancelTransport{
						base:    session.httpClient.Transport,
						started: make(chan string, 2),
					}
					session.httpClient.Transport = directional
					conn, err := newV6StreamXHTTPConn(
						ctx, session, stringAddr("cancel-local"), stringAddr(server.Addr().String()), zap.NewNop(),
					)
					if err != nil {
						session.CloseLocal()
						t.Fatalf("open Stream adapter: %v", err)
					}
					defer conn.Close()
	
					seen := make(map[string]bool, 2)
					for len(seen) != 2 {
						select {
						case started := <-directional.started:
							seen[started] = true
						case <-ctx.Done():
							t.Fatalf("both directions did not start: seen=%v: %v", seen, ctx.Err())
						}
					}
					if !directional.cancelMethod(method) {
						t.Fatalf("missing cancellation handle for %s", method)
					}
	
					_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
					if _, readErr := conn.Read(make([]byte, 1)); readErr == nil {
						t.Fatalf("Stream remained readable after cancelling %s", method)
					} else {
						var timeoutErr net.Error
						if errors.As(readErr, &timeoutErr) && timeoutErr.Timeout() {
							t.Fatalf("cancelling %s only stopped at read deadline: %v", method, readErr)
						}
						if conn.Err() == nil {
							t.Fatalf("cancelling %s did not record terminal failure (conn=%T, read=%v)", method, conn, readErr)
						}
					}
	
					if ctx.Err() != nil {
						t.Fatalf("cancelling only %s unexpectedly cancelled the parent session context: %v", method, ctx.Err())
					}
					id := session.Info().SessionID
					retireBy := time.Now().Add(5 * time.Second)
					for (server.Stats().ActiveSessions != 0 || client.ActiveDials() != 0) && time.Now().Before(retireBy) {
						time.Sleep(10 * time.Millisecond)
					}
					if got := server.Stats().ActiveSessions; got != 0 {
						t.Fatalf("cancelling %s on %s left %d active sessions (session %s)", method, tc.name, got, id)
					}
					if got := client.ActiveDials(); got != 0 {
						t.Fatalf("cancelling %s on %s did not release the client session slot: ActiveDials=%d", method, tc.name, got)
					}
				})
			}

			// Race request cancellation against the public connection Close method.
			// Both callers must converge on one teardown without leaking either
			// the client session slot or the server-side paired HTTP session.
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				t.Run(method+"_close_race", func(t *testing.T) {
					session, err := client.OpenV6Session(ctx, "tcp", echoAddr)
					if err != nil {
						t.Fatalf("open v6 session: %v", err)
					}
					directional := &v6DirectionalCancelTransport{
						base: session.httpClient.Transport, started: make(chan string, 2),
					}
					session.httpClient.Transport = directional
					conn, err := newV6StreamXHTTPConn(
						ctx, session, stringAddr("close-race-local"), stringAddr(server.Addr().String()), zap.NewNop(),
					)
					if err != nil {
						session.CloseLocal()
						t.Fatalf("open Stream adapter: %v", err)
					}
					defer conn.Close()
					seen := make(map[string]bool, 2)
					for len(seen) != 2 {
						select {
						case started := <-directional.started:
							seen[started] = true
						case <-ctx.Done():
							_ = conn.Close()
							t.Fatalf("GET/POST did not both start: seen=%v: %v", seen, ctx.Err())
						}
					}
					start := make(chan struct{})
					closeResults := make(chan error, 2)
					cancelResults := make(chan bool, 1)
					go func() {
						<-start
						cancelResults <- directional.cancelMethod(method)
					}()
					for i := 0; i < 2; i++ {
						go func() {
							<-start
							closeResults <- conn.Close()
						}()
					}
					close(start)
					select {
					case ok := <-cancelResults:
						if !ok {
							t.Fatalf("missing cancellation handle for %s", method)
						}
					case <-time.After(2 * time.Second):
						t.Fatal("request cancellation did not return")
					}
					for i := 0; i < 2; i++ {
						select {
						case <-closeResults:
						case <-time.After(12 * time.Second):
							t.Fatal("concurrent Close did not return")
						}
					}
					// Close is idempotent after the racing callers have completed.
					for i := 0; i < 3; i++ {
						if err := conn.Close(); err != nil {
							t.Fatalf("repeated Close %d: %v", i+1, err)
						}
					}
					if ctx.Err() != nil {
						t.Fatalf("request cancellation unexpectedly cancelled parent context: %v", ctx.Err())
					}
					retireBy := time.Now().Add(5 * time.Second)
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for (server.Stats().ActiveSessions != 0 || client.ActiveDials() != 0) && time.Now().Before(retireBy) {
						<-ticker.C
					}
					if got := server.Stats().ActiveSessions; got != 0 {
						t.Fatalf("cancel/Close race left %d active server sessions", got)
					}
					if got := client.ActiveDials(); got != 0 {
						t.Fatalf("cancel/Close race leaked %d client session slots", got)
					}
				})
			}
			})
	}
}
