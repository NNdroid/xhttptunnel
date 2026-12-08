package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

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

			// Cancel only one HTTP request in each Stream pair. The wrapper is
			// installed after the Noise handshake, so the requests below use the
			// exact H1/H2/H3 transport selected by this matrix case.
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				sessionCtx, cancelSession := context.WithCancel(ctx)
				session, openErr := client.OpenV6Session(sessionCtx, "tcp", echoAddr)
				if openErr != nil {
					cancelSession()
					t.Fatalf("%s open single-direction cancellation session: %v", tc.name, openErr)
				}
				directional := &v6DirectionalCancelTransport{
					base:    session.httpClient.Transport,
					started: make(chan string, 2),
				}
				session.httpClient.Transport = directional
				conn, streamErr := newV6StreamXHTTPConn(
					sessionCtx, session, stringAddr("stream-local"), stringAddr("stream-remote"), zap.NewNop(),
				)
				if streamErr != nil {
					cancelSession()
					_ = session.Close()
					t.Fatalf("%s open Stream for %s cancellation: %v", tc.name, method, streamErr)
				}
				seen := make(map[string]bool, 2)
				for len(seen) != 2 {
					select {
					case started := <-directional.started:
						seen[started] = true
					case <-sessionCtx.Done():
						cancelSession()
						_ = conn.Close()
						t.Fatalf("%s %s cancellation pair did not start both requests: %v", tc.name, method, sessionCtx.Err())
					}
				}
				if !directional.cancelMethod(method) {
					cancelSession()
					_ = conn.Close()
					t.Fatalf("%s no cancellation handle for %s", tc.name, method)
				}
				_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
				if _, readErr := conn.Read(make([]byte, 1)); readErr == nil {
					cancelSession()
					_ = conn.Close()
					t.Fatalf("%s Stream remained readable after cancelling only %s", tc.name, method)
				} else {
					var timeoutErr net.Error
					if errors.As(readErr, &timeoutErr) && timeoutErr.Timeout() {
						cancelSession()
						_ = conn.Close()
						t.Fatalf("%s cancelling only %s stopped only at the read deadline: %v", tc.name, method, readErr)
					}
					xconn, ok := conn.(*XHTTPConn)
					if !ok || xconn.Err() == nil {
						cancelSession()
						_ = conn.Close()
						t.Fatalf("%s cancelling only %s returned %v without a terminal XHTTPConn error", tc.name, method, readErr)
					}
				}
				retireBy := time.Now().Add(5 * time.Second)
				for server.Stats().ActiveSessions != 0 && time.Now().Before(retireBy) {
					time.Sleep(10 * time.Millisecond)
				}
				if active := server.Stats().ActiveSessions; active != 0 {
					cancelSession()
					_ = conn.Close()
					t.Fatalf("%s cancelling only %s left %d active server sessions; logs: %+v", tc.name, method, active, observedLogs.All())
				}
				cancelSession()
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("%s close after %s cancellation: %v", tc.name, method, closeErr)
				}
			}
		})
	}
}
