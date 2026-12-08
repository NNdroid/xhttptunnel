package tunnel

import (
	"bytes"
	"context"
	"net"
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

			// Cancellation of the caller-owned context must tear down both
			// HTTP directions and retire the server-side session for every
			// negotiated transport (H1, H2 and H3).
			cancelCtx, cancelSession := context.WithCancel(ctx)
			cancelConn, err := client.DialV6Context(cancelCtx, "tcp", echoAddr)
			if err != nil {
				cancelSession()
				t.Fatalf("dial %s cancellation session: %v", tc.name, err)
			}
			// Prove that both HTTP directions are paired and carrying data before
			// cancelling. Merely cancelling immediately after Dial could pass
			// while only the GET hello had completed.
			if n, writeErr := cancelConn.Write([]byte("x")); writeErr != nil || n != 1 {
				cancelSession()
				_ = cancelConn.Close()
				t.Fatalf("%s cancellation setup write = %d, %v", tc.name, n, writeErr)
			}
			echo, readErr := readFullBefore(cancelConn, 1, 3*time.Second)
			if readErr != nil || len(echo) != 1 || echo[0] != 'x' {
				cancelSession()
				_ = cancelConn.Close()
				t.Fatalf("%s cancellation setup echo = %q, %v", tc.name, echo, readErr)
			}
			cancelSession()
			_ = cancelConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := cancelConn.Read(make([]byte, 1)); err == nil {
				_ = cancelConn.Close()
				t.Fatalf("%s Stream connection remained readable after context cancellation", tc.name)
			}
			_ = cancelConn.Close()
			deadline := time.Now().Add(3 * time.Second)
			for server.Stats().ActiveSessions != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if got := server.Stats().ActiveSessions; got != 0 {
				t.Fatalf("%s cancellation leaked %d active server sessions; logs: %+v", tc.name, got, observedLogs.All())
			}
		})
	}
}
