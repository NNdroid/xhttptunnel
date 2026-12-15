package tunnel

import (
	"bytes"
	"context"
	"net"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func TestV6ConcurrentPollE2E_H1H2H3(t *testing.T) {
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
				t.Fatalf("generate test certificate: %v", err)
			}

			echoAddr, closeEcho := startTCPEchoServer(t)
			defer closeEcho()

			var psk [pskSize]byte
			for i := range psk {
				psk[i] = byte(i + len(tc.alpn) + 1)
			}
			secret := encodePSK(psk)

			// NewServer owns an isolated session registry. ListenXHTTP uses the
			// package-global registry, so repeated protocol subtests can inherit
			// per-IP/session admission state from unrelated tests.
			server, err := NewServer(ServerConfig{
				Listen:         tc.scheme,
				Path:           "/stream",
				PSK:            secret,
				CertFile:       certFile,
				KeyFile:        keyFile,
				AllowedTargets: []string{"tcp://" + echoAddr},
				MaxSessions:    16,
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
				ServerURL:                 serverURL.String(),
				PSK:                       secret,
				ProtocolVersion:           6,
				SNI:                       "localhost",
				ALPN:                      tc.alpn,
				Fingerprint:               testCertificateFingerprint(t, certFile),
				StreamMode:                "poll",
				ChunkSizeKB:               64,
				MaxConcurrentPollRequests: 4,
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
				t.Fatalf("dial v6 %s tunnel: %v", tc.name, err)
			}
			defer conn.Close()

			payload := make([]byte, 1<<20)
			for i := range payload {
				payload[i] = byte(i*31 + 7)
			}
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("write %s payload: %v", tc.name, err)
			}
			got, err := readFullBefore(conn, len(payload), 25*time.Second)
			if err != nil {
				t.Fatalf("read %s echo: %v", tc.name, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("%s concurrent Poll echo mismatch", tc.name)
			}
		})
	}
}
