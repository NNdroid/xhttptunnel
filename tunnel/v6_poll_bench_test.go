package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

// benchV6Poll creates a real v6 Noise/AEAD Poll session. The benchmark keeps
// the tunnel alive across iterations so handshake cost is excluded.
func benchV6Poll(b *testing.B, alpn string, concurrency int, impairment time.Duration) {
	b.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	certDir := b.TempDir()
	certFile, keyFile := filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")
	if err := GenerateSelfSignedCert(certFile, keyFile, "localhost"); err != nil {
		b.Fatal(err)
	}
	echoAddr, closeEcho := startTCPEchoServer(b)
	defer closeEcho()

	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i*17 + 31)
	}
	secret := encodePSK(psk)
	scheme := "tcp://127.0.0.1:0"
	if alpn == "h3" {
		scheme = "tcp+udp://127.0.0.1:0"
	}
	server, err := NewServer(ServerConfig{
		Listen: scheme, Path: "/v6bench", PSK: secret,
		CertFile: certFile, KeyFile: keyFile,
		AllowedTargets: []string{"tcp://" + echoAddr}, MaxSessions: 16,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()
	serverCtx, stopServer := context.WithCancel(ctx)
	defer stopServer()
	go func() { _ = server.ListenAndServe(serverCtx) }()
	deadline := time.Now().Add(5 * time.Second)
	for server.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.Addr() == nil {
		b.Fatal("v6 benchmark server did not start")
	}
	u, err := url.Parse("https://" + server.Addr().String() + "/v6bench")
	if err != nil {
		b.Fatal(err)
	}
	client, err := NewClient(ClientConfig{
		ServerURL: u.String(), PSK: secret, ProtocolVersion: 6,
		SNI: "localhost", ALPN: alpn,
		Fingerprint: testCertificateFingerprint(b, certFile),
		StreamMode:  "poll", ChunkSizeKB: 64,
		MaxConcurrentPollRequests: concurrency,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil || impairment <= 0 {
				return c, err
			}
			return &v6BenchDelayConn{Conn: c, delay: impairment}, nil
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	conn, err := client.DialV6Context(ctx, "tcp", echoAddr)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()

	payload := bytes.Repeat([]byte("v6-poll-throughput-"), 4096)
	received := make([]byte, len(payload))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if n, err := conn.Write(payload); err != nil || n != len(payload) {
			b.Fatalf("write %d/%d: %v", n, len(payload), err)
		}
		if _, err := io.ReadFull(conn, received); err != nil {
			b.Fatal(err)
		}
		if !bytes.Equal(received, payload) {
			b.Fatal("v6 echo mismatch")
		}
	}
}

// v6BenchDelayConn injects deterministic per-I/O delay below TLS. It is a
// repeatable latency stressor, not a packet-loss/jitter network emulator.
type v6BenchDelayConn struct {
	net.Conn
	delay time.Duration
}

func (c *v6BenchDelayConn) Read(p []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Read(p)
}
func (c *v6BenchDelayConn) Write(p []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Write(p)
}

func BenchmarkV6Poll_H1(b *testing.B)              { benchV6Poll(b, "h1", 1, 0) }
func BenchmarkV6Poll_H1_Concurrency2(b *testing.B) { benchV6Poll(b, "h1", 2, 0) }
func BenchmarkV6Poll_H1_Concurrency4(b *testing.B) { benchV6Poll(b, "h1", 4, 0) }
func BenchmarkV6Poll_H1_Concurrency8(b *testing.B) { benchV6Poll(b, "h1", 8, 0) }
func BenchmarkV6Poll_H2(b *testing.B)              { benchV6Poll(b, "h2", 1, 0) }
func BenchmarkV6Poll_H2_Concurrency2(b *testing.B) { benchV6Poll(b, "h2", 2, 0) }
func BenchmarkV6Poll_H2_Concurrency4(b *testing.B) { benchV6Poll(b, "h2", 4, 0) }
func BenchmarkV6Poll_H2_Concurrency8(b *testing.B) { benchV6Poll(b, "h2", 8, 0) }
func BenchmarkV6Poll_H3(b *testing.B)              { benchV6Poll(b, "h3", 1, 0) }
func BenchmarkV6Poll_H3_Concurrency2(b *testing.B) { benchV6Poll(b, "h3", 2, 0) }
func BenchmarkV6Poll_H3_Concurrency4(b *testing.B) { benchV6Poll(b, "h3", 4, 0) }
func BenchmarkV6Poll_H3_Concurrency8(b *testing.B) { benchV6Poll(b, "h3", 8, 0) }

func BenchmarkV6Poll_WeakDelay50ms_Concurrency1(b *testing.B) {
	benchV6Poll(b, "h1", 1, 50*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay50ms_Concurrency2(b *testing.B) {
	benchV6Poll(b, "h1", 2, 50*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay50ms_Concurrency4(b *testing.B) {
	benchV6Poll(b, "h1", 4, 50*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay50ms_Concurrency8(b *testing.B) {
	benchV6Poll(b, "h1", 8, 50*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay100ms_Concurrency1(b *testing.B) {
	benchV6Poll(b, "h1", 1, 100*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay100ms_Concurrency2(b *testing.B) {
	benchV6Poll(b, "h1", 2, 100*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay100ms_Concurrency4(b *testing.B) {
	benchV6Poll(b, "h1", 4, 100*time.Millisecond)
}
func BenchmarkV6Poll_WeakDelay100ms_Concurrency8(b *testing.B) {
	benchV6Poll(b, "h1", 8, 100*time.Millisecond)
}
