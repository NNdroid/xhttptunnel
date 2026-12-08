package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// benchV6Stream measures independent persistent v6 Stream tunnels. The
// concurrency dimension is the number of simultaneous tunnel connections,
// not Poll workers (Stream has no Poll worker pool).
func benchV6Stream(b *testing.B, alpn string, concurrency int, impairment time.Duration) {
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
		Listen: scheme, Path: "/v6streambench", PSK: secret,
		CertFile: certFile, KeyFile: keyFile,
		AllowedTargets: []string{"tcp://" + echoAddr}, MaxSessions: concurrency + 4,
		MaxSessionsPerIP: concurrency + 4,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.ListenAndServe(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for server.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.Addr() == nil {
		b.Fatal("v6 Stream benchmark server did not start")
	}
	u, err := url.Parse("https://" + server.Addr().String() + "/v6streambench")
	if err != nil {
		b.Fatal(err)
	}
	client, err := NewClient(ClientConfig{
		ServerURL: u.String(), PSK: secret, ProtocolVersion: 6,
		SNI: "localhost", ALPN: alpn,
		Fingerprint: testCertificateFingerprint(b, certFile),
		StreamMode:  "stream", ChunkSizeKB: 64,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil || impairment <= 0 {
				return conn, err
			}
			return &v6BenchDelayConn{Conn: conn, delay: impairment}, nil
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	conns := make([]net.Conn, concurrency)
	for i := range conns {
		session, err := client.OpenV6Session(ctx, "tcp", echoAddr)
		if err != nil {
			for _, opened := range conns[:i] {
				_ = opened.Close()
			}
			b.Fatalf("open Stream session %d/%d: %v", i+1, concurrency, err)
		}
		if got := session.Info().Mode; got != "stream" {
			session.CloseLocal()
			b.Fatalf("negotiated mode = %q, want stream", got)
		}
		conn, err := newV6StreamXHTTPConn(ctx, session, stringAddr("v6-stream-bench-local"), stringAddr(server.Addr().String()), client.lg())
		if err != nil {
			session.CloseLocal()
			for _, opened := range conns[:i] {
				_ = opened.Close()
			}
			b.Fatalf("open Stream tunnel %d/%d: %v", i+1, concurrency, err)
		}
		conns[i] = conn
		// Each v6 session consumes one handshake and one key-confirm request.
		// Pace setup below the server's per-source Noise-work rate limit; the
		// benchmark timer starts only after every Stream is established.
		if i+1 < len(conns) {
			time.Sleep(v6HandshakeRateWindow / 4)
		}
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()

	server.state.sessionsMu.RLock()
	activeStreams := 0
	for _, active := range server.state.activeV6Sessions {
		if active.config.Mode == "stream" {
			activeStreams++
		}
	}
	server.state.sessionsMu.RUnlock()
	if activeStreams != concurrency {
		b.Fatalf("active v6 Stream sessions = %d, want %d", activeStreams, concurrency)
	}

	payload := bytes.Repeat([]byte("v6-stream-throughput-"), 4096)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	for worker, conn := range conns {
		worker, conn := worker, conn
		wg.Add(1)
		go func() {
			defer wg.Done()
			received := make([]byte, len(payload))
			for i := worker; i < b.N; i += concurrency {
				n, err := io.Copy(conn, bytes.NewReader(payload))
				if err != nil || n != int64(len(payload)) {
					if err == nil {
						err = io.ErrShortWrite
					}
					errOnce.Do(func() { firstErr = err })
					return
				}
				if _, err := io.ReadFull(conn, received); err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				if !bytes.Equal(received, payload) {
					errOnce.Do(func() { firstErr = io.ErrUnexpectedEOF })
					return
				}
			}
		}()
	}
	wg.Wait()
	b.StopTimer()
	if firstErr != nil {
		b.Fatal(firstErr)
	}
	// SetBytes reports one-way payload goodput for compatibility with older
	// benchmark dashboards. Also expose aggregate uplink+downlink throughput
	// so the full-duplex echo workload has an unambiguous byte accounting.
	b.ReportMetric(float64(2*len(payload)*b.N)/b.Elapsed().Seconds()/1e6, "duplex_MB/s")
}

func BenchmarkV6Stream_H1(b *testing.B)              { benchV6Stream(b, "h1", 1, 0) }
func BenchmarkV6Stream_H1_Concurrency2(b *testing.B) { benchV6Stream(b, "h1", 2, 0) }
func BenchmarkV6Stream_H1_Concurrency4(b *testing.B) { benchV6Stream(b, "h1", 4, 0) }
func BenchmarkV6Stream_H1_Concurrency8(b *testing.B) { benchV6Stream(b, "h1", 8, 0) }
func BenchmarkV6Stream_H2(b *testing.B)              { benchV6Stream(b, "h2", 1, 0) }
func BenchmarkV6Stream_H2_Concurrency2(b *testing.B) { benchV6Stream(b, "h2", 2, 0) }
func BenchmarkV6Stream_H2_Concurrency4(b *testing.B) { benchV6Stream(b, "h2", 4, 0) }
func BenchmarkV6Stream_H2_Concurrency8(b *testing.B) { benchV6Stream(b, "h2", 8, 0) }
func BenchmarkV6Stream_H3(b *testing.B)              { benchV6Stream(b, "h3", 1, 0) }
func BenchmarkV6Stream_H3_Concurrency2(b *testing.B) { benchV6Stream(b, "h3", 2, 0) }
func BenchmarkV6Stream_H3_Concurrency4(b *testing.B) { benchV6Stream(b, "h3", 4, 0) }
func BenchmarkV6Stream_H3_Concurrency8(b *testing.B) { benchV6Stream(b, "h3", 8, 0) }

func BenchmarkV6Stream_WeakDelay50ms_Concurrency1(b *testing.B) {
	benchV6Stream(b, "h1", 1, 50*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay50ms_Concurrency2(b *testing.B) {
	benchV6Stream(b, "h1", 2, 50*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay50ms_Concurrency4(b *testing.B) {
	benchV6Stream(b, "h1", 4, 50*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay50ms_Concurrency8(b *testing.B) {
	benchV6Stream(b, "h1", 8, 50*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay100ms_Concurrency1(b *testing.B) {
	benchV6Stream(b, "h1", 1, 100*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay100ms_Concurrency2(b *testing.B) {
	benchV6Stream(b, "h1", 2, 100*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay100ms_Concurrency4(b *testing.B) {
	benchV6Stream(b, "h1", 4, 100*time.Millisecond)
}
func BenchmarkV6Stream_WeakDelay100ms_Concurrency8(b *testing.B) {
	benchV6Stream(b, "h1", 8, 100*time.Millisecond)
}
