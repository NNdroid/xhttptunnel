package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"sync/atomic"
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
	// The backend waits for the complete per-iteration payload before echoing.
	// This keeps early chunks from completing their Poll handlers before the
	// scheduler has a chance to occupy every configured request slot.
	// Two full 64 KiB chunks per configured worker are enough to fill
	// the Poll flight window while keeping weak-network runs bounded.
	payload := bytes.Repeat([]byte("x"), concurrency*2*(64<<10))

	echoAddr, closeEcho := startTCPBatchEchoServer(b, len(payload))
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
		MaxConcurrentPollRequests: concurrency,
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
	session, err := client.OpenV6Session(ctx, "tcp", echoAddr)
	if err != nil {
		b.Fatal(err)
	}
	if got := session.Info().MaxConcurrentPollRequests; got != concurrency {
		_ = session.CloseLocal()
		b.Fatalf("negotiated Poll concurrency = %d, want %d", got, concurrency)
	}
	var pollInFlight, pollPeak atomic.Int32
	session.pollObserver = func(delta int32) {
		current := pollInFlight.Add(delta)
		if delta < 0 {
			return
		}
		for peak := pollPeak.Load(); current > peak; peak = pollPeak.Load() {
			if pollPeak.CompareAndSwap(peak, current) {
				break
			}
		}
	}
	conn := newV6PollXHTTPConn(ctx, session, stringAddr("v6-poll-bench-local"), stringAddr(server.Addr().String()), client.lg())
	defer conn.Close()

	received := make([]byte, len(payload))
	writeDone := make(chan error, 1)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Keep the reader active while a large write is being queued. This
		// fills multiple 64 KiB ranges at once, allowing the negotiated Poll
		// scheduler to use all configured workers rather than benchmarking a
		// single request/response at a time.
		go func() {
			n, err := io.Copy(conn, bytes.NewReader(payload))
			if err == nil && n != int64(len(payload)) {
				err = io.ErrShortWrite
			}
			writeDone <- err
		}()
		if _, err := io.ReadFull(conn, received); err != nil {
			_ = conn.Close()
			b.Fatal(err)
		}
		if err := <-writeDone; err != nil {
			b.Fatal(err)
		}
		if !bytes.Equal(received, payload) {
			b.Fatal("v6 echo mismatch")
		}
	}
	b.StopTimer()

	peak := pollPeak.Load()
	if peak < int32(concurrency) {
		b.Fatalf("observed peak client-side in-flight Poll requests = %d, want at least %d", peak, concurrency)
	}

}


func startTCPBatchEchoServer(b *testing.B, batchSize int) (string, func()) {
	b.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen batch echo backend: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					payload := make([]byte, batchSize)
					if _, err := io.ReadFull(conn, payload); err != nil {
						return
					}
					for len(payload) > 0 {
						n, err := conn.Write(payload)
						if n > 0 {
							payload = payload[n:]
						}
						if err != nil || n == 0 {
							return
						}
					}
				}
			}(conn)
		}
	}()
	return listener.Addr().String(), func() {
		_ = listener.Close()
		<-done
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

// The base concurrency matrix uses a small deterministic I/O delay so
// data-bearing Poll responses overlap long enough to observe the configured
// request slots. The 50/100 ms cases below remain the explicit high-latency
// profiles; this 5 ms floor is not intended as a WAN latency measurement.
func BenchmarkV6Poll_H1(b *testing.B)              { benchV6Poll(b, "h1", 1, 5*time.Millisecond) }
func BenchmarkV6Poll_H1_Concurrency2(b *testing.B) { benchV6Poll(b, "h1", 2, 5*time.Millisecond) }
func BenchmarkV6Poll_H1_Concurrency4(b *testing.B) { benchV6Poll(b, "h1", 4, 5*time.Millisecond) }
func BenchmarkV6Poll_H1_Concurrency8(b *testing.B) { benchV6Poll(b, "h1", 8, 5*time.Millisecond) }
func BenchmarkV6Poll_H2(b *testing.B)              { benchV6Poll(b, "h2", 1, 5*time.Millisecond) }
func BenchmarkV6Poll_H2_Concurrency2(b *testing.B) { benchV6Poll(b, "h2", 2, 5*time.Millisecond) }
func BenchmarkV6Poll_H2_Concurrency4(b *testing.B) { benchV6Poll(b, "h2", 4, 5*time.Millisecond) }
func BenchmarkV6Poll_H2_Concurrency8(b *testing.B) { benchV6Poll(b, "h2", 8, 5*time.Millisecond) }
func BenchmarkV6Poll_H3(b *testing.B)              { benchV6Poll(b, "h3", 1, 5*time.Millisecond) }
func BenchmarkV6Poll_H3_Concurrency2(b *testing.B) { benchV6Poll(b, "h3", 2, 5*time.Millisecond) }
func BenchmarkV6Poll_H3_Concurrency4(b *testing.B) { benchV6Poll(b, "h3", 4, 5*time.Millisecond) }
func BenchmarkV6Poll_H3_Concurrency8(b *testing.B) { benchV6Poll(b, "h3", 8, 5*time.Millisecond) }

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
