package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// Each benchmark case gets a hard context deadline. A stalled HTTP/3 stream or
// a lost Poll response must fail this case rather than occupying the CI worker
// until the package-wide go test timeout.
const v6BenchCaseTimeout = 45 * time.Second

// v6PollProgressConn records successful application reads so the benchmark can
// capture a live stall before its 45-second context deadline tears the pump
// down. A dump taken only after the deadline loses the scheduler state that
// caused the stall.
type v6PollProgressConn struct {
	net.Conn
	lastRead atomic.Int64
	stalled  atomic.Bool
}

func newV6PollProgressConn(conn net.Conn) *v6PollProgressConn {
	c := &v6PollProgressConn{Conn: conn}
	c.lastRead.Store(time.Now().UnixNano())
	return c
}

func (c *v6PollProgressConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.lastRead.Store(time.Now().UnixNano())
		c.stalled.Store(false)
	}
	return n, err
}


// v6PollEchoCounters measures bytes that actually reach the TCP echo target and
// bytes it writes back. The wrappers intentionally hide net.Conn fast paths so
// the benchmark keeps the same ordinary Read/Write copy behavior as the
// existing echo helper.
type v6PollEchoCounters struct {
	received atomic.Int64
	sent     atomic.Int64
}

type v6PollObservedEchoConn struct {
	net.Conn
	counters *v6PollEchoCounters
}

func (c *v6PollObservedEchoConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.counters.received.Add(int64(n))
	}
	return n, err
}

func (c *v6PollObservedEchoConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.counters.sent.Add(int64(n))
	}
	return n, err
}

func startV6PollObservedEchoServer(t testing.TB) (string, func(), *v6PollEchoCounters) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen observed TCP echo: %v", err)
	}
	counters := &v6PollEchoCounters{}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			conn := &v6PollObservedEchoConn{Conn: raw, counters: counters}
			go func() {
				defer conn.Close()
				_, _ = io.CopyBuffer(
					struct{ io.Writer }{conn},
					struct{ io.Reader }{conn},
					make([]byte, 64*1024),
				)
			}()
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-acceptDone
	}, counters
}

type v6PollServerSnapshot struct {
	ActiveFound       bool
	VConnPresent      bool
	PollPeak          int32
	NextReadSeq       uint64
	UpConsumed        uint64
	ReadBufBytes      int
	ReadConsumed     uint64
	OOOChunks         int
	OOOBytes          int
	ReadClosed        bool
	CloseRequested    bool
	Closed            bool
	DownWriteBufBytes int
	DownDispatchSeq   uint64
	DownPeerAck       uint64
}

// snapshotV6PollServer captures the server-side receive and downlink state for
// the exact authenticated session used by this benchmark. It is called only
// by the benchmark's stall watcher, never on the production request path.
func snapshotV6PollServer(server *Server, sessionID string) v6PollServerSnapshot {
	var snapshot v6PollServerSnapshot
	if server == nil || server.state == nil {
		return snapshot
	}
	server.state.sessionsMu.RLock()
	active := server.state.activeV6Sessions[sessionID]
	server.state.sessionsMu.RUnlock()
	if active == nil {
		return snapshot
	}
	snapshot.ActiveFound = true
	snapshot.PollPeak = active.maxPollInFlight.Load()
	active.bridgeMu.Lock()
	vc := active.vConn
	active.bridgeMu.Unlock()
	if vc == nil {
		return snapshot
	}
	snapshot.VConnPresent = true
	vc.readCond.L.Lock()
	snapshot.NextReadSeq = vc.nextReadSeq
	snapshot.UpConsumed = vc.upConsumed.Load()
	snapshot.ReadBufBytes = vc.readBuf.Len()
	if snapshot.NextReadSeq >= uint64(snapshot.ReadBufBytes) {
		snapshot.ReadConsumed = snapshot.NextReadSeq - uint64(snapshot.ReadBufBytes)
	}
	snapshot.OOOChunks = len(vc.oooBuf)
	snapshot.OOOBytes = vc.oooBytes
	snapshot.ReadClosed = vc.readClosed.Load()
	snapshot.CloseRequested = vc.closeRequested.Load()
	snapshot.Closed = vc.isClosed()
	vc.readCond.L.Unlock()
	vc.downWindowMu.Lock()
	snapshot.DownDispatchSeq = vc.downDispatchSeq
	snapshot.DownPeerAck = vc.downPeerAck.Load()
	vc.downWindowMu.Unlock()
	snapshot.DownWriteBufBytes = vc.writeBuf.Len()
	return snapshot
}

// benchV6Poll creates a real v6 Noise/AEAD Poll session. The benchmark keeps
// the tunnel alive across iterations so handshake cost is excluded.
func benchV6Poll(b *testing.B, alpn string, concurrency int, impairment time.Duration) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), v6BenchCaseTimeout)
	defer cancel()

	certDir := b.TempDir()
	certFile, keyFile := filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")
	if err := GenerateSelfSignedCert(certFile, keyFile, "localhost"); err != nil {
		b.Fatal(err)
	}
	// Keep application work identical at every concurrency level. The echo
	// target streams bytes as they arrive; it does not wait for an iteration-
	// sized batch, so the benchmark measures sustained full-duplex traffic
	// rather than an artificial server-side batch barrier.
	const payloadSize = 1 << 20
	payload := bytes.Repeat([]byte("x"), payloadSize)

	echoAddr, closeEcho, echoCounters := startV6PollObservedEchoServer(b)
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
		MaxPollRequestsPerSession: maxPollWorkersLimit,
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
		session.CloseLocal()
		b.Fatalf("negotiated Poll concurrency = %d, want %d", got, concurrency)
	}
	var pollInFlight, pollPeak atomic.Int32
	var schedulerSnapshot atomic.Pointer[v6PollSchedulerSnapshot]
	session.pollSchedulerStateObserver = func(snapshot v6PollSchedulerSnapshot) {
		current := snapshot
		schedulerSnapshot.Store(&current)
	}
	var sealNS, httpNS, bodyNS, openNS atomic.Int64
	var connWaitNS, requestWriteNS, firstByteNS atomic.Int64
	var connWaitN, requestWriteN, firstByteN atomic.Int64
	var sealN, httpN, bodyN, openN atomic.Int64
	var workerStartNS, ackNS, downAdmissionNS, upBufferWaitNS atomic.Int64
	var workerStartN, ackN, downAdmissionN, upBufferWaitN atomic.Int64
	session.pollStageObserver = func(stage string, elapsed time.Duration) {
		switch stage {
		case "seal_envelope_aead":
			sealNS.Add(int64(elapsed))
			sealN.Add(1)
		case "http_roundtrip_headers":
			httpNS.Add(int64(elapsed))
			httpN.Add(1)
		case "http_connection_wait":
			connWaitNS.Add(int64(elapsed))
			connWaitN.Add(1)
		case "http_request_write":
			requestWriteNS.Add(int64(elapsed))
			requestWriteN.Add(1)
		case "http_first_byte_wait":
			firstByteNS.Add(int64(elapsed))
			firstByteN.Add(1)
		case "response_body_read":
			bodyNS.Add(int64(elapsed))
			bodyN.Add(1)
		case "response_aead_decode":
			openNS.Add(int64(elapsed))
			openN.Add(1)
		}
	}
	session.pollSchedulerObserver = func(stage string, elapsed time.Duration) {
		switch stage {
		case "worker_start_delay":
			workerStartNS.Add(int64(elapsed))
			workerStartN.Add(1)
		case "dispatch_to_ack":
			ackNS.Add(int64(elapsed))
			ackN.Add(1)
		case "downlink_buffer_admission":
			downAdmissionNS.Add(int64(elapsed))
			downAdmissionN.Add(1)
		case "uplink_buffer_wait":
			upBufferWaitNS.Add(int64(elapsed))
			upBufferWaitN.Add(1)
		}
	}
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
	progressConn := newV6PollProgressConn(conn)
	watchStop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-watchStop:
				return
			case now := <-ticker.C:
				last := time.Unix(0, progressConn.lastRead.Load())
				if now.Sub(last) < 3*time.Second || !progressConn.stalled.CompareAndSwap(false, true) {
					continue
				}
				stack := make([]byte, 1<<20)
				stackLen := runtime.Stack(stack, true)
				serverSnapshot := snapshotV6PollServer(server, session.Info().SessionID)
				b.Logf("Poll benchmark stalled before context deadline: idle=%s context_err=%v poll_in_flight=%d poll_peak=%d scheduler=%+v server=%+v echo_received=%d echo_sent=%d\\ngoroutine dump at live Poll stall:\\n%s",
					now.Sub(last), ctx.Err(), pollInFlight.Load(), pollPeak.Load(), schedulerSnapshot.Load(), serverSnapshot, echoCounters.received.Load(), echoCounters.sent.Load(), stack[:stackLen])
			}
		}
	}()
	defer func() {
		close(watchStop)
		<-watchDone
	}()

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
			n, err := io.Copy(progressConn, bytes.NewReader(payload))
			if err == nil && n != int64(len(payload)) {
				err = io.ErrShortWrite
			}
			writeDone <- err
		}()
		if _, err := io.ReadFull(progressConn, received); err != nil {
			// Capture the live scheduler/HTTP/server goroutines before closing
			// the connection. High-concurrency Poll stalls otherwise collapse
			// into a misleading EOF when the benchmark context expires.
			stack := make([]byte, 1<<20)
			stackLen := runtime.Stack(stack, true)
			var pendingWrite any
			select {
			case pendingWrite = <-writeDone:
			default:
			}
			b.Logf("Poll benchmark read failed: err=%v context_err=%v poll_in_flight=%d poll_peak=%d scheduler=%+v pending_write=%v",
				err, ctx.Err(), pollInFlight.Load(), pollPeak.Load(), schedulerSnapshot.Load(), pendingWrite)
			b.Logf("goroutine dump at Poll benchmark failure:\\n%s", stack[:stackLen])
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
	// SetBytes reports one-way payload goodput for compatibility with older
	// benchmark dashboards. Also expose aggregate uplink+downlink throughput
	// so the full-duplex echo workload has an unambiguous byte accounting.
	b.ReportMetric(float64(2*len(payload)*b.N)/b.Elapsed().Seconds()/1e6, "duplex_MB/s")

	peak := pollPeak.Load()
	b.ReportMetric(float64(peak), "poll_req_peak")
	b.ReportMetric(float64(concurrency), "poll_req_configured")
	reportPollPhase := func(total *atomic.Int64, count *atomic.Int64, metric string) {
		if n := count.Load(); n > 0 {
			b.ReportMetric(float64(total.Load())/float64(n)/float64(time.Microsecond), metric)
		}
	}
	reportPollPhase(&sealNS, &sealN, "seal_us/req")
	reportPollPhase(&httpNS, &httpN, "http_headers_us/req")
	reportPollPhase(&connWaitNS, &connWaitN, "conn_wait_us/req")
	reportPollPhase(&requestWriteNS, &requestWriteN, "request_write_us/req")
	reportPollPhase(&firstByteNS, &firstByteN, "first_byte_wait_us/req")
	reportPollPhase(&bodyNS, &bodyN, "body_read_us/req")
	reportPollPhase(&openNS, &openN, "open_us/req")
	reportPollPhase(&workerStartNS, &workerStartN, "worker_start_us")
	reportPollPhase(&ackNS, &ackN, "dispatch_ack_us")
	reportPollPhase(&downAdmissionNS, &downAdmissionN, "downlink_admit_us")
	reportPollPhase(&upBufferWaitNS, &upBufferWaitN, "uplink_buf_wait_us")
	if peak < int32(concurrency) {
		b.Fatalf("observed peak client-side in-flight Poll requests = %d, want at least %d; fixed 1 MiB streaming echo workload did not saturate the configured request slots", peak, concurrency)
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

// The normal matrix measures transport throughput without synthetic I/O delay.
// The observer still asserts that the configured Poll request slots are used;
// explicit 50/100 ms delay cases below remain separate weak-network profiles.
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
