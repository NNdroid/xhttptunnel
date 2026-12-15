package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"sync"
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

// v6PollBenchIOConn counts encrypted TCP bytes below TLS so a benchmark stall
// can be correlated with the server-side remote address and body-read progress.
type v6PollBenchIOConn struct {
	net.Conn
	readBytes  atomic.Int64
	writeBytes atomic.Int64
}

func (c *v6PollBenchIOConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readBytes.Add(int64(n))
	}
	return n, err
}

func (c *v6PollBenchIOConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.writeBytes.Add(int64(n))
	}
	return n, err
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

// snapshotV6PollBenchBuffers captures the receive reassembly and reliable-send
// ring cursors without holding both locks at once. It is called only by the
// benchmark's stall watcher, never on the production data path.
func snapshotV6PollBenchBuffers(vc *meekVirtualConn) string {
	if vc == nil {
		return "virtual_conn=nil"
	}
	vc.readCond.L.Lock()
	readLen, readCap := vc.readBuf.Len(), vc.readBuf.Cap()
	nextRead, oooBytes, oooChunks := vc.nextReadSeq, vc.oooBytes, len(vc.oooBuf)
	var oooMin uint64
	if vc.oooMinValid {
		oooMin = vc.oooMinSeq
	}
	readClosed := vc.readClosed.Load()
	closed := vc.isClosed()
	vc.readCond.L.Unlock()

	writeState := "write_buf=nil"
	if rb := vc.writeBuf; rb != nil {
		rb.mu.Lock()
		writeState = fmt.Sprintf("write_count=%d write_base=%d write_head=%d write_tail=%d write_max=%d write_closed=%t",
			rb.count, rb.baseOffset, rb.head, rb.tail, rb.maxSize, rb.closed)
		rb.mu.Unlock()
	}
	return fmt.Sprintf("read_len=%d read_cap=%d next_read_seq=%d ooo_bytes=%d ooo_chunks=%d ooo_min_seq=%d read_closed=%t closed=%t %s",
		readLen, readCap, nextRead, oooBytes, oooChunks, oooMin, readClosed, closed, writeState)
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
	var connIOMu sync.Mutex
	connIO := make(map[string]*v6PollBenchIOConn)
	clientConnIOSnapshot := func() string {
		connIOMu.Lock()
		defer connIOMu.Unlock()
		var entries []string
		for addr, c := range connIO {
			entries = append(entries, fmt.Sprintf("%s read=%d write=%d", addr, c.readBytes.Load(), c.writeBytes.Load()))
		}
		return fmt.Sprint(entries)
	}
	client, err := NewClient(ClientConfig{
		ServerURL: u.String(), PSK: secret, ProtocolVersion: 6,
		SNI: "localhost", ALPN: alpn,
		Fingerprint: testCertificateFingerprint(b, certFile),
		StreamMode:  "poll", ChunkSizeKB: 64,
		MaxConcurrentPollRequests: concurrency,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			counted := &v6PollBenchIOConn{Conn: c}
			connIOMu.Lock()
			connIO[c.LocalAddr().String()] = counted
			connIOMu.Unlock()
			if impairment > 0 {
				return &v6BenchDelayConn{Conn: counted, delay: impairment}, nil
			}
			return counted, nil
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
	var pollHTTPTrace [5]atomic.Int32
	var pollConnReused, pollConnFresh, pollConnWasIdle, pollRequestWriteErrors atomic.Int32
	var pollHTTPEventsMu sync.Mutex
	var pollHTTPEvents []string
	var pollHTTPEventsDropped atomic.Int64
	var serverDataRequestCount, serverDataRequestBytes atomic.Int64
	var serverDataResponseCount, serverDataResponseBytes atomic.Int64
	var schedulerState atomic.Value
	schedulerState.Store("not_sampled")
	session.pollHTTPEventObserver = func(requestID, stage string, err error, reused, wasIdle bool, idleTime time.Duration) {
		event := "client id=" + requestID + " stage=" + stage
		if reused {
			event += " reused"
		}
		if wasIdle {
			event += " idle"
		}
		if idleTime > 0 {
			event += " idle_time=" + idleTime.String()
		}
		if err != nil {
			event += " err=" + err.Error()
		}
		switch stage {
		case "got_conn":
			if reused {
				pollConnReused.Add(1)
			} else {
				pollConnFresh.Add(1)
			}
			if wasIdle {
				pollConnWasIdle.Add(1)
			}
		case "wrote_request":
			if err != nil {
				pollRequestWriteErrors.Add(1)
			}
		}
		// Diagnostic callbacks must never stall the Poll transport. Drop an
		// event under contention; the atomic counters above remain complete.
		if !pollHTTPEventsMu.TryLock() {
			pollHTTPEventsDropped.Add(1)
			return
		}
		if len(pollHTTPEvents) == 64 {
			copy(pollHTTPEvents, pollHTTPEvents[1:])
			pollHTTPEvents = pollHTTPEvents[:63]
		}
		pollHTTPEvents = append(pollHTTPEvents, event)
		pollHTTPEventsMu.Unlock()
	}
	server.state.sessionsMu.RLock()
	activePollSession := server.state.activeV6Sessions[session.Info().SessionID]
	server.state.sessionsMu.RUnlock()
	if activePollSession == nil {
		b.Fatal("v6 benchmark active session missing after handshake")
	}
	activePollSession.pollHTTPObserver = func(requestID, stage string, requestBytes, responseBytes int64, elapsed time.Duration, err error, proto, remoteAddr string) {
		if stage == "body_read_done" && requestBytes > 64 {
			serverDataRequestCount.Add(1)
			serverDataRequestBytes.Add(requestBytes - 64)
		}
		if stage == "response_write_done" && responseBytes > 64 {
			serverDataResponseCount.Add(1)
			serverDataResponseBytes.Add(responseBytes - 64)
		}
		event := "server id=" + requestID + " stage=" + stage + " proto=" + proto + " remote=" + remoteAddr
		if requestBytes > 0 || responseBytes > 0 {
			event += fmt.Sprintf(" request_bytes=%d body_bytes=%d", requestBytes, responseBytes)
		}
		if elapsed > 0 {
			event += " elapsed=" + elapsed.String()
		}
		if err != nil {
			event += " err=" + err.Error()
		}
		if !pollHTTPEventsMu.TryLock() {
			pollHTTPEventsDropped.Add(1)
			return
		}
		if len(pollHTTPEvents) == 64 {
			copy(pollHTTPEvents, pollHTTPEvents[1:])
			pollHTTPEvents = pollHTTPEvents[:63]
		}
		pollHTTPEvents = append(pollHTTPEvents, event)
		pollHTTPEventsMu.Unlock()
	}
	server.state.pollHTTPObserver = activePollSession.pollHTTPObserver
	pollHTTPEventsSnapshot := func() string {
		if !pollHTTPEventsMu.TryLock() {
			return fmt.Sprintf("events_busy dropped=%d", pollHTTPEventsDropped.Load())
		}
		events := append([]string(nil), pollHTTPEvents...)
		pollHTTPEventsMu.Unlock()
		return fmt.Sprintf("%v dropped=%d", events, pollHTTPEventsDropped.Load())
	}
	clientPollSchedulerSnapshot := func() string {
		value := schedulerState.Load()
		if value == nil {
			return "not_sampled"
		}
		return value.(string)
	}
	session.pollHTTPTraceObserver = func(stage string, delta int32) {
		var index int
		switch stage {
		case "get_conn_wait":
			index = 0
		case "connection_acquired":
			index = 1
		case "request_written":
			index = 2
		case "response_first_byte":
			index = 3
		case "response_body_read":
			index = 4
		default:
			return
		}
		pollHTTPTrace[index].Add(delta)
	}
	clientHTTPTraceSnapshot := func() string {
		return fmt.Sprintf("get_conn_wait=%d connection_acquired=%d request_written=%d response_first_byte=%d response_body_read=%d conn_reused=%d conn_fresh=%d conn_was_idle=%d request_write_errors=%d",
			pollHTTPTrace[0].Load(), pollHTTPTrace[1].Load(), pollHTTPTrace[2].Load(), pollHTTPTrace[3].Load(), pollHTTPTrace[4].Load(),
			pollConnReused.Load(), pollConnFresh.Load(), pollConnWasIdle.Load(), pollRequestWriteErrors.Load())
	}
	var sealNS, httpNS, bodyNS, openNS atomic.Int64
	var connWaitNS, requestWriteNS, firstByteNS atomic.Int64
	var connWaitN, requestWriteN, firstByteN atomic.Int64
	var sealN, httpN, bodyN, openN atomic.Int64
	var workerStartNS, ackNS, downAdmissionNS, upBufferWaitNS atomic.Int64
	var workerStartN, ackN, downAdmissionN, upBufferWaitN atomic.Int64
	session.pollSchedulerStateObserver = func(state string) {
		schedulerState.Store(state)
	}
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
	serverPollPeak := func() int32 {
		server.state.sessionsMu.RLock()
		active := server.state.activeV6Sessions[session.Info().SessionID]
		var peak int32
		if active != nil {
			peak = active.maxPollInFlight.Load()
		}
		server.state.sessionsMu.RUnlock()
		return peak
	}
	serverPollSnapshot := func() string {
		server.state.sessionsMu.RLock()
		active := server.state.activeV6Sessions[session.Info().SessionID]
		if active == nil {
			server.state.sessionsMu.RUnlock()
			return "session=missing"
		}
		current := len(active.pollSlots)
		stages := [6]int32{}
		for i := range stages {
			stages[i] = active.pollStageCounts[i].Load()
		}
		server.state.sessionsMu.RUnlock()
		return fmt.Sprintf("current=%d body=%d crypto=%d uplink=%d longpoll=%d response_build=%d response_write=%d data_io={uplink_requests=%d uplink_body_extra_bytes=%d downlink_responses=%d downlink_body_extra_bytes=%d} http_events=%s",
			current, stages[0], stages[1], stages[2], stages[3], stages[4], stages[5],
			serverDataRequestCount.Load(), serverDataRequestBytes.Load(), serverDataResponseCount.Load(), serverDataResponseBytes.Load(), pollHTTPEventsSnapshot())
	}
	pollConn := newV6PollXHTTPConn(ctx, session, stringAddr("v6-poll-bench-local"), stringAddr(server.Addr().String()), client.lg())
	conn := net.Conn(pollConn)
	defer conn.Close()
	clientBufferSnapshot := func() string { return snapshotV6PollBenchBuffers(pollConn.vc) }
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
				b.Logf("Poll benchmark stalled before context deadline: idle=%s context_err=%v client_poll_in_flight=%d client_poll_peak=%d server_poll_peak=%d server_poll_stages={%s} client_http_trace={%s} client_poll_scheduler={%s} client_buffers={%s} client_tcp_io={%s}\\ngoroutine dump at live Poll stall:\\n%s",
					now.Sub(last), ctx.Err(), pollInFlight.Load(), pollPeak.Load(), serverPollPeak(), serverPollSnapshot(), clientHTTPTraceSnapshot(), clientPollSchedulerSnapshot(), clientBufferSnapshot(), clientConnIOSnapshot(), stack[:stackLen])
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
			b.Logf("Poll benchmark read failed: err=%v context_err=%v client_poll_in_flight=%d client_poll_peak=%d server_poll_peak=%d server_poll_stages={%s} client_http_trace={%s} client_poll_scheduler={%s} client_buffers={%s} client_tcp_io={%s} pending_write=%v",
				err, ctx.Err(), pollInFlight.Load(), pollPeak.Load(), serverPollPeak(), serverPollSnapshot(), clientHTTPTraceSnapshot(), clientPollSchedulerSnapshot(), clientBufferSnapshot(), clientConnIOSnapshot(), pendingWrite)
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
