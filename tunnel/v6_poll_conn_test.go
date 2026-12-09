package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

type v6PollSessionStub struct {
	info        V6SessionInfo
	uplink      chan []byte
	idleStarted chan struct{}
	idleOnce    sync.Once
	closeOnce   sync.Once
	closed      chan struct{}
	responseMu  sync.Mutex
	responded   bool
	downlink    []byte
}

func (s *v6PollSessionStub) Info() V6SessionInfo { return s.info }

func (s *v6PollSessionStub) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) > 0 {
		s.uplink <- append([]byte(nil), payload...)
		s.responseMu.Lock()
		first := !s.responded
		s.responded = true
		s.responseMu.Unlock()
		result := V6PollEnvelope{Seq: 0, Ack: seq + uint64(len(payload))}
		if first {
			downlink := s.downlink
			if downlink == nil {
				downlink = []byte("pong")
			}
			result.Payload = append([]byte(nil), downlink...)
		}
		return result, nil
	}
	if s.idleStarted != nil {
		s.idleOnce.Do(func() { close(s.idleStarted) })
	}
	<-ctx.Done()
	return V6PollEnvelope{}, ctx.Err()
}

func (s *v6PollSessionStub) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6PollSessionStub) CloseContext(context.Context) error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

type v6ConcurrentPollSessionStub struct {
	info         V6SessionInfo
	mu           sync.Mutex
	active       int
	maxActive    int
	ranges       map[uint64]uint64
	started      chan struct{}
	idleStarted  chan struct{}
	release      chan struct{}
	releaseBySeq map[uint64]chan struct{}
	closed       chan struct{}
	once         sync.Once
	sendDownlink bool
	holdAck      bool
}

func (s *v6ConcurrentPollSessionStub) Info() V6SessionInfo { return s.info }

func (s *v6ConcurrentPollSessionStub) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		s.mu.Lock()
		s.active++
		if s.active > s.maxActive {
			s.maxActive = s.active
		}
		s.mu.Unlock()
		if s.idleStarted != nil {
			select {
			case s.idleStarted <- struct{}{}:
			default:
			}
		}
		<-ctx.Done()
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
		return V6PollEnvelope{}, ctx.Err()
	}
	s.mu.Lock()
	s.active++
	if s.active > s.maxActive {
		s.maxActive = s.active
	}
	s.ranges[seq] = seq + uint64(len(payload))
	s.mu.Unlock()
	select {
	case s.started <- struct{}{}:
	default:
	}
	release := s.release
	if perSequence, ok := s.releaseBySeq[seq]; ok {
		release = perSequence
	}
	select {
	case <-release:
	case <-ctx.Done():
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
		return V6PollEnvelope{}, ctx.Err()
	}
	s.mu.Lock()
	s.active--
	contiguous := uint64(0)
	for {
		end, ok := s.ranges[contiguous]
		if !ok || end <= contiguous {
			break
		}
		contiguous = end
	}
	if s.holdAck {
		contiguous = 0
	}
	s.mu.Unlock()
	result := V6PollEnvelope{Ack: contiguous}
	if s.sendDownlink {
		index := int(seq / 1024)
		result.Seq = uint64((3 - index) * 1024)
		result.Payload = bytes.Repeat([]byte{byte('a' + 3 - index)}, 1024)
	}
	return result, nil
}

func (s *v6ConcurrentPollSessionStub) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6ConcurrentPollSessionStub) CloseContext(context.Context) error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestV6PollConnDispatchesConcurrentRequests(t *testing.T) {
	session := &v6ConcurrentPollSessionStub{
		info: V6SessionInfo{
			SessionID:                 "v6-poll-concurrency-test",
			ChunkSizeBytes:            1024,
			WindowSizeBytes:           1 << 20,
			MaxConcurrentPollRequests: 4,
			MaxPollWorkers:            4,
			LongPollTimeout:           time.Second,
		},
		ranges:       make(map[uint64]uint64),
		started:     make(chan struct{}, 8),
		idleStarted: make(chan struct{}, 1),
		release:     make(chan struct{}),
		closed:       make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	// The scheduler reserves one of four negotiated slots for downlink
	// prefetch. Wait for that idle Poll first so the test deterministically
	// verifies three data Polls plus one idle Poll, not four data Polls.
	select {
	case <-session.idleStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial downlink prefetch Poll did not start")
	}
	if _, err := conn.Write(make([]byte, 4*1024)); err != nil {
		t.Fatalf("write concurrent uplink: %v", err)
	}
	for i := 0; i < 3; i++ {
		select {
		case <-session.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d data Poll requests started; want 3 plus one idle Poll", i)
		}
	}
	session.mu.Lock()
	gotMax := session.maxActive
	session.mu.Unlock()
	if gotMax != 4 {
		t.Fatalf("maximum concurrent Poll requests = %d, want 4 including downlink prefetch", gotMax)
	}
	close(session.release)
	if err := conn.Close(); err != nil {
		t.Fatalf("close concurrent Poll connection: %v", err)
	}
	select {
	case <-session.closed:
	case <-time.After(time.Second):
		t.Fatal("v6 session was not closed")
	}
}

func TestValidateConcurrentPollRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   int
		wantErr bool
	}{
		{name: "automatic", value: 0},
		{name: "serial", value: 1},
		{name: "parallel", value: 8},
		{name: "maximum", value: maxPollWorkersLimit},
		{name: "negative", value: -1, wantErr: true},
		{name: "over limit", value: maxPollWorkersLimit + 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateConcurrentPollRequests(tc.value)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateConcurrentPollRequests(%d) error = %v, wantErr %v", tc.value, err, tc.wantErr)
			}
		})
	}
}

func TestV6PollConnRefillsFreedPollSlot(t *testing.T) {
	releases := map[uint64]chan struct{}{
		0:    make(chan struct{}),
		1024: make(chan struct{}),
		2048: make(chan struct{}),
		3072: make(chan struct{}),
		4096: make(chan struct{}),
	}
	session := &v6ConcurrentPollSessionStub{
		info: V6SessionInfo{
			SessionID:                 "v6-poll-refill-test",
			ChunkSizeBytes:            1024,
			WindowSizeBytes:           1 << 20,
			MaxConcurrentPollRequests: 4,
			MaxPollWorkers:            4,
			LongPollTimeout:           time.Second,
		},
		ranges:       make(map[uint64]uint64),
		started:      make(chan struct{}, 8),
		releaseBySeq: releases,
		closed:       make(chan struct{}),
		holdAck:      true,
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	defer conn.Close()
	if _, err := conn.Write(make([]byte, 5*1024)); err != nil {
		t.Fatalf("write refill test payload: %v", err)
	}
	for i := 0; i < 4; i++ {
		select {
		case <-session.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d initial Poll requests started; want 4", i)
		}
	}
	close(releases[0])
	select {
	case <-session.started:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not refill the freed Poll slot while other requests remained in flight")
	}
	session.mu.Lock()
	gotMax := session.maxActive
	session.holdAck = false
	session.mu.Unlock()
	if gotMax > 4 {
		t.Fatalf("maximum concurrent Poll requests = %d, exceeds configured limit 4", gotMax)
	}
	for seq, release := range releases {
		if seq != 0 {
			close(release)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close refill test connection: %v", err)
	}
}

func TestV6PollConnReordersConcurrentDownlinkResponses(t *testing.T) {
	session := &v6ConcurrentPollSessionStub{
		info: V6SessionInfo{
			SessionID:                 "v6-poll-downlink-ooo-test",
			ChunkSizeBytes:            1024,
			WindowSizeBytes:           1 << 20,
			MaxConcurrentPollRequests: 4,
			MaxPollWorkers:            4,
			LongPollTimeout:           time.Second,
		},
		ranges:       make(map[uint64]uint64),
		started:      make(chan struct{}, 8),
		release:      make(chan struct{}),
		closed:       make(chan struct{}),
		sendDownlink: true,
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	if _, err := conn.Write(make([]byte, 4*1024)); err != nil {
		t.Fatalf("write concurrent uplink: %v", err)
	}
	for i := 0; i < 4; i++ {
		select {
		case <-session.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d concurrent Poll requests started; want 4", i)
		}
	}
	close(session.release)

	got := make([]byte, 4*1024)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read reordered downlink: %v", err)
	}
	for i := 0; i < 4; i++ {
		want := bytes.Repeat([]byte{byte('a' + i)}, 1024)
		if !bytes.Equal(got[i*1024:(i+1)*1024], want) {
			t.Fatalf("downlink chunk %d was not reassembled in sequence order", i)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close concurrent Poll connection: %v", err)
	}
}

func TestV6PollConnCarriesRawBidirectionalBytesAndClosesSession(t *testing.T) {
	session := &v6PollSessionStub{
		info: V6SessionInfo{
			SessionID:       "v6-poll-conn-test",
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			LongPollTimeout: 20 * time.Millisecond,
		},
		uplink:      make(chan []byte, 1),
		idleStarted: make(chan struct{}),
		closed:      make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	select {
	case <-session.idleStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("v6 Poll pump did not enter its initial idle request")
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write uplink: %v", err)
	}
	select {
	case got := <-session.uplink:
		if string(got) != "ping" {
			t.Fatalf("uplink payload = %q, want ping", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for v6 Poll uplink")
	}

	got := make([]byte, 4)
	if _, err := conn.Read(got); err != nil {
		t.Fatalf("read downlink: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("downlink payload = %q, want pong", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 net.Conn: %v", err)
	}
	select {
	case <-session.closed:
	case <-time.After(time.Second):
		t.Fatal("v6 session CloseContext was not called")
	}
}

func TestDialXHTTPProtocolV6EndToEndTCP(t *testing.T) {
	const (
		basePath = "/tunnel"
		target   = "127.0.0.1:443"
	)
	psk := [pskSize]byte{0x51, 0x62, 0x73, 0x84, 0x95}
	state := newServerState(8)
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	pollPath := v6PollEndpointPath(basePath)
	closePath := v6CloseEndpointPath(basePath)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case handshakePath:
			state.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
		case confirmPath:
			state.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
		case pollPath:
			state.handleV6PollHTTP(w, r, pollPath, encodePSK(psk), listener)
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	go func() {
		select {
		case targetConn := <-listener.connCh:
			defer targetConn.Close()
			_, _ = io.Copy(targetConn, targetConn)
		case <-time.After(5 * time.Second):
		}
	}()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := DialXHTTP(ctx, serverURL, &DialConfig{
		ProtocolVersion: 6,
		Password:        encodePSK(psk),
		Path:            basePath,
		ALPN:            "h1",
		WindowSizeMB:    1,
		ChunkSizeKB:     16,
		StreamMode:      "poll",
	}, target, "tcp")
	if err != nil {
		t.Fatalf("DialXHTTP v6: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("v6-echo")); err != nil {
		t.Fatalf("write through v6 tunnel: %v", err)
	}
	got := make([]byte, len("v6-echo"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read through v6 tunnel: %v", err)
	}
	if string(got) != "v6-echo" {
		t.Fatalf("echo = %q, want v6-echo", got)
	}
}

// TestV6PollConnPreservesUDPDatagramFraming verifies that the raw v6 Poll
// net.Conn transports the existing two-byte UDP length prefix and datagram
// as an opaque byte stream in both directions.
func TestV6PollConnPreservesUDPDatagramFraming(t *testing.T) {
	const (
		uplinkPayload   = "udp-uplink-datagram"
		downlinkPayload = "udp-downlink-datagram"
	)
	var downlinkFrame bytes.Buffer
	if err := WriteUDPFrame(&downlinkFrame, []byte(downlinkPayload)); err != nil {
		t.Fatalf("encode downlink UDP frame: %v", err)
	}
	session := &v6PollSessionStub{
		info: V6SessionInfo{
			SessionID:       "v6-poll-udp-frame-test",
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			LongPollTimeout: 20 * time.Millisecond,
		},
		uplink:   make(chan []byte, 8),
		closed:   make(chan struct{}),
		downlink: append([]byte(nil), downlinkFrame.Bytes()...),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)

	if err := WriteUDPFrame(conn, []byte(uplinkPayload)); err != nil {
		t.Fatalf("write UDP frame through v6 Poll conn: %v", err)
	}
	wantUplinkFrame := make([]byte, 2+len(uplinkPayload))
	wantUplinkFrame[0] = 0
	wantUplinkFrame[1] = byte(len(uplinkPayload))
	copy(wantUplinkFrame[2:], uplinkPayload)
	var gotUplinkFrame []byte
	deadline := time.After(3 * time.Second)
	for len(gotUplinkFrame) < len(wantUplinkFrame) {
		select {
		case part := <-session.uplink:
			gotUplinkFrame = append(gotUplinkFrame, part...)
		case <-deadline:
			t.Fatalf("timed out waiting for v6 UDP uplink frame: got %x, want %x", gotUplinkFrame, wantUplinkFrame)
		}
	}
	if !bytes.Equal(gotUplinkFrame, wantUplinkFrame) {
		t.Fatalf("uplink frame = %x, want %x", gotUplinkFrame, wantUplinkFrame)
	}

	gotDownlink := make([]byte, 64)
	n, err := ReadUDPFrameInto(conn, gotDownlink)
	if err != nil {
		t.Fatalf("read UDP frame through v6 Poll conn: %v", err)
	}
	if string(gotDownlink[:n]) != downlinkPayload {
		t.Fatalf("downlink UDP payload = %q, want %q", gotDownlink[:n], downlinkPayload)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close v6 UDP conn: %v", err)
	}
}

// TestDialXHTTPProtocolV6EndToEndUDP exercises a complete v6 Noise session,
// authenticated Poll records, the UDP target bridge, and the existing
// datagram framing helpers.
func TestDialXHTTPProtocolV6EndToEndUDP(t *testing.T) {
	const basePath = "/tunnel"
	psk := [pskSize]byte{0x19, 0x2a, 0x3b, 0x4c, 0x5d}

	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP echo: %v", err)
	}
	defer echoPC.Close()
	echoAddr := echoPC.LocalAddr().String()
	go func() {
		buf := make([]byte, maxUDPFrameSize)
		for {
			n, addr, readErr := echoPC.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if _, writeErr := echoPC.WriteTo(buf[:n], addr); writeErr != nil {
				return
			}
		}
	}()

	state := newServerState(8)
	listener := &XHTTPListener{connCh: make(chan *XHTTPConn, 1)}
	handshakePath := v6HandshakeEndpointPath(basePath)
	confirmPath := v6ConfirmEndpointPath(basePath)
	pollPath := v6PollEndpointPath(basePath)
	closePath := v6CloseEndpointPath(basePath)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case handshakePath:
			state.handleV6HandshakeHTTP(w, r, handshakePath, encodePSK(psk))
		case confirmPath:
			state.handleV6ConfirmHTTP(w, r, confirmPath, encodePSK(psk))
		case pollPath:
			state.handleV6PollHTTP(w, r, pollPath, encodePSK(psk), listener)
		case closePath:
			state.handleV6CloseHTTP(w, r, closePath, encodePSK(psk))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	go func() {
		var targetConn *XHTTPConn
		select {
		case targetConn = <-listener.connCh:
		case <-time.After(5 * time.Second):
			return
		}
		defer targetConn.Close()
		udpConn, dialErr := net.Dial("udp", targetConn.TargetAddr())
		if dialErr != nil {
			return
		}
		defer udpConn.Close()

		go func() {
			frame := make([]byte, maxUDPFrameSize)
			for {
				n, readErr := ReadUDPFrameInto(targetConn, frame)
				if readErr != nil {
					return
				}
				if _, writeErr := udpConn.Write(frame[:n]); writeErr != nil {
					return
				}
			}
		}()

		frame := make([]byte, maxUDPFrameSize)
		for {
			n, readErr := udpConn.Read(frame)
			if readErr != nil {
				return
			}
			if writeErr := WriteUDPFrame(targetConn, frame[:n]); writeErr != nil {
				return
			}
		}
	}()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := DialXHTTP(ctx, serverURL, &DialConfig{
		ProtocolVersion: 6,
		Password:        encodePSK(psk),
		Path:            basePath,
		ALPN:            "h1",
		WindowSizeMB:    1,
		ChunkSizeKB:     16,
		StreamMode:      "poll",
	}, echoAddr, "udp")
	if err != nil {
		t.Fatalf("DialXHTTP v6 UDP: %v", err)
	}
	defer conn.Close()

	const payload = "v6-authenticated-udp-datagram"
	if err := WriteUDPFrame(conn, []byte(payload)); err != nil {
		t.Fatalf("write UDP datagram through v6 tunnel: %v", err)
	}
	got := make([]byte, maxUDPFrameSize)
	n, err := ReadUDPFrameInto(conn, got)
	if err != nil {
		t.Fatalf("read UDP datagram through v6 tunnel: %v", err)
	}
	if string(got[:n]) != payload {
		t.Fatalf("UDP echo = %q, want %q", got[:n], payload)
	}
}

type v6CloseFlushSession struct {
	info    V6SessionInfo
	entered chan struct{}
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (s *v6CloseFlushSession) Info() V6SessionInfo { return s.info }

func (s *v6CloseFlushSession) Poll(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	if len(payload) == 0 {
		<-ctx.Done()
		return V6PollEnvelope{}, ctx.Err()
	}
	select {
	case s.entered <- struct{}{}:
	default:
	}
	select {
	case <-s.release:
		return V6PollEnvelope{Ack: seq + uint64(len(payload))}, nil
	case <-ctx.Done():
		return V6PollEnvelope{}, ctx.Err()
	}
}

func (s *v6CloseFlushSession) PollRetry(ctx context.Context, seq, ack uint64, payload []byte) (V6PollEnvelope, error) {
	return s.Poll(ctx, seq, ack, payload)
}

func (s *v6CloseFlushSession) CloseContext(context.Context) error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestV6PollConnCloseFlushesInFlightUplink(t *testing.T) {
	session := &v6CloseFlushSession{
		info: V6SessionInfo{
			SessionID:       "v6-poll-close-flush-test",
			ChunkSizeBytes:  1024,
			WindowSizeBytes: 1 << 20,
			LongPollTimeout: time.Second,
		},
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	conn := newV6PollXHTTPConn(context.Background(), session, stringAddr("local"), stringAddr("remote"), nil)
	if _, err := conn.Write([]byte("flush-before-close")); err != nil {
		t.Fatalf("write pending uplink: %v", err)
	}
	select {
	case <-session.entered:
	case <-time.After(time.Second):
		t.Fatal("data-bearing Poll did not start")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- conn.Close() }()
	close(session.release)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("close after flushing uplink: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not finish after in-flight uplink was released")
	}
	select {
	case <-session.closed:
	case <-time.After(time.Second):
		t.Fatal("authenticated session CloseContext was not called")
	}
}
