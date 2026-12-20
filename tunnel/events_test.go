package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

const (
	eventsTestPSK     = "88990011223344556677aabbccddeeff88990011223344556677aabbccddeeff"
	eventsAttackerPSK = "99001122334455667788aabbccddeeff99001122334455667788aabbccddeeff"
)

// collectEvents returns a handler that records events into a channel and a
// helper to drain with a timeout.
func collectEvents(buffer int) (func(Event), func(time.Duration) []Event) {
	mu := sync.Mutex{}
	var got []Event
	ch := make(chan Event, 64)
	handler := func(ev Event) {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
		ch <- ev
	}
	drain := func(d time.Duration) []Event {
		deadline := time.After(d)
		for {
			select {
			case <-ch:
			case <-deadline:
				mu.Lock()
				defer mu.Unlock()
				return got
			}
		}
	}
	return handler, drain
}

// TestClientEvents_EstablishedAndPeerClosed verifies the client emits
// TunnelEstablished and TunnelDied("peer closed") across a normal session.
func TestClientEvents_EstablishedAndPeerClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handler, drain := collectEvents(64)

	srv, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0",
		Path:   "/stream",
		PSK:    eventsTestPSK,
		Handler: func(conn *XHTTPConn) {
			defer conn.Close()
			io.Copy(conn, conn)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe(ctx) }()
	var addr net.Addr
	for i := 0; i < 200 && addr == nil; i++ {
		if addr = srv.Addr(); addr == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}

	client, err := NewClient(ClientConfig{
		ServerURL:  "http://" + addr.String() + "/stream",
		PSK:        eventsTestPSK,
		ALPN:       "h1",
		StreamMode: "stream",
	})
	if err != nil {
		t.Fatal(err)
	}
	client.SetEventHandler(handler)

	conn, err := client.DialContext(ctx, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}

	// End the server session after data has crossed it. The surviving client
	// cannot safely rebase its reliable-buffer sequence space to the fresh
	// server session, so it must close explicitly and let the application open
	// a new tunnel instead of silently stalling or duplicating bytes.
	srv.KickAll()

	deadline := time.Now().Add(10 * time.Second)
	var sawEstablished, sawSessionGone bool
	for time.Now().Before(deadline) {
		events := drain(200 * time.Millisecond)
		for _, ev := range events {
			switch v := ev.(type) {
			case TunnelEstablished:
				sawEstablished = true
			case TunnelDied:
				if v.Reason == "server session recreated" {
					sawSessionGone = true
				}
			}
		}
		if sawEstablished && sawSessionGone {
			if _, err := conn.Write([]byte("must-fail")); err == nil {
				t.Fatal("stale application connection remained writable after session recreation")
			}
			conn.Close()
			return
		}
	}
	if !sawEstablished {
		t.Fatal("no TunnelEstablished within 10s of kick")
	}
	if !sawSessionGone {
		t.Fatal("no server-session-recreated TunnelDied within 10s of kick")
	}
	conn.Close()
}

// TestServerEvents_AuthAndTarget verifies server-side security events.
func TestServerEvents_AuthAndTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var kinds []string
	srv, err := NewServer(ServerConfig{
		Listen:         "tcp://127.0.0.1:0",
		Path:           "/stream",
		PSK:            eventsTestPSK,
		AllowedTargets: []string{"127.0.0.1:22"},
		EventHandler: func(ev SessionEvent) {
			mu.Lock()
			kinds = append(kinds, ev.Kind())
			mu.Unlock()
		},
		Handler: func(conn *XHTTPConn) { conn.Close() },
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe(ctx) }()
	var addr net.Addr
	for i := 0; i < 200 && addr == nil; i++ {
		if addr = srv.Addr(); addr == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	serverURL, _ := url.Parse("http://" + addr.String() + "/stream")

	// 1. Bad credentials → auth.rejected (HTTP layer). A v6 client presenting
	// the wrong PSK fails authentication on the Noise handshake and emits auth.rejected.
	badConn, badErr := DialXHTTP(ctx, serverURL, &DialConfig{Password: eventsAttackerPSK, Path: "/stream", ALPN: "h1"}, "127.0.0.1:22", "tcp")
	if badErr == nil {
		badConn.Close()
		t.Fatal("bad-credential dial succeeded, want error")
	}
	if !errors.Is(badErr, errAuthRejected) && !errors.Is(badErr, errV6HandshakeHTTP) {
		t.Fatalf("bad-credential dial error = %v, want errAuthRejected or errV6HandshakeHTTP", badErr)
	}

	// 2. Denied target → target.denied (session layer). In v6 target allowlist
	// enforcement runs inside the authenticated handshake.
	conn, dialErr := DialXHTTP(ctx, serverURL, &DialConfig{Password: eventsTestPSK, Path: "/stream", ALPN: "h1"}, "evil.example:443", "tcp")
	if dialErr == nil {
		defer conn.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		hasAuth := false
		hasDenied := false
		for _, k := range kinds {
			if k == "auth.rejected" {
				hasAuth = true
			}
			if k == "target.denied" {
				hasDenied = true
			}
		}
		mu.Unlock()
		if hasAuth && hasDenied {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("missing security events; got %v", kinds)
}

// TestEventHub_PanicIsolation proves a panicking handler cannot kill the
// dispatch loop: subsequent events are still delivered.
func TestEventHub_PanicIsolation(t *testing.T) {
	var count int
	done := make(chan struct{})
	hub := newEventHub(func(Event) {
		count++
		if count == 1 {
			panic("handler bug")
		}
		if count == 2 {
			close(done)
		}
	})
	hub.emit(TunnelEstablished{})
	hub.emit(TunnelEstablished{})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not recover from panic; second event lost")
	}
	hub.close()
}

// TestXHTTPConnDoneFires verifies Done() closes when the peer ends the
// session and Err() reports the reason.
func TestXHTTPConnDoneFires(t *testing.T) {
	vc := newMeekVirtualConn("done-test", nil, nil, nil)
	xConn := newXHTTPConn(vc, vc, func() error { return vc.Close() }, nil, nil, vc)

	select {
	case <-xConn.Done():
		t.Fatal("Done fired before close")
	default:
	}

	// Simulate the server ending the session with a marker.
	go func() {
		time.Sleep(50 * time.Millisecond)
		vc.setCloseErr(errPeerClosed)
		vc.Close()
	}()

	select {
	case <-xConn.Done():
		if xConn.Err() == nil {
			t.Fatal("Err should record the peer-closed reason")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Done did not fire after session close")
	}
}

// TestClientCloseStopsEventDispatcher pins the Client.Close contract: a
// client that registered a handler must not leave its dispatch goroutine
// behind (it ranges over the hub channel and only exits when the hub closes).
func TestClientCloseStopsEventDispatcher(t *testing.T) {
	client, err := NewClient(ClientConfig{ServerURL: "http://127.0.0.1:1/stream", PSK: eventsTestPSK})
	if err != nil {
		t.Fatal(err)
	}
	client.SetEventHandler(func(Event) {})

	client.Close()
	waitHub(t, "client", &client.events.wg)
}

// TestServerCloseStopsSessionEventDispatcher pins the same contract for the
// server-side hub: Server.Close must stop the session-event dispatcher.
func TestServerCloseStopsSessionEventDispatcher(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Listen:       "tcp://127.0.0.1:0",
		Path:         "/stream",
		PSK:          eventsTestPSK,
		EventHandler: func(SessionEvent) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	waitHub(t, "server", &srv.state.events.wg)
}

// TestServerSetEventHandlerClosesPreviousHub covers handler replacement: the
// displaced hub owns a dispatcher too, and dropping the reference without
// closing it strands that goroutine even after Server.Close.
func TestServerSetEventHandlerClosesPreviousHub(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Listen:       "tcp://127.0.0.1:0",
		Path:         "/stream",
		PSK:          eventsTestPSK,
		EventHandler: func(SessionEvent) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	first := srv.state.events
	srv.SetEventHandler(func(SessionEvent) {})
	second := srv.state.events
	if first == second {
		t.Fatal("SetEventHandler must install a fresh hub")
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	waitHub(t, "server (replaced hub)", &first.wg)
	waitHub(t, "server (current hub)", &second.wg)
}

// waitHub fails the test unless every dispatcher registered on wg exits.
func waitHub(t *testing.T, label string, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s event dispatcher still running after close (goroutine leak)", label)
	}
}

// errPeerClosed mirrors the stream pump's recorded reason for tests.
var errPeerClosed = errAuthRejected // same sentinel type; any error works

// Silence unused import warnings when test helpers change.
var _ = httptest.NewServer

// TestClientEvents_LocalCloseIsNotReportedAsPeerDeath verifies that the
// Done channel's local teardown signal is not misclassified as a remote close.
func TestClientEvents_LocalCloseIsNotReportedAsPeerDeath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handler, drain := collectEvents(64)
	srv, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0",
		Path:   "/stream",
		PSK:    eventsTestPSK,
		Handler: func(conn *XHTTPConn) {
			defer conn.Close()
			io.Copy(conn, conn)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe(ctx) }()
	defer srv.Close()

	var addr net.Addr
	for i := 0; i < 200 && addr == nil; i++ {
		if addr = srv.Addr(); addr == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if addr == nil {
		t.Fatal("server did not start")
	}

	client, err := NewClient(ClientConfig{
		ServerURL:  "http://" + addr.String() + "/stream",
		PSK:        eventsTestPSK,
		ALPN:       "h1",
		StreamMode: "stream",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetEventHandler(handler)

	conn, err := client.DialContext(ctx, "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	// Allow the connection's event dispatcher to settle before local teardown.
	time.Sleep(50 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("local Close: %v", err)
	}
	for _, ev := range drain(300 * time.Millisecond) {
		if _, ok := ev.(TunnelDied); ok {
			t.Fatalf("local Close emitted unexpected TunnelDied event: %#v", ev)
		}
	}
}


// TestVirtualConnCloseOriginIsFirstWriterWins prevents a later local Close
// from masking an authenticated peer Close (and vice versa).
func TestVirtualConnCloseOriginIsFirstWriterWins(t *testing.T) {
	peerFirst := newMeekVirtualConn("peer-first", nil, nil, nil)
	peerFirst.requestPeerClose()
	peerFirst.requestClose()
	if got := peerFirst.CloseOrigin(); got != closeOriginPeer {
		t.Fatalf("peer-first close origin = %d, want %d", got, closeOriginPeer)
	}
	_ = peerFirst.Close()

	localFirst := newMeekVirtualConn("local-first", nil, nil, nil)
	localFirst.requestClose()
	localFirst.requestPeerClose()
	if got := localFirst.CloseOrigin(); got != closeOriginLocal {
		t.Fatalf("local-first close origin = %d, want %d", got, closeOriginLocal)
	}
	_ = localFirst.Close()
}


// TestClientEvents_AuthenticatedPeerClose verifies both v6 transports report
// a real authenticated peer Close, even if application teardown follows.
func TestClientEvents_AuthenticatedPeerClose(t *testing.T) {
	for _, mode := range []string{"poll", "stream"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			handler, drain := collectEvents(64)
			peerClose := make(chan struct{})
			serverEntered := make(chan struct{})
			srv, err := NewServer(ServerConfig{
				Listen: "tcp://127.0.0.1:0",
				Path:   "/stream",
				PSK:    eventsTestPSK,
				Handler: func(conn *XHTTPConn) {
					defer conn.Close()
					close(serverEntered)
					<-peerClose
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.ListenAndServe(ctx) }()
			defer srv.Close()

			var addr net.Addr
			for i := 0; i < 200 && addr == nil; i++ {
				if addr = srv.Addr(); addr == nil {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if addr == nil {
				t.Fatal("server did not start")
			}

			client, err := NewClient(ClientConfig{
				ServerURL:  "http://" + addr.String() + "/stream",
				PSK:        eventsTestPSK,
				ALPN:       "h1",
				StreamMode: mode,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetEventHandler(handler)

			conn, err := client.DialContext(ctx, "tcp", "x:1")
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-serverEntered:
			case <-time.After(5 * time.Second):
				_ = conn.Close()
				t.Fatal("server handler did not start")
			}
			close(peerClose)

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				for _, ev := range drain(100 * time.Millisecond) {
					if died, ok := ev.(TunnelDied); ok {
						if died.Reason != "peer closed" {
							t.Fatalf("TunnelDied reason = %q, want peer closed (detail=%q)", died.Reason, died.Detail)
						}
						_ = conn.Close()
						return
					}
				}
			}
			_ = conn.Close()
			t.Fatal("authenticated peer Close did not emit TunnelDied")
		})
	}
}
