package tunnel

import (
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

const testShutdownPSK = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func sendKeepAliveRequest(t *testing.T, addr string) func() {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: false}
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		tr.CloseIdleConnections()
		t.Fatalf("GET http://%s/: %v", addr, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return tr.CloseIdleConnections
}

func TestListenXHTTPCloseWaitsWithoutContextCancel(t *testing.T) {
	// Intentionally pass an uncanceled background context so Close() alone
	// must drive server.Shutdown and wait for all listener goroutines.
	xl, err := ListenXHTTP(context.Background(), "tcp://127.0.0.1:0", "/stream", testShutdownPSK, "", "", "")
	if err != nil {
		t.Fatalf("ListenXHTTP: %v", err)
	}

	// Establish a real HTTP keep-alive connection (StateIdle) so
	// server.Shutdown actively tears it down without waiting for StateNew timeout.
	cleanupClient := sendKeepAliveRequest(t, xl.Addr().String())
	defer cleanupClient()

	done := make(chan error, 1)
	go func() { done <- xl.Close() }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("xl.Close returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("xl.Close did not finish within 3s")
	}

	select {
	case <-xl.done:
	default:
		t.Fatal("xl.done must be closed before xl.Close returns")
	}
}

func TestListenXHTTPFailedTLSLoadCleansUp(t *testing.T) {
	_, err := ListenXHTTP(context.Background(), "tcp://127.0.0.1:0", "/stream", testShutdownPSK, "nonexistent-cert.pem", "nonexistent-key.pem", "")
	if err == nil {
		t.Fatal("expected error for missing TLS cert/key files")
	}
}

func TestServerListenAndServeWaitsForListenerShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := NewServer(ServerConfig{
		Listen: "tcp://127.0.0.1:0",
		Path:   "/sdk",
		PSK:    testShutdownPSK,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for srv.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.Addr() == nil {
		cancel()
		t.Fatal("server did not bind")
	}

	cleanupClient := sendKeepAliveRequest(t, srv.Addr().String())
	defer cleanupClient()

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("ListenAndServe returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not return after cancel")
	}

	xl := srv.xl.Load()
	if xl == nil {
		t.Fatal("expected server listener to be recorded")
	}
	select {
	case <-xl.done:
	default:
		t.Fatal("xl.done must be closed before ListenAndServe returns")
	}

	// Concurrent/repeated Close calls must remain safe and return promptly.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = srv.Close()
		}()
	}
	wg.Wait()
}
