package tunnel

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSweepIdleV6SessionClosesAndRemovesBridge(t *testing.T) {
	st := newServerState(8)
	const id = "0102030405060708090a0b0c0d0e0f10"
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 43210}
	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
	vConn := newMeekVirtualConn(id, local, remote, st.lg())
	st.sessions[id] = vConn
	st.perIP["192.0.2.10"] = 1

	active := &activeV6Session{
		target:  "example.test:443",
		network: "tcp",
		vConn:   vConn,
	}
	active.lastActive.Store(time.Now().Add(-sessionIdleTimeout - time.Second).Unix())
	st.activeV6Sessions[id] = active

	st.sweepIdleSessions()

	st.sessionsMu.RLock()
	_, activePresent := st.activeV6Sessions[id]
	_, bridgePresent := st.sessions[id]
	perIPCount := st.perIP["192.0.2.10"]
	st.sessionsMu.RUnlock()
	if activePresent {
		t.Fatal("idle v6 session remains in the active registry")
	}
	if bridgePresent {
		t.Fatal("idle v6 bridge remains in the session registry")
	}
	if perIPCount != 0 {
		t.Fatalf("per-IP session count = %d, want 0", perIPCount)
	}
	if !vConn.closedFlag.Load() {
		t.Fatal("idle v6 bridge was not closed")
	}
	if !active.closed {
		t.Fatal("idle v6 session was not marked closed")
	}
}

func TestSweepIdleV6SessionWithoutBridgeRemovesRegistryEntry(t *testing.T) {
	st := newServerState(8)
	const id = "1112131415161718191a1b1c1d1e1f20"
	active := &activeV6Session{target: "example.test:443", network: "tcp"}
	active.lastActive.Store(time.Now().Add(-sessionIdleTimeout - time.Second).Unix())
	st.activeV6Sessions[id] = active

	st.sweepIdleSessions()

	st.sessionsMu.RLock()
	_, exists := st.activeV6Sessions[id]
	st.sessionsMu.RUnlock()
	if exists {
		t.Fatal("idle v6 session without a bridge remains in the active registry")
	}
	if !active.closed {
		t.Fatal("idle v6 session was not marked closed")
	}
}


func TestV6SessionTouchPreventsIdleRetirement(t *testing.T) {
	active := &activeV6Session{}
	active.lastActive.Store(time.Now().Add(-time.Hour).Unix())
	if !active.touch() {
		t.Fatal("active session refused an activity refresh")
	}
	if active.beginRetireIfIdle(time.Now().Unix(), 1) {
		t.Fatal("recently active session was incorrectly retired")
	}
}

func TestV6SessionRetirementCancelsParkedPollContext(t *testing.T) {
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	active := &activeV6Session{lifetimeCtx: lifetimeCtx, cancelLifetime: cancelLifetime}
	active.lastActive.Store(time.Now().Add(-time.Hour).Unix())
	requestCtx, cancelRequest := active.requestContext(context.Background())
	defer cancelRequest()

	if !active.beginRetireIfIdle(time.Now().Unix(), 1) {
		t.Fatal("idle session was not claimed for retirement")
	}
	select {
	case <-requestCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("idle retirement did not cancel the in-flight Poll context")
	}
	if active.touch() {
		t.Fatal("retiring session accepted a new activity refresh")
	}
}
