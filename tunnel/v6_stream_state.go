package tunnel

import (
	"context"
	"errors"
	"sync"
)

var (
	errV6StreamBusy       = errors.New("tunnel: v6 stream direction already attached")
	errV6StreamMismatch   = errors.New("tunnel: v6 stream identifier mismatch")
	errV6StreamTerminated = errors.New("tunnel: v6 stream is terminated")
	errV6StreamRole       = errors.New("tunnel: invalid v6 stream role")
)

type v6StreamRole uint8

const (
	v6StreamDownlink v6StreamRole = iota + 1
	v6StreamUplink
)

// v6StreamCoordinator admits exactly one authenticated GET/POST pair for a
// Noise session. It deliberately has no resume path: a broken HTTP stream
// retires this stream generation, and a reconnect must establish a new Noise
// session so record sequence numbers and keys are never reused.
type v6StreamCoordinator struct {
	mu     sync.Mutex
	parent context.Context
	state  *v6StreamLeaseState
}

type v6StreamLeaseState struct {
	mu sync.Mutex
	id [16]byte

	ctx    context.Context
	cancel context.CancelFunc

	pairReady  chan struct{}
	downlink   bool
	uplink     bool
	downClosed bool
	upClosed   bool
	terminal   bool
}

type v6StreamLease struct {
	state *v6StreamLeaseState
	role  v6StreamRole
	once  sync.Once
}

func newV6StreamCoordinator(parent context.Context) *v6StreamCoordinator {
	if parent == nil {
		parent = context.Background()
	}
	return &v6StreamCoordinator{parent: parent}
}

// Attach binds one direction to the authenticated stream identifier. The
// identifier is carried inside a Control AEAD record by the HTTP handler; this
// object only enforces pairing and single-owner semantics.
func (c *v6StreamCoordinator) Attach(id [16]byte, role v6StreamRole) (*v6StreamLease, error) {
	if c == nil || (role != v6StreamDownlink && role != v6StreamUplink) || id == ([16]byte{}) {
		return nil, errV6StreamRole
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.parent.Err(); err != nil {
		return nil, errV6StreamTerminated
	}
	if c.state == nil {
		ctx, cancel := context.WithCancel(c.parent)
		c.state = &v6StreamLeaseState{
			id:        id,
			ctx:       ctx,
			cancel:    cancel,
			pairReady: make(chan struct{}),
		}
	}
	state := c.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.terminal || state.ctx.Err() != nil {
		return nil, errV6StreamTerminated
	}
	if state.id != id {
		return nil, errV6StreamMismatch
	}
	switch role {
	case v6StreamDownlink:
		if state.downlink {
			return nil, errV6StreamBusy
		}
		state.downlink = true
	case v6StreamUplink:
		if state.uplink {
			return nil, errV6StreamBusy
		}
		state.uplink = true
	}
	if state.downlink && state.uplink {
		close(state.pairReady)
	}
	return &v6StreamLease{state: state, role: role}, nil
}

func (l *v6StreamLease) Context() context.Context {
	if l == nil || l.state == nil {
		return context.Background()
	}
	return l.state.ctx
}

// WaitPair lets either HTTP handler wait for its companion request without
// polling. The caller supplies the probe deadline through ctx.
func (l *v6StreamLease) WaitPair(ctx context.Context) error {
	if l == nil || l.state == nil {
		return errV6StreamTerminated
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-l.state.pairReady:
		return nil
	case <-l.state.ctx.Done():
		return errV6StreamTerminated
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Complete marks an authenticated directional Close. Uplink half-close does
// not cancel the downlink; the shared stream context ends only after both
// directions have completed.
func (l *v6StreamLease) Complete() {
	if l == nil || l.state == nil {
		return
	}
	l.once.Do(func() {
		state := l.state
		state.mu.Lock()
		if l.role == v6StreamDownlink {
			state.downClosed = true
		} else if l.role == v6StreamUplink {
			state.upClosed = true
		}
		if state.downClosed && state.upClosed && !state.terminal {
			state.terminal = true
			state.cancel()
		}
		state.mu.Unlock()
	})
}

func (l *v6StreamLease) Abort() {
	if l == nil || l.state == nil {
		return
	}
	l.once.Do(func() {
		l.state.mu.Lock()
		if !l.state.terminal {
			l.state.terminal = true
			l.state.cancel()
		}
		l.state.mu.Unlock()
	})
}
