package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"go.uber.org/zap"
)

type v6PollSession interface {
	Info() V6SessionInfo
	Poll(context.Context, uint64, uint64, []byte) (V6PollEnvelope, error)
	PollRetry(context.Context, uint64, uint64, []byte) (V6PollEnvelope, error)
	CloseContext(context.Context) error
}

// newV6PollXHTTPConn connects the authenticated Poll record layer to the
// existing bounded byte-stream buffers. Negotiated Poll concurrency selects
// either the single-flight compatibility pump or the bounded concurrent
// scheduler; both preserve sequence-based delivery and exact-range retries.
func newV6PollXHTTPConn(ctx context.Context, session v6PollSession, local, remote net.Addr, lg *zap.Logger) *XHTTPConn {
	if ctx == nil {
		ctx = context.Background()
	}
	info := session.Info()
	vc := newMeekVirtualConn(info.SessionID, local, remote, lg)
	window := int(info.WindowSizeBytes)
	if window <= 0 {
		window = defaultWindowBytes
	}
	vc.writeBuf = newReliableBuffer(window)
	vc.setReceiveWindow(window)

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := session.CloseContext(closeCtx); err != nil && !errors.Is(err, errV6SessionClosed) {
				vc.setCloseErr(fmt.Errorf("tunnel: close v6 session: %w", err))
			}
		})
	}

	go func() {
		defer close(done)
		defer pumpCancel()
		defer vc.Close()
		defer closeSession()

		chunkSize := info.ChunkSizeBytes
		if chunkSize <= 0 || chunkSize > v6MaxPollPayload {
			chunkSize = v6MaxPollPayload
		}
		if pollConcurrency(info) > 1 {
			runV6ConcurrentPollPump(pumpCtx, vc, session, info, chunkSize, lg)
			return
		}
		var acked uint64
		var pendingSeq uint64
		var pending []byte
		var pendingBuf *[]byte
		defer func() {
			if pendingBuf != nil {
				safelyPutSendBuf(pendingBuf)
			}
		}()
		var retry bool
		var failures int

		for pumpCtx.Err() == nil && !vc.isClosed() {
			if pending == nil {
				pendingSeq = acked
				payload, seq, buf := vc.writeBuf.GetSlice(acked, acked, chunkSize)
				if len(payload) > 0 {
					pendingSeq = seq
					pending = payload
					pendingBuf = buf
					if pendingBuf == nil {
						pending = append([]byte(nil), payload...)
					}
				} else if buf != nil {
					safelyPutSendBuf(buf)
				}
			}

			if vc.closePending() && pending == nil && vc.writeBuf.Len() == 0 {
				return
			}

			peerAck := vc.upConsumed.Load()
			requestCtx, cancelRequest := context.WithTimeout(pumpCtx, pollRequestTimeout(info.LongPollTimeout))
			var result V6PollEnvelope
			var err error
			if len(pending) == 0 {
				// A local Close may interrupt an idle long poll, but never
				// cancels a data-bearing request whose body may be in flight.
				idleCtx, cancelIdle := context.WithCancel(requestCtx)
				go func() {
					select {
					case <-vc.closedSignal():
						cancelIdle()
					case <-vc.writeBuf.changed:
						// A new local write must interrupt an empty long poll so
						// it can be sent immediately in a data-bearing request.
						cancelIdle()
					case <-idleCtx.Done():
					}
				}()
				if retry {
					result, err = session.PollRetry(idleCtx, pendingSeq, peerAck, nil)
				} else {
					result, err = session.Poll(idleCtx, pendingSeq, peerAck, nil)
				}
				cancelIdle()
			} else if retry {
				result, err = session.PollRetry(requestCtx, pendingSeq, peerAck, pending)
			} else {
				result, err = session.Poll(requestCtx, pendingSeq, peerAck, pending)
			}
			cancelRequest()

			if err != nil {
				if pumpCtx.Err() != nil {
					return
				}
				if vc.closePending() && len(pending) == 0 {
					continue
				}
				if len(pending) == 0 && vc.writeBuf.Len() > 0 {
					// The server may have advanced downDispatchSeq before the
					// canceled response reached us. Rewind on the next Poll.
					retry = true
					failures = 0
					continue
				}
				retry = true
				failures++
				if !sleepCtx(pumpCtx, pollRestartBackoff(failures)) {
					return
				}
				continue
			}

			failures = 0
			retry = false
			if result.Ack < acked || !vc.writeBuf.validAck(result.Ack) {
				vc.setCloseErr(errors.New("tunnel: invalid v6 uplink acknowledgement"))
				return
			}
			vc.writeBuf.acknowledge(result.Ack)
			acked = result.Ack
			pending = nil
			if pendingBuf != nil {
				safelyPutSendBuf(pendingBuf)
				pendingBuf = nil
			}

			if len(result.Payload) > 0 {
				if _, err := vc.PutReadDataContext(pumpCtx, result.Seq, result.Payload); err != nil {
					if pumpCtx.Err() != nil || vc.isClosed() {
						return
					}
					vc.setCloseErr(fmt.Errorf("tunnel: accept v6 downlink: %w", err))
					return
				}
			}

			if result.Closed {
				return
			}
			vc.updateActive()
		}
	}()

	closer := func() error {
		vc.requestClose()
		select {
		case <-done:
		case <-time.After(pollCloseFlushTimeout(info.LongPollTimeout)):
			pumpCancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
		vc.Close()
		return vc.getCloseErr()
	}
	return newRawXHTTPConn(vc, vc, closer, local, remote, vc)
}

// DialV6XHTTP opens a v6-only Noise/AEAD tunnel. Unlike DialXHTTP's legacy
// compatibility path, this function never probes or falls back to HMAC,
// plaintext Poll, or legacy Stream framing. cfg.Password must be a canonical
// encoding of exactly 32 random PSK bytes.
func DialV6XHTTP(ctx context.Context, serverURL *url.URL, cfg *DialConfig, targetAddr, network string) (net.Conn, error) {
	if ctx == nil || serverURL == nil || cfg == nil {
		return nil, fmt.Errorf("tunnel: v6 dial requires context, server URL and config")
	}
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("tunnel: unsupported v6 network %q", network)
	}
	if err := ValidateChunkSizeKB(cfg.ChunkSizeKB); err != nil {
		return nil, err
	}
	if _, err := windowBytes(cfg.WindowSizeMB); err != nil {
		return nil, err
	}
	if _, err := decodePSK(cfg.Password); err != nil {
		return nil, err
	}
	offer, err := v6ClientSessionOffer(cfg)
	if err != nil {
		return nil, err
	}

	isTLS, hostPort, _ := serverEndpoint(serverURL, cfg.Path)
	nextProtos := buildNextProtos(cfg.ALPN)
	protocol, err := detectProtocol(ctx, cfg, nextProtos, isTLS, hostPort)
	if err != nil {
		return nil, err
	}
	rt, ownTransport := selectTransport(protocol, cfg, nextProtos, isTLS, hostPort)
	if rt == nil {
		return nil, fmt.Errorf("tunnel: could not create HTTP transport for v6 dial")
	}
	origin := serverURL.Scheme + "://" + serverURL.Host
	httpClient := &http.Client{Transport: rt, Timeout: clientRequestTimeout}
	layer, negotiated, sessionID, err := performV6NoiseHandshakeHTTPWithHost(
		ctx, httpClient, origin, cfg.Path, cfg.Password, targetAddr, network, offer, cfg.Host,
	)
	if err != nil {
		if ownTransport {
			if rt3, ok := rt.(*http3.Transport); ok {
				rt3.Close()
			}
		}
		return nil, err
	}
	var releaseTransport func()
	if ownTransport {
		if rt3, ok := rt.(*http3.Transport); ok {
			releaseTransport = func() { _ = rt3.Close() }
		}
	}
	session := newV6ClientSession(layer, negotiated, sessionID, targetAddr, network, httpClient, origin, cfg.Path, cfg.Host, releaseTransport)
	psk, err := decodePSK(cfg.Password)
	if err != nil {
		session.CloseLocal()
		return nil, err
	}
	session.routeKey = deriveV6RouteKey(psk)
	local := net.Addr(stringAddr("tunnel-local"))
	remote := net.Addr(stringAddr(hostPort))
	if negotiated.Mode == "stream" {
		conn, err := newV6StreamXHTTPConn(ctx, session, local, remote, cfg.lg())
		if err != nil {
			session.CloseLocal()
			return nil, err
		}
		return conn, nil
	}
	return newV6PollXHTTPConn(ctx, session, local, remote, cfg.lg()), nil
}
