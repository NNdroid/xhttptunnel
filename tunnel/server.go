package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const (
	// longPollTimeout is how long a poll request parks on the server waiting
	// for downlink data. It has to stay well below CDN/nginx idle timeouts
	// (Cloudflare 524 fires at 100s, nginx proxy_read_timeout defaults to 60s)
	// while being long enough to amortise request overhead. The client's
	// close-flush grace is derived from this value.
	longPollTimeout = 5 * time.Second
	// serverDrainTimeout bounds how long a closing session waits for an
	// in-flight poll to pick up its final bytes (the close frame) before it is
	// removed from the registry and freed.
	serverDrainTimeout = 2 * time.Second
	// cleanerInterval is how often the session reaper sweeps the registry.
	cleanerInterval = 1 * time.Minute
	// sessionIdleTimeout is how long a session may go without a single poll
	// before the reaper drops it. It has to exceed the client's poll cadence
	// by a wide margin so a merely quiet tunnel is never mistaken for a dead
	// one.
	sessionIdleTimeout = 120 * time.Second

	// h2UploadBufferPerStream/PerConnection raise the HTTP/2 receive windows
	// the library would otherwise default to 1 MB each. A poll session keeps
	// up to max_poll_workers request bodies in flight on one connection, so
	// the connection-level window is what bounds the uplink's
	// bandwidth-delay product; 4 MB clears the largest permitted chunk
	// (900 KB) with headroom at both the stream and the connection level.
	// net/http's HTTP2Config validates the windows to <4 MiB, so the value
	// sits just under; the h2c path (x/net/http2.Server) accepts the same
	// numbers through its MaxUploadBuffer* fields.
	h2UploadBufferPerStream     = 4<<20 - 1
	h2UploadBufferPerConnection = 4<<20 - 1
)

// QUIC/HTTP3 flow-control windows. quic-go's defaults start the receive
// windows small and grow them by auto-tuning, which spends the first seconds
// of every high-bandwidth transfer below the path's capacity; these start at
// the scale the tunnel's own reliable-buffer window already assumes. Both
// ends set them: the client transport on dials and the server on its HTTP/3
// socket.
const (
	quicInitialStreamReceiveWindow     = 4 << 20
	quicMaxStreamReceiveWindow         = 16 << 20
	quicInitialConnectionReceiveWindow = 8 << 20
	quicMaxConnectionReceiveWindow     = 32 << 20
)

type XHTTPListener struct {
	// RequestCount is an atomic.Uint64 rather than a plain uint64 so it carries
	// the compiler's align64 marker: it is 8-byte aligned wherever it sits in
	// this struct, so the atomic increment cannot trap on a 32-bit target
	// (386/arm) and no field-ordering invariant is needed to keep it that way.
	RequestCount atomic.Uint64

	connCh        chan *XHTTPConn
	ln            net.Listener
	uln           net.PacketConn
	srvTCP        bool
	srvUDP        bool
	expectedToken string
	// chOnly marks a listener that exists only for its session channel (the
	// mounted Server.Handler mode). Closing it closes the channel so an
	// external drain loop can exit; there are no sockets to release.
	chOnly bool

	socketsOnce sync.Once
	socketsErr  error
	closeOnce   sync.Once
	stop        context.CancelFunc
	done        chan struct{}
}

func (l *XHTTPListener) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case conn, ok := <-l.connCh:
		if !ok {
			return nil, fmt.Errorf("closed")
		}
		return conn, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *XHTTPListener) closeSockets() error {
	l.socketsOnce.Do(func() {
		if l.ln != nil {
			l.socketsErr = l.ln.Close()
		}
		if l.uln != nil {
			if e := l.uln.Close(); l.socketsErr == nil {
				l.socketsErr = e
			}
		}
	})
	return l.socketsErr
}

func (l *XHTTPListener) Close() error {
	// A udp://-only listener never touches l.ln; guard both handles so
	// shutdown does not panic and always tears down what is open. A chOnly
	// listener closes its session channel to release the drain loop.
	l.closeOnce.Do(func() {
		if l.chOnly {
			select {
			case <-l.connCh:
			default:
				close(l.connCh)
			}
			return
		}
		l.socketsErr = l.closeSockets()
		if l.stop != nil {
			l.stop()
		}
	})
	if l.done != nil {
		<-l.done
	}
	return l.socketsErr
}

func (l *XHTTPListener) Addr() net.Addr {
	if l.ln != nil {
		return l.ln.Addr()
	}
	if l.uln != nil {
		return l.uln.LocalAddr()
	}
	return nil
}

type ActiveTracker struct {
	wg sync.WaitGroup
	// n must be atomic.Int64, not int64: on 32-bit targets a plain int64
	// reached via atomic.AddInt64/LoadInt64 traps with "unaligned 64-bit
	// atomic operation". atomic.Int64 is always 8-byte aligned.
	n     atomic.Int64
	quiet chan struct{}
}

func NewActiveTracker() *ActiveTracker {
	return &ActiveTracker{quiet: make(chan struct{})}
}

func (t *ActiveTracker) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.n.Add(1)
		t.wg.Add(1)
		defer func() {
			t.wg.Done()
			if t.n.Add(-1) == 0 {
				select {
				case <-t.quiet:
				default:
					close(t.quiet)
				}
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (t *ActiveTracker) Wait(ctx context.Context) error {
	if t.n.Load() == 0 {
		return nil
	}
	select {
	case <-t.quiet:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *ActiveTracker) Active() int64 { return t.n.Load() }

func nginxError(w http.ResponseWriter, code int) {
	statusText := http.StatusText(code)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", "nginx")
	w.WriteHeader(code)
	fmt.Fprintf(w, "<html>\n<head><title>%d %s</title></head>\n", code, statusText)
	fmt.Fprintln(w, "<body>")
	fmt.Fprintf(w, "<center><h1>%d %s</h1></center>\n", code, statusText)
	fmt.Fprintln(w, "<hr><center>nginx</center>")
	fmt.Fprintln(w, "</body>")
	fmt.Fprintln(w, "</html>")
}

func panicRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				logger.Error("💀 [HTTP] Handler recovered from panic", zap.Any("panic", err), zap.Stack("stack"))
				nginxError(w, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

const (
	NetTCP  = "tcp"
	NetUDP  = "udp"
	NetBoth = "tcp+udp"
)

func ParseListenAddr(listenAddr string) (string, string) {
	schemes := map[string]string{
		"tcp://":     NetTCP,
		"udp://":     NetUDP,
		"tcp+udp://": NetBoth,
	}

	for scheme, netType := range schemes {
		if strings.HasPrefix(listenAddr, scheme) {
			return strings.TrimPrefix(listenAddr, scheme), netType
		}
	}

	return listenAddr, NetBoth
}

// tunnelRequestHeaders is every protocol header that rides a request. The
// fallback proxy forwards camouflage traffic to an external site, so none of
// them may leave the origin.
var tunnelRequestHeaders = func() []string {
	scrub := make(map[string]bool, len(responseOnlyHeaders))
	for _, h := range responseOnlyHeaders {
		scrub[h] = true
	}
	var out []string
	for _, h := range protocolHeaders {
		if !scrub[h] {
			out = append(out, h)
		}
	}
	out = append(out, "X-Auth-Token")
	return out
}()

// scrubTunnelRequest strips protocol state before a request leaves the origin
// through the fallback proxy. The body is emptied as well: it carries opaque
// tunnel traffic, which a disguise site has no business parsing.
func scrubTunnelRequest(req *http.Request, _ string) {
	for _, h := range tunnelRequestHeaders {
		req.Header.Del(h)
	}
	req.Header.Del("X-V6-Poll-Debug-ID")
	if req.URL.Query().Get(saltParam) != "" {
		q := req.URL.Query()
		q.Del(saltParam)
		req.URL.RawQuery = q.Encode()
	}
	if req.Body != nil && req.Body != http.NoBody {
		_ = req.Body.Close()
	}
	req.Body = http.NoBody
	req.ContentLength = 0
	req.GetBody = nil
}

// buildSessionHandler assembles the v6 Split-HTTP session handler: the mux that
// routes v6 handshake/confirm/poll/stream/close endpoints, plus fallback
// camouflage and panic/active middleware.
func buildSessionHandler(xl *XHTTPListener, st *serverState, path, token, fallbackURL string) http.Handler {
	logger := st.lg()
	var fallbackProxy *httputil.ReverseProxy
	if fallbackURL != "" {
		if u, err := url.Parse(fallbackURL); err == nil {
			fallbackProxy = httputil.NewSingleHostReverseProxy(u)
			originalDirector := fallbackProxy.Director
			fallbackProxy.Director = func(req *http.Request) {
				originalDirector(req)
				req.Host = u.Host
				scrubTunnelRequest(req, token)
			}
			logger.Info("🛡️ fallback camouflage site enabled", zap.String("target", fallbackURL))
		} else {
			logger.Warn("❌ failed to parse fallback URL", zap.Error(err))
		}
	}

	mux := http.NewServeMux()
	if healthPath := st.healthPath; healthPath != "" {
		mux.HandleFunc(healthPath, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				nginxError(w, http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(st.snapshot())
		})
	}
	v6HandshakePath := v6HandshakeEndpointPath(path)
	v6ConfirmPath := v6ConfirmEndpointPath(path)
	v6ClosePath := v6CloseEndpointPath(path)
	v6PollPath := v6PollEndpointPath(path)
	v6StreamPath := v6StreamEndpointPath(path)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == v6StreamPath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			st.handleV6StreamHTTP(w, r, v6StreamPath, token, xl)
			return
		}
		if r.URL.Path == v6PollPath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			st.handleV6PollHTTP(w, r, v6PollPath, token, xl)
			return
		}
		clientIP := st.getClientIP(r)
		if r.URL.Path == v6ClosePath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			st.handleV6CloseHTTP(w, r, v6ClosePath, token)
			return
		}
		if r.URL.Path == v6ConfirmPath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			st.handleV6ConfirmHTTP(w, r, v6ConfirmPath, token)
			return
		}
		if r.URL.Path == v6HandshakePath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			st.handleV6HandshakeHTTP(w, r, v6HandshakePath, token)
			return
		}
		if ce := logger.Check(zap.DebugLevel, "🛡️ [HTTP] non-v6 request, serving fallback camouflage"); ce != nil {
			ce.Write(
				zap.String("path", r.URL.Path),
				zap.String("want", path),
				zap.String("remote", clientIP),
			)
		}
		if fallbackProxy != nil {
			fallbackProxy.ServeHTTP(w, r)
			return
		}
		nginxError(w, http.StatusNotFound)
	})

	tracker := NewActiveTracker()
	return panicRecoveryMiddleware(tracker.Middleware(mux))
}

// ListenXHTTP starts the low-level Split-HTTP server listener. It keeps the
// historical process-global session registry and policy state; embedding
// processes that want instance isolation should use [Server] instead. The
// returned listener must be driven by an accept loop (see [Server]) that
// bridges accepted XHTTPConn sessions to their targets.
func ListenXHTTP(ctx context.Context, listenAddr, path, token, certFile, keyFile, fallbackURL string) (*XHTTPListener, error) {
	return listenXHTTP(ctx, listenAddr, path, token, certFile, keyFile, fallbackURL, defaultServerState)
}

func listenXHTTP(ctx context.Context, listenAddr, path, token, certFile, keyFile, fallbackURL string, st *serverState) (*XHTTPListener, error) {
	logger := st.lg()
	if token == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
	}
	if _, err := decodePSKSet(token); err != nil {
		return nil, err
	}
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("TLS requires both cert and key files")
	}
	tlsEnabled := certFile != ""

	xl := &XHTTPListener{connCh: make(chan *XHTTPConn, 256), expectedToken: token}
	rListenAddr, rNetwork := ParseListenAddr(listenAddr)
	// HTTP/3 always uses QUIC over TLS. A cleartext origin behind a
	// TLS-terminating CDN must only bind TCP; keeping a UDP socket open there
	// wastes a port and falsely suggests that H3 is available.
	if !tlsEnabled {
		if rNetwork == NetUDP {
			return nil, fmt.Errorf("udp listener requires TLS because HTTP/3 requires TLS")
		}
		rNetwork = NetTCP
	}

	// Windows and some managed environments reserve portions of the TCP
	// ephemeral range for UDP. For a dynamic HTTP/3 listener, selecting TCP
	// first and then trying to claim the same UDP port can therefore fail
	// repeatedly even though usable UDP ports are available. Select UDP's
	// ephemeral port first, then claim the matching TCP port.
	const maxEphemeralPortRetries = 256
	ephemeralPair := false
	if rNetwork == NetBoth {
		_, port, splitErr := net.SplitHostPort(rListenAddr)
		ephemeralPair = splitErr == nil && port == "0"
	}
	listenTCP := func(addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		// Wrapping the listener covers every TCP path that shares xl.ln —
		// ServeTLS and the h2c Serve both accept from it — and it happens
		// before the TLS handshake begins. Wrapping xl.uln would be wrong:
		// brutal caps TCP sockets, not the QUIC path.
		if apply := st.newBrutalServerApplier(); apply != nil {
			ln = newBrutalListener(ln, apply)
		}
		return ln, nil
	}
	if rNetwork == NetTCP || (rNetwork == NetBoth && !ephemeralPair) {
		ln, err := listenTCP(rListenAddr)
		if err != nil {
			return nil, err
		}
		xl.ln = ln
		xl.srvTCP = true
	}
	if rNetwork == NetUDP || rNetwork == NetBoth {
		var (
			udpLn net.PacketConn
			err   error
		)
		if ephemeralPair {
			// Bind UDP first so the OS chooses a port from its usable UDP
			// ephemeral range. Then bind TCP to exactly that port. If TCP
			// cannot claim it, release UDP and retry with another UDP port.
			for attempt := 0; attempt < maxEphemeralPortRetries; attempt++ {
				udpLn, err = net.ListenPacket("udp", rListenAddr)
				if err != nil {
					break
				}
				ln, tcpErr := listenTCP(udpLn.LocalAddr().String())
				if tcpErr == nil {
					xl.ln, xl.uln = ln, udpLn
					xl.srvTCP, xl.srvUDP = true, true
					break
				}
				_ = udpLn.Close()
				udpLn = nil
				err = tcpErr
			}
			if xl.ln == nil || xl.uln == nil {
				return nil, fmt.Errorf("bind matching TCP/UDP ephemeral port after %d attempts: %w", maxEphemeralPortRetries, err)
			}
		} else {
			udpListenAddr := rListenAddr
			if xl.ln != nil {
				udpListenAddr = xl.ln.Addr().String()
			}
			udpLn, err = net.ListenPacket("udp", udpListenAddr)
			if err != nil {
				if xl.ln != nil {
					_ = xl.ln.Close()
				}
				return nil, err
			}
			xl.uln = udpLn
			xl.srvUDP = true
		}
	}

	// The session registry lives in the state; the reaper itself is started
	// at the end of this function, once every setup step that can fail has
	// succeeded, so a failed Listen call never leaks a reaper goroutine.

	handler := buildSessionHandler(xl, st, path, token, fallbackURL)

	server := &http.Server{
		IdleTimeout:       1 * time.Hour,
		ReadHeaderTimeout: 10 * time.Second,
		// ReadTimeout covers reading the request body, which is bounded by the
		// chunk size; WriteTimeout must comfortably exceed the long poll below
		// so parked requests are not cut off mid-flight.
		ReadTimeout:  120 * time.Second,
		WriteTimeout: 120 * time.Second,
		// HTTP/2 receive windows. ServeTLS uses this config for the automatic
		// h2 upgrade; the library's defaults (1 MB per stream and per
		// connection) would throttle a poll session's concurrent request
		// bodies — up to max_poll_workers × chunk_size_kb in flight on one
		// connection. The h2c path below carries the same settings through
		// x/net/http2's own config type.
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          2048,
			MaxReceiveBufferPerStream:     h2UploadBufferPerStream,
			MaxReceiveBufferPerConnection: h2UploadBufferPerConnection,
		},
	}

	var (
		connsMu sync.Mutex
		conns   = make(map[net.Conn]struct{})
	)
	server.ConnState = func(c net.Conn, state http.ConnState) {
		connsMu.Lock()
		defer connsMu.Unlock()
		switch state {
		case http.StateNew:
			conns[c] = struct{}{}
		case http.StateClosed, http.StateHijacked:
			delete(conns, c)
		}
		if state == http.StateClosed || state == http.StateHijacked {
			// Release the brutal group's memory of this connection, if it
			// was still the remembered member: a closed conn can no
			// longer receive a pushed rate and only pins memory where it
			// is kept. Without this the per-group table grows with every
			// distinct client address the server ever saw.
			st.forgetBrutalConn(c)
		}
	}

	serverCtx, serverCancel := context.WithCancel(ctx)
	xl.stop = serverCancel
	xl.done = make(chan struct{})

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-serverCtx.Done()
		logger.Info("🛑 shutdown signal received, gracefully closing HTTP server...")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Warn("⚠️ graceful shutdown timed out or errored, force-closing remaining TCP connections...", zap.Error(err))
			connsMu.Lock()
			for c := range conns {
				c.Close()
			}
			connsMu.Unlock()
		} else {
			logger.Info("✅ HTTP server exited gracefully")
		}
	}()

	if tlsEnabled {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			serverCancel()
			_ = xl.closeSockets()
			wg.Wait()
			close(xl.done)
			return nil, fmt.Errorf("load TLS certificate %s: %w", certFile, err)
		}

		var tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		}
		server.TLSConfig = tlsConfig
		var h3Server *http3.Server
		if xl.srvUDP {
			h3Server = &http3.Server{
				Addr:      xl.uln.LocalAddr().String(),
				Handler:   handler,
				TLSConfig: tlsConfig.Clone(),
				// Flow-control windows: quic-go's defaults start small and
				// auto-tune upward, which costs real throughput at the start
				// of every high-bandwidth transfer. The client sets the same
				// scale on its transport.
				QUICConfig: &quic.Config{
					MaxIncomingStreams:             2048,
					MaxIdleTimeout:                 45 * time.Second,
					KeepAlivePeriod:                15 * time.Second,
					InitialStreamReceiveWindow:     quicInitialStreamReceiveWindow,
					MaxStreamReceiveWindow:         quicMaxStreamReceiveWindow,
					InitialConnectionReceiveWindow: quicInitialConnectionReceiveWindow,
					MaxConnectionReceiveWindow:     quicMaxConnectionReceiveWindow,
				},
			}
		}

		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// A tcp:// TLS listener intentionally opts out of H3. Do not emit
			// Alt-Svc unless we really own a QUIC socket.
			if h3Server != nil {
				_ = h3Server.SetQUICHeaders(w.Header())
			}
			handler.ServeHTTP(w, r)
		})

		if xl.srvTCP {
			wg.Add(1)
			go func() {
				defer wg.Done()
				logger.Info("🔐 [Server] starting TCP(TLS) HTTP server", zap.String("addr", listenAddr))
				// Own error variable: the HTTP/3 goroutine below runs
				// concurrently and a shared one would be a data race.
				if err := server.ServeTLS(xl.ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
					logger.Warn("⚠️ TLS server exited", zap.Error(err))
				}
			}()
		}

		if h3Server != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				logger.Info("🔐 [Server] attempting to start HTTP/3 (QUIC) server", zap.String("addr", listenAddr))
				if err := h3Server.Serve(xl.uln); err != nil && !errors.Is(err, http.ErrServerClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
					logger.Warn("⚠️ HTTP/3 server exited", zap.Error(err))
				}
			}()

			wg.Add(1)
			go func() {
				defer wg.Done()
				<-serverCtx.Done()
				h3Server.Close()
			}()
		}

	} else {
		server.Handler = h2c.NewHandler(handler, &http2.Server{
			IdleTimeout:          1 * time.Hour,
			MaxConcurrentStreams: 2048,
			// Same receive windows as the TLS path above: a poll session's
			// concurrent request bodies share the connection-level window.
			MaxUploadBufferPerStream:     h2UploadBufferPerStream,
			MaxUploadBufferPerConnection: h2UploadBufferPerConnection,
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("🚀 [Server] Starting cleartext HTTP (h2c) server", zap.String("addr", listenAddr))
			if err := server.Serve(xl.ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
				logger.Warn("⚠️ H2C server exited", zap.Error(err))
			}
		}()
	}

	// Every setup step that can fail has succeeded; start the idle-session
	// reaper now so a failed Listen call never leaks its goroutine. The
	// reaper is idempotent per state: repeated ListenXHTTP calls (tests,
	// restarts) never start a second reaper for the same registry.
	st.startSessionCleaner()

	// Publish completion only after every wg.Add above has finished, so
	// callers of xl.Close() wait for server.Shutdown, Serve/ServeTLS, and
	// HTTP/3 goroutines to exit cleanly.
	go func() {
		wg.Wait()
		close(xl.done)
	}()

	return xl, nil
}

// ServerConfig configures a [Server]. The zero value is not directly useful:
// Listen defaults to ":8443" only through the CLI; embedders must set at
// least Listen and a PSK — NewServer rejects an empty PSK rather than
// running an unauthenticated open mode, and there is no way to opt into one.
type ServerConfig struct {
	// MaxWindowSizeMB is the server-side per-session reliable send-window
	// ceiling in MiB. 0 selects the 8 MiB default; valid explicit sizes are 1-64.
	MaxWindowSizeMB int
	// WindowSizeMB is deprecated; it remains an alias for MaxWindowSizeMB.
	// Do not set both fields.
	WindowSizeMB int
	// MaxChunkSizeKB is the server-side maximum payload in one Poll request.
	// 0 uses the process default (normally 256 KB); valid explicit sizes are 16-900.
	MaxChunkSizeKB int
	// BufferBudgetMB caps reserved active tunnel buffer capacity per server.
	// 0 preserves admission by MaxSessions alone. Excludes HTTP/TLS/QUIC,
	// goroutine stacks and buffers retained by callers after session close.
	BufferBudgetMB int
	// Listen is the bind address with an optional scheme prefix: "tcp://:8443",
	// "udp://:8443" or "tcp+udp://:8443" (default when no scheme is given).
	// A udp:// socket serves HTTP/3 and therefore requires TLS (see CertFile).
	Listen string
	// Path is the Split-HTTP endpoint path requests must hit.
	Path string
	// PSK is the pre-shared key. A current client never sends it: it sends a
	// fresh nonce plus its HMAC over a message that binds the nonce, the
	// session id, the network, the target and, from protocol generation 3,
	// the request metadata and a digest of the body. A
	// legacy client presents the key itself as "Proxy-Authorization: Bearer
	// <token>" or "X-Auth-Token"; that path is still accepted so a fleet can
	// be upgraded in place (servers first, clients after), and it is closed to
	// any client that advertises protocol version 2. Comma-separated values
	// accept multiple keys. The v6 route-capsule path additionally requires
	// one to eight unique canonical 32-byte keys with no whitespace; legacy
	// authentication retains its historical token parsing during migration.
	// Required: NewServer rejects an empty value — there is no open mode.
	PSK string
	// CertFile/KeyFile enable TLS when both are set. Leave both empty for a
	// cleartext origin (typically behind a TLS-terminating CDN).
	CertFile string
	KeyFile  string
	// SelfSign generates a fresh self-signed certificate at startup instead
	// of loading CertFile/KeyFile. Handy for quick deployments and tests;
	// the certificate changes on every start, so clients must not pin its
	// fingerprint across restarts.
	SelfSign   bool
	SelfSignCN string
	// Fallback proxies any unauthorized request — a path that misses Path, a
	// request with no session salt, or one that fails authentication — to this
	// URL, camouflaging the endpoint as an ordinary website. Empty returns an
	// nginx-style 404/400 instead. A properly authenticated tunnel client is
	// never sent here.
	Fallback string
	// DefaultTarget is where sessions are bridged when the client does not
	// request a specific target, in "tcp://host:port" form. Only used when
	// Handler is nil.
	DefaultTarget string
	// AllowedTargets restricts which targets clients may request. Each entry
	// may carry a "tcp://" or "udp://" prefix and one of three address forms:
	// "host:port" (exact), ":port" (any host on that port) or "host:" (any
	// port on that host); "*" means any. A scheme restricts the protocol the
	// client asked for, so "tcp://192.168.1.10:" admits only TCP; an entry
	// without a scheme admits either protocol. Empty allows everything.
	// Enforcement happens when a session is created, so it applies to custom
	// Handlers too — the built-in bridge and a Handler both only ever see
	// allowlisted targets.
	AllowedTargets []string
	// TrustProxyHeaders makes client-address logging honour
	// CF-Connecting-IP / X-Forwarded-For / X-Real-IP. Those headers are
	// spoofable: enable only behind a trusted proxy that strips them.
	TrustProxyHeaders bool
	// MaxSessions caps concurrent tunnel sessions. 0 selects the default
	// (2000).
	MaxSessions int
	// LongPollTimeout sets how long an empty poll request parks on the server
	// waiting for downlink data. It must stay below the CDN/nginx idle timeout
	// (Cloudflare 524 fires at 100s, nginx proxy_read_timeout defaults to 60s)
	// while being long enough to amortise request overhead. 0 (default) uses
	// the package default of 5s. The client's close-flush grace is derived
	// from the default constant, so values above 5s may cause Close() to
	// return before the server releases the parked poll.
	LongPollTimeout time.Duration
	// MaxSessionsPerIP caps concurrent sessions from a single client address,
	// bounding one PSK holder's blast radius against the shared registry. 0
	// (default) disables the per-IP limit; the global MaxSessions still applies.
	// Behind an untrusted front (no TrustProxyHeaders) this keys off the TCP
	// peer address; enable TrustProxyHeaders only behind a CDN that strips the
	// forwarding headers, or the limit is trivially bypassed by spoofing them.
	MaxSessionsPerIP int
	// MinProtoVersion rejects requests advertising an X-Ver below this
	// value with HTTP 426, letting an operator force a fleet off an old wire
	// generation. 0 (default) accepts every client, including legacy ones that
	// send no header.
	MinProtoVersion int
	// MaxUploadsPerSession is the legacy Poll handler concurrency limit.
	// It does not control v6 Poll scheduling. 0 selects the legacy default (8).
	MaxUploadsPerSession int
	// MaxPollRequestsPerSession is the v6 server-side per-session ceiling.
	// 0 allows the protocol maximum (32); the client's requested value is
	// negotiated against this ceiling during the authenticated Noise handshake.
	MaxPollRequestsPerSession int
	// MaxConcurrentPollRequests is a deprecated compatibility alias for
	// MaxPollRequestsPerSession. Do not set both fields.
	MaxConcurrentPollRequests int
	// Padding sets the frame padding rule for traffic this process emits, in
	// the syntax documented on SetPadding ("400-600", "23:120-200,400:400-600",
	// "off"). Empty leaves the process policy alone, and restating the rule in
	// force is a no-op. Padding is process-wide egress policy rather than a
	// per-server setting: a rule that differs from one already in force — set
	// by another server or client, or by SetPadding — fails here instead of
	// silently reshaping that instance's traffic. Invalid rules are rejected by
	// NewServer.
	Padding string
	// CORSOrigin is what tunnel responses answer Access-Control-Allow-Origin
	// with. Empty (default) answers "*", which keeps the behaviour of every
	// earlier build and is what a browser-based client behind a CDN needs.
	//
	// Narrow it to a single origin — "https://cdn.example.com" — when the
	// endpoint is reachable from pages you do not control. A wildcard origin
	// answers a cross-origin fetch from anywhere at all, and the tunnel's
	// counters are readable in that response without the PSK: see
	// Access-Control-Expose-Headers. Narrowing costs the embeds that rely on
	// the wildcard, so it is opt-in rather than the default.
	CORSOrigin string
	// HealthPath, when non-empty (e.g. "/healthz"), serves an unauthenticated
	// JSON TunnelStats snapshot on GET at that path, independent of the tunnel
	// path. Intended for localhost or an operator-only listener.
	HealthPath string
	// Dump hex-dumps tunnelled traffic to stdout (debugging only).
	Dump bool
	// Brutal configures TCP Brutal on this server's accepted TCP connections.
	// Invalid combinations are rejected by NewServer. The HTTP/3 socket is
	// never affected: brutal caps TCP sockets, and QUIC is UDP.
	//
	// A static GroupID on a server would pool every client into one aggregate
	// ceiling, which is a global rate cap rather than a per-client one; set
	// GroupFromRemote instead to derive a group from the peer's address.
	Brutal BrutalConfig
	// Logger is the per-instance logger: every log line this server emits goes
	// here, independently of other servers in the process. Nil inherits the
	// package logger (see SetLogger). This no longer swaps the global logger.
	Logger *zap.Logger
	// EventHandler receives typed session events (SessionEstablished,
	// AuthRejected, TargetDenied, SessionLimitRejected, SessionClosed).
	// Handlers run on a dedicated goroutine with panic recovery and best-
	// effort delivery; they must not gate the tunnel's data path. Can also be
	// installed later via Server.SetEventHandler.
	EventHandler SessionEventHandler
	// Handler replaces the built-in target bridge: every accepted session is
	// passed to it on its own goroutine and the handler owns the connection,
	// including closing it. conn.TargetAddr()/conn.Network() report what the
	// client asked for. The AllowedTargets policy is enforced before the
	// handler sees a session. When Handler is nil, sessions are bridged to
	// the requested target (or DefaultTarget).
	Handler func(conn *XHTTPConn)
}

// Server is an embeddable xhttptunnel server: it terminates the Split-HTTP
// protocol and bridges accepted sessions to local services (or hands them to
// a custom Handler). Construct one with [NewServer] and run it with
// [Server.ListenAndServe].
type Server struct {
	// xl is published by ListenAndServe and read by Close/Addr, which may
	// run concurrently with it (the intended "serve in a goroutine, close
	// from main" pattern), so it is accessed atomically. It leads the struct
	// on purpose: on 32-bit targets atomic.Pointer carries no self-alignment,
	// and any int-sized addition to ServerConfig would otherwise shift it off
	// an 8-byte boundary and trap the atomic ops (see
	// TestAtomicFieldAlignment_32bit). Offset 0 can never drift.
	xl atomic.Pointer[XHTTPListener]

	cfg    ServerConfig
	state  *serverState
	defURL *url.URL

	// certDir is the temp directory backing a SelfSign certificate, if any.
	// Removed on Close so repeated NewServer/Close cycles do not litter the
	// filesystem.
	certDir string
	// bridges counts in-flight session bridges (built-in or custom handlers).
	// Shutdown waits on it to let sessions drain before force-closing.
	bridges sync.WaitGroup
	// mountOnce guards the one-time setup of mounted mode (Server.Handler):
	// the session reaper and the channel-only listener's drain loop.
	mountOnce sync.Once
	stopOnce  sync.Once
}

// NewServer validates cfg and prepares the server. It does not bind any
// socket; call [Server.ListenAndServe] to start serving. Self-signed
// certificate generation (ServerConfig.SelfSign) happens here.
func NewServer(cfg ServerConfig) (*Server, error) {
	windowSizeMB := cfg.MaxWindowSizeMB
	if cfg.WindowSizeMB != 0 {
		if windowSizeMB > 0 {
			return nil, fmt.Errorf("tunnel: set only MaxWindowSizeMB; WindowSizeMB is a deprecated alias")
		}
		windowSizeMB = cfg.WindowSizeMB
	}
	if err := ValidateBufferLimits(windowSizeMB, cfg.BufferBudgetMB); err != nil {
		return nil, err
	}
	if err := ValidateChunkSizeKB(cfg.MaxChunkSizeKB); err != nil {
		return nil, fmt.Errorf("tunnel: MaxChunkSizeKB: %w", err)
	}
	if cfg.LongPollTimeout < 0 || cfg.LongPollTimeout > 60*time.Second {
		return nil, fmt.Errorf("tunnel: LongPollTimeout must be between 0 and 60 seconds")
	}
	if cfg.PSK == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
	}
	if _, err := decodePSKSet(cfg.PSK); err != nil {
		return nil, err
	}
	window, _ := windowBytes(windowSizeMB)
	if cfg.Path == "" {
		cfg.Path = "/stream"
	}
	if cfg.HealthPath != "" && cfg.HealthPath == cfg.Path {
		// The health handler registers an exact-match pattern, which ServeMux
		// prefers over the "/" catch-all the tunnel endpoint is served by:
		// on the same path it would shadow the tunnel entirely (GET answers
		// JSON stats, POST gets 405) rather than just adding an endpoint.
		return nil, fmt.Errorf("tunnel: health_path %q must differ from the tunnel path %q: the health handler would shadow the tunnel endpoint", cfg.HealthPath, cfg.Path)
	}
	if err := cfg.Brutal.Validate("server"); err != nil {
		return nil, err
	}
	if err := installDeclaredPadding("server", cfg.Padding); err != nil {
		return nil, err
	}
	if err := ValidatePollWorkers(cfg.MaxUploadsPerSession); err != nil {
		return nil, err
	}
	legacyPollLimit := pollWorkerLimit(cfg.MaxUploadsPerSession)
	if cfg.MaxConcurrentPollRequests != 0 {
		if err := ValidateConcurrentPollRequests(cfg.MaxConcurrentPollRequests); err != nil {
			return nil, err
		}
	}
	if cfg.MaxPollRequestsPerSession > 0 && cfg.MaxConcurrentPollRequests > 0 {
		return nil, fmt.Errorf("tunnel: set only MaxPollRequestsPerSession; MaxConcurrentPollRequests is a deprecated alias")
	}
	v6PollLimit := cfg.MaxPollRequestsPerSession
	if v6PollLimit == 0 {
		v6PollLimit = cfg.MaxConcurrentPollRequests
	}
	if v6PollLimit == 0 {
		// Do not inherit the legacy 8-worker setting: the v6 server field is
		// an admission ceiling, while the client chooses its own target.
		v6PollLimit = maxPollWorkersLimit
	}
	if err := ValidateConcurrentPollRequests(v6PollLimit); err != nil {
		return nil, err
	}

	certFile, keyFile := cfg.CertFile, cfg.KeyFile
	var certDir string
	if cfg.SelfSign {
		dir, err := os.MkdirTemp("", "xhttptunnel-cert-")
		if err != nil {
			return nil, fmt.Errorf("create temp dir for self-signed certificate: %w", err)
		}
		certDir = dir
		certFile = filepath.Join(dir, "cert.pem")
		keyFile = filepath.Join(dir, "key.pem")
		cn := cfg.SelfSignCN
		if cn == "" {
			cn = "www.bing.com"
		}
		if err := GenerateSelfSignedCert(certFile, keyFile, cn); err != nil {
			os.RemoveAll(dir)
			return nil, fmt.Errorf("generate self-signed certificate: %w", err)
		}
	}

	state := newServerState(cfg.MaxSessions)
	state.windowSize = window
	state.maxChunkSizeBytes = currentMaxSendBufSize()
	if cfg.MaxChunkSizeKB > 0 {
		state.maxChunkSizeBytes = chunkSizeBytes(cfg.MaxChunkSizeKB)
	}
	if cfg.LongPollTimeout > 0 {
		state.longPollTimeout = cfg.LongPollTimeout
	} else {
		state.longPollTimeout = longPollTimeout
	}
	if cfg.BufferBudgetMB > 0 {
		state.bufferBudget = &bufferBudget{limit: int64(cfg.BufferBudgetMB) << 20}
	}
	state.customLog = cfg.Logger
	state.events = newSessionEventHub(cfg.EventHandler)
	state.setAllowedTargets(cfg.AllowedTargets)
	state.trustProxy.Store(cfg.TrustProxyHeaders)
	state.maxPerIP = cfg.MaxSessionsPerIP
	state.minProto = cfg.MinProtoVersion
	state.maxUploadsPerSession = legacyPollLimit
	state.maxV6PollRequestsPerSession = pollConcurrencyLimit(v6PollLimit)
	state.healthPath = cfg.HealthPath
	state.corsOrigin = cfg.CORSOrigin
	state.brutalCfg = cfg.Brutal
	if cfg.Brutal.Enabled {
		state.brutalWarns = newWarnGate()
		if !brutalAvailable() {
			// brutal's syscalls are Linux-only, so on any other platform the
			// listener is never even wrapped. Say so once rather than per
			// accepted connection.
			state.lg().Warn("⚠️ [TCP] TCP Brutal is configured but it is only available on Linux; the server runs without it")
		}
		if cfg.Brutal.GroupID != 0 && !cfg.Brutal.GroupFromRemote && cfg.Brutal.BWExchange {
			// A static group pools every client into one aggregate ceiling, so
			// one client's exchange updates the whole pool. Per-client
			// isolation needs group_from_remote.
			state.lg().Warn("⚠️ [TCP] a static brutal.group_id pools every client into one rate ceiling; the bandwidth exchange will update all of them. Use group_from_remote for per-client isolation")
		}
	}

	s := &Server{cfg: cfg, state: state, certDir: certDir}
	if cfg.DefaultTarget != "" {
		defURL, err := url.Parse(cfg.DefaultTarget)
		if err != nil {
			s.cleanupCertDir()
			return nil, fmt.Errorf("parse default target %q: %w", cfg.DefaultTarget, err)
		}
		s.defURL = defURL
	}
	// Keep the resolved cert paths for ListenAndServe (self-sign case).
	s.cfg.CertFile, s.cfg.KeyFile = certFile, keyFile
	return s, nil
}

// ListenAndServe binds the configured listener and serves until ctx is
// cancelled or the listener fails irrecoverably. Cancelling ctx stops the
// HTTP server and the accept loop; in-flight session bridges then drain on
// their own (idle sessions are reaped within ~2 minutes). Call [Server.Close]
// instead to force-close every session immediately.
func (s *Server) ListenAndServe(ctx context.Context) error {
	logger := s.state.lg()
	serveCtx, serveCancel := context.WithCancel(ctx)
	xl, err := listenXHTTP(serveCtx, s.cfg.Listen, s.cfg.Path, s.cfg.PSK, s.cfg.CertFile, s.cfg.KeyFile, s.cfg.Fallback, s.state)
	if err != nil {
		serveCancel()
		return err
	}
	s.xl.Store(xl)
	logger.Info("🚀 Server started successfully", zap.String("listen", s.cfg.Listen))
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		<-serveCtx.Done()
		logger.Info("🛑 Shutdown signal received, closing listener...")
		_ = xl.Close()
	}()
	defer func() {
		serveCancel()
		<-stopDone
	}()

	for {
		conn, err := xl.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				logger.Info("✅ Server stopped cleanly")
				return nil
			}

			// Accept only ever fails when the context is done — the connCh is
			// never closed — so retrying would spin the CPU logging at full
			// speed. Treat it as terminal.
			logger.Error("❌ Accept connection failed, stopping accept loop", zap.Error(err))
			return err
		}
		xc, ok := conn.(*XHTTPConn)
		if !ok {
			// The accept loop must never panic: today Accept only produces
			// *XHTTPConn, but a future transport type must fail loud
			// and skip, not crash the whole server.
			logger.Error("❌ Accepted unexpected connection type, skipping", zap.String("type", fmt.Sprintf("%T", conn)))
			continue
		}
		logger.Debug("📥 [Accept] Accepted underlying virtual connection",
			zap.String("client_addr", xc.RemoteAddr().String()),
			zap.String("local_addr", xc.LocalAddr().String()),
			zap.String("req_target", xc.TargetAddr()),
			zap.String("req_network", xc.Network()),
		)

		if s.cfg.Handler != nil {
			// The custom handler owns the session, including closing it.
			s.bridges.Add(1)
			go func() {
				defer s.bridges.Done()
				s.cfg.Handler(xc)
			}()
			continue
		}
		s.bridges.Add(1)
		go func() {
			defer s.bridges.Done()
			s.bridge(xc)
		}()
	}
}

// Close shuts the server down: the listener, the session reaper and every
// session still registered are torn down, and a SelfSign temp directory is
// removed. Safe to call more than once.
func (s *Server) Close() error {
	var err error
	s.stopOnce.Do(func() {
		// Stop sessions first so parked long-poll handlers exit immediately
		// rather than delaying server.Shutdown until its 5s timeout.
		s.state.stop()
		if xl := s.xl.Load(); xl != nil {
			err = xl.Close()
		}
		s.cleanupCertDir()
	})
	return err
}

// Shutdown stops the listener (new polls are rejected) and waits for
// in-flight session bridges to finish, up to ctx's deadline. On deadline
// expiry the remaining sessions are force-closed like Close, and ctx.Err()
// is returned.
func (s *Server) Shutdown(ctx context.Context) error {
	if xl := s.xl.Load(); xl != nil {
		_ = xl.closeSockets()
	}
	done := make(chan struct{})
	go func() {
		s.bridges.Wait()
		close(done)
	}()
	select {
	case <-done:
		s.Close()
		return nil
	case <-ctx.Done():
		s.Close()
		return ctx.Err()
	}
}

func (s *Server) cleanupCertDir() {
	if s.certDir != "" {
		_ = os.RemoveAll(s.certDir)
		s.certDir = ""
	}
}

// Addr reports the bound listener address, or nil before ListenAndServe.
func (s *Server) Addr() net.Addr {
	if xl := s.xl.Load(); xl != nil {
		return xl.Addr()
	}
	return nil
}

// Stats returns a monotonic snapshot of the server's activity: live session
// count, cumulative creates/rejects/kicks/reaps and request total. Safe to
// call concurrently; it takes only a read lock for the gauge.
func (s *Server) Stats() TunnelStats { return s.state.snapshot() }

// ActiveSessions reports the number of tunnel sessions currently registered
// on this server (created, not yet closed). Useful for health endpoints and
// capacity dashboards.
func (s *Server) ActiveSessions() int {
	s.state.sessionsMu.RLock()
	defer s.state.sessionsMu.RUnlock()
	return len(s.state.sessions)
}

// SetEventHandler installs (or replaces) the typed session event handler.
// Handlers run on a dedicated goroutine with panic recovery; delivery is
// best-effort. Call before ListenAndServe/Handler() to catch the first
// SessionEstablished. Replacing a handler closes the previous hub — each hub
// owns one dispatcher goroutine, and dropping the reference without closing
// it would strand that goroutine on its channel forever.
func (s *Server) SetEventHandler(h SessionEventHandler) {
	s.state.events.close()
	s.state.events = newSessionEventHub(h)
}

// SessionIDs lists the IDs of the sessions currently registered on this
// server.
func (s *Server) SessionIDs() []string { return s.state.SessionIDs() }

// Kick closes the named session and removes it from the registry, reporting
// whether it existed. In-flight polls for that session fail on their next
// round and the client re-establishes if still alive.
func (s *Server) Kick(id string) bool { return s.state.Kick(id) }

// KickAll closes and removes every session on this server, returning how many
// were kicked.
func (s *Server) KickAll() int { return s.state.KickAll() }

// Handler returns an http.Handler implementing the Split-HTTP endpoint so the
// tunnel can be mounted inside an existing HTTP server instead of occupying
// its own port. Sessions are created against this server's config (PSK,
// AllowedTargets, MaxSessions) and dispatched through ServerConfig.Handler or
// the built-in bridge exactly like the self-hosted mode.
//
// Mount it at cfg.Path on your own mux/router. TLS, HTTP/2 and HTTP/3 then
// come from the hosting server; Host-mode routing (CDN in front) keeps working
// as long as the path and Host reach your application unchanged. When using
// this mode, leave ListenAndServe uncalled — the two own the same server
// state. Close still tears the state down.
func (s *Server) Handler() http.Handler {
	s.mountOnce.Do(func() {
		s.state.startSessionCleaner()
		xl := &XHTTPListener{connCh: make(chan *XHTTPConn, 256), expectedToken: s.cfg.PSK, chOnly: true}
		s.xl.Store(xl)
		// Mirror the accept loop of ListenAndServe without owning a socket:
		// pump accepted sessions into the configured handler or the built-in
		// bridge. Exits when Close closes the channel-only listener.
		logger := s.state.lg()
		go func() {
			for {
				conn, err := xl.Accept(context.Background())
				if err != nil {
					return
				}
				xc, ok := conn.(*XHTTPConn)
				if !ok {
					logger.Error("❌ Accepted unexpected connection type, skipping", zap.String("type", fmt.Sprintf("%T", conn)))
					continue
				}
				if s.cfg.Handler != nil {
					s.bridges.Add(1)
					go func() {
						defer s.bridges.Done()
						s.cfg.Handler(xc)
					}()
					continue
				}
				s.bridges.Add(1)
				go func() {
					defer s.bridges.Done()
					s.bridge(xc)
				}()
			}
		}()
	})
	return buildSessionHandler(s.xl.Load(), s.state, s.cfg.Path, s.cfg.PSK, s.cfg.Fallback)
}

// bridge connects one accepted session to its target service. It is the
// built-in Handler: the client's X-Target/X-Network headers (or
// DefaultTarget) decide where to dial.
func (s *Server) bridge(xc *XHTTPConn) {
	logger := s.state.lg()
	defer xc.Close()

	connID := generateRandomHex(4)
	logger.Debug("🔌 New client request received", zap.String("id", connID), zap.String("remote", xc.RemoteAddr().String()))

	target, network := xc.TargetAddr(), xc.Network()
	if target == "" && s.defURL != nil {
		target = s.defURL.Host
	}
	if network == "" && s.defURL != nil {
		network = s.defURL.Scheme
	}
	target = stripTargetScheme(target)

	logger.Debug("🎯 Target routing resolved", zap.String("id", connID), zap.String("network", network), zap.String("target", target))

	if network == "tcp" {
		logger.Debug("⏳ Dialing target TCP service...", zap.String("id", connID), zap.String("target", target))
		rc, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			logger.Error("❌ Failed to connect to target TCP service", zap.String("id", connID), zap.String("target", target), zap.Error(err))
			return
		}
		// Enable TCP keepalive on the target connection so a half-open
		// peer (crashed box, severed cable, NAT table entry dropped)
		// is noticed in seconds instead of lingering until the idle
		// cleaner sweeps it. Keepalive probes ride in-band and cost
		// nothing until the peer is actually dead.
		if tcpConn, ok := rc.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(30 * time.Second)
		}
		var closeOnce sync.Once
		closeTarget := func() {
			closeOnce.Do(func() {
				_ = rc.Close()
			})
		}
		defer closeTarget()

		logger.Debug("✅ Target TCP service connected successfully", zap.String("id", connID), zap.String("target", target))

		var targetConn net.Conn = rc
		if s.cfg.Dump {
			targetConn = &DumpConn{Conn: rc, Prefix: "Server Target - " + connID}
		}

		go func() {
			defer closeTarget()
			// Pooled 64 KB copy buffers rather than io.Copy's 32 KB default:
			// fewer frame headers and ring locks per byte on the tunnel's
			// busiest path. onlyWriter hides the TCP conn's ReaderFrom, which
			// would silently ignore the caller's buffer.
			upBufPtr := relayBufPool.Get().(*[]byte)
			n, err := io.CopyBuffer(onlyWriter{targetConn}, xc, *upBufPtr)
			relayBufPool.Put(upBufPtr)
			if err != nil && err != io.EOF {
				logger.Debug("⚠️ TCP uplink (Client->Target) ended with error", zap.String("id", connID), zap.Int64("bytes", n), zap.Error(err))
			} else {
				logger.Debug("🛑 TCP uplink (Client->Target) finished normally", zap.String("id", connID), zap.Int64("bytes", n))
			}

			if c, ok := targetConn.(interface{ CloseWrite() error }); ok {
				c.CloseWrite()
			} else {
				targetConn.Close()
			}
		}()

		downBufPtr := relayBufPool.Get().(*[]byte)
		n, err := io.CopyBuffer(xc, targetConn, *downBufPtr)
		relayBufPool.Put(downBufPtr)
		if err != nil && err != io.EOF {
			logger.Debug("⚠️ TCP downlink (Target->Client) ended with error", zap.String("id", connID), zap.Int64("bytes", n), zap.Error(err))
		} else {
			logger.Debug("🛑 TCP downlink (Target->Client) finished normally", zap.String("id", connID), zap.Int64("bytes", n))
		}
		logger.Debug("💀 TCP session cleaned up", zap.String("id", connID))

	} else if network == "udp" {
		logger.Debug("⏳ Dialing target UDP service...", zap.String("id", connID), zap.String("target", target))
		rc, err := net.DialTimeout("udp", target, 5*time.Second)
		if err != nil {
			logger.Error("❌ Failed to connect to target UDP service", zap.String("id", connID), zap.String("target", target), zap.Error(err))
			return
		}
		var closeOnce sync.Once
		closeTarget := func() {
			closeOnce.Do(func() {
				_ = rc.Close()
			})
		}
		defer closeTarget()

		if s.cfg.Dump {
			rc = &DumpConn{
				Conn:   rc,
				Prefix: "Server Target[UDP] - " + connID,
			}
		}
		logger.Debug("✅ Target UDP service connected successfully", zap.String("id", connID), zap.String("target", target))

		go func() {
			defer closeTarget() // When the uplink exits, close rc immediately to interrupt the downlink goroutine that may be blocked on rc.Read
			uBuf := make([]byte, maxUDPFrameSize)
			for {
				n, err := ReadUDPFrameInto(xc, uBuf)
				if err != nil {
					if err != io.EOF {
						logger.Debug("⚠️ UDP uplink read frame failed", zap.String("id", connID), zap.Error(err))
					} else {
						logger.Debug("🛑 UDP uplink read frame finished (EOF)", zap.String("id", connID))
					}
					return
				}
				rc.Write(uBuf[:n])
			}
		}()

		dBuf := make([]byte, maxUDPFrameSize)
		for {
			_ = rc.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, err := rc.Read(dBuf)
			if err != nil {
				if strings.Contains(err.Error(), "use of closed network connection") {
					logger.Debug("🛑 UDP downlink finished (connection closed)", zap.String("id", connID))
				} else {
					logger.Debug("⚠️ UDP downlink read target failed", zap.String("id", connID), zap.Error(err))
				}
				return
			}
			if errW := WriteUDPFrame(xc, dBuf[:n]); errW != nil {
				return
			}
		}
	} else {
		logger.Warn("⚠️ Unknown network type", zap.String("id", connID), zap.String("network", network))
	}
}
