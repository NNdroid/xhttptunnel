package tunnel

import (
	"context"
	"crypto/sha256"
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
	"strconv"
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
func (l *XHTTPListener) Close() error {
	// A udp://-only listener never touches l.ln; guard both handles so
	// shutdown does not panic and always tears down what is open. A chOnly
	// listener closes its session channel to release the drain loop.
	var err error
	if l.chOnly {
		select {
		case <-l.connCh:
		default:
			close(l.connCh)
		}
		return nil
	}
	if l.ln != nil {
		err = l.ln.Close()
	}
	if l.uln != nil {
		if e := l.uln.Close(); err == nil {
			err = e
		}
	}
	return err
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

// redactAuth renders a credential header safe for logging as "<scheme> <n bytes>".
// The header carries the shared PSK in cleartext ("Bearer <token>"), and debug
// logs routinely end up in bug reports and log collectors, so it must never be
// written out verbatim — the length is all a human ever needs to tell whether
// a client sent credentials at all.
func redactAuth(header string) string {
	if header == "" {
		return "-"
	}
	scheme, token, found := strings.Cut(header, " ")
	if !found {
		return fmt.Sprintf("<%d bytes>", len(header))
	}
	return fmt.Sprintf("%s <%d bytes>", scheme, len(token))
}

// describeAuth renders the credential a request presented, redacted. A v2
// client sends no key at all, so Proxy-Authorization alone is "-": this
// distinguishes a signed request from an unsigned one, which is what an
// operator needs to see when debugging why a client was refused. The nonce is
// logged verbatim because it is public by design — it is the value the replay
// window is keyed on — while the digest is reduced to its byte length.
func describeAuth(r *http.Request, namer headerNamer) string {
	if mac := r.Header.Get(namer.name(slotAuthMAC)); mac != "" {
		return fmt.Sprintf("signed nonce=%s mac=%d bytes", r.Header.Get(namer.name(slotAuthNonce)), len(mac))
	}
	return redactAuth(r.Header.Get("Proxy-Authorization"))
}

// tunnelRequestHeaders is every protocol header that rides a request. The
// fallback proxy forwards camouflage traffic to an external site, so none of
// them may leave the origin. X-Auth-Token matters most: it carries the bare
// pre-shared key (Proxy-Authorization is hop-by-hop and Go's ReverseProxy
// already strips it, which is exactly why this duplicate exists), and X-Route
// names the internal address clients are dialing through.
//
// The list is derived from the protocolHeaders registry minus the
// response-only headers, so a protocol header added to the registry without
// being classified is caught by TestEveryProtocolHeaderIsScrubbedOrResponseOnly
// instead of silently reaching a disguise site.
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
	// X-Auth-Token is the operator-configurable token header (--token-header);
	// it is not part of the registry because its name is not fixed, but it must
	// be scrubbed with the rest.
	out = append(out, "X-Auth-Token")
	return out
}()

// scrubTunnelRequest strips protocol state before a request leaves the origin
// through the fallback proxy. The body is emptied as well: it carries raw
// tunnel frames, which a disguise site has no business parsing. The method is
// kept so the forwarded request still looks like an ordinary web request.
//
// The headers to delete are resolved under every namer a request could be
// written under — the default constant names, and each configured key's
// derived names when the request carried a URL salt — so a derived-mode
// request is scrubbed under the names its client actually sent, whichever key
// it signed with. Deleting a name that is not present is harmless.
func scrubTunnelRequest(req *http.Request, psk string) {
	namers := candidateNamers(req, psk)
	for _, namer := range namers {
		for _, h := range namer.requestScrubNames() {
			req.Header.Del(h)
		}
	}
	// The legacy session salt (?s=) goes too. On v6, s is an opaque,
	// per-request AEAD route capsule rather than a plaintext session ID; on
	// either protocol path it is a routing/correlation token that the disguise
	// site has no business seeing on a request that missed the tunnel.
	if req.URL.Query().Get(saltParam) != "" {
		q := req.URL.Query()
		q.Del(saltParam)
		req.URL.RawQuery = q.Encode()
	}
	// The protocol header names are neutral on purpose (see headers.go), so
	// there is no prefix that closes the class the way the old X-HTTP-Tunnel-
	// namespace did. The registry and its completeness test take that role
	// instead: a header added to the protocol without being classified fails
	// the test, which is what keeps a new field from leaking to a third party.
	if req.Body != nil && req.Body != http.NoBody {
		_ = req.Body.Close()
	}
	req.Body = http.NoBody
	req.ContentLength = 0
	req.GetBody = nil
}

// candidateNamers returns the header namers a request may be written under:
// the default constant names, plus each configured key's derived names when
// the request carries a URL salt. The scrubber deletes under all of them,
// since it does not authenticate the request and so cannot know which key (or
// none) produced the names on it.
func candidateNamers(r *http.Request, psk string) []headerNamer {
	namers := []headerNamer{defaultNamer}
	if psk == "" {
		return namers
	}
	s := r.URL.Query().Get(saltParam)
	if s == "" {
		return namers
	}
	for _, key := range splitTokens(psk) {
		if key != "" {
			namers = append(namers, deriveHeaderNamer(key, s))
		}
	}
	return namers
}

// sessionIDFromRequest resolves the session id a request carries. In strict
// mode (a PSK is always required, so psk is never empty) it is the URL salt
// (saltParam): the server cannot read a header whose name it has not derived
// yet, which is the chicken-and-egg the salt exists to break. A request
// without a salt is not derivable and is refused downstream.
func sessionIDFromRequest(r *http.Request, psk string) string {
	if psk == "" {
		return ""
	}
	return r.URL.Query().Get(saltParam)
}

// authorize decides whether one request may use this tunnel, and returns the
// header namer it is to be parsed under. Two credential shapes are accepted:
//
//   - v2, the signed path: X-Req-Id plus X-Req-Sig. The
//     PSK never crosses the wire, and the nonce stops the request from being
//     replayed. This is the only path a current client uses.
//   - legacy, the bare path: the PSK itself in Proxy-Authorization or
//     X-Auth-Token. Kept only so a fleet can be upgraded in place — servers
//     first, clients after — instead of having to restart every client at once.
//
// Either credential is sufficient, so an in-flight session is not cut when its
// endpoint is upgraded. To retire the legacy path set min_proto_version to 2:
// a v2 client that does not sign is refused below rather than downgraded, so
// that setting genuinely closes the bare-token hole.
//
// The returned namer is the one the request's headers were actually written
// under. When the server holds several keys (rotation), each is tried in turn:
// the first whose derived names authenticate the request wins, and that namer
// is then used for every header on the request and its response.
//
// requestCred records which key authenticated a request, under which nonce, and
// at which generation. The counters and the body are readable only with the key
// that signed them, and a server can hold several keys at once, so the handlers
// downstream need the one this request matched rather than any.
type requestCred struct {
	key   string
	nonce string
	proto int
	// mask unmasks the request's counters. Nil means an older generation:
	// those travel in the clear and are not signed.
	mask []byte
}

// signed reports whether this request binds its metadata and its body, which is
// what lets the handlers trust what they read.
func (c requestCred) signed() bool {
	return c.key != "" && c.proto >= bodyProtoVersion
}

func (st *serverState) authorize(r *http.Request, expected, sessionID string) (headerNamer, requestCred, bool) {
	// Strict mode: no open tunnel, no constant-name request. The PSK is
	// required at construction, so expected is never empty here, and the only
	// accepted credential is a v2+ signature over derived names.
	//
	// The request must carry a URL salt to be derivable at all: without it the
	// server cannot know the session id to derive names from, and a
	// constant-name request (which carries X-Trace, not ?s=) is a legacy client
	// that this build no longer accepts.
	if sessionID == "" {
		return defaultNamer, requestCred{}, false
	}
	// The derived names depend on which configured key the client signed under,
	// so each key is tried in turn; the first that verifies wins and fixes the
	// namer for every header on this request and its response.
	for _, key := range splitTokens(expected) {
		if key == "" {
			continue
		}
		namer := deriveHeaderNamer(key, sessionID)
		if !requiresMAC(r, namer) {
			// No signed generation announced under this namer, or an X-Ver that
			// does not parse. There is no bare-token fallback in strict mode.
			continue
		}
		if cred, ok := st.authorizeByMAC(r, key, r.Header.Get(namer.name(slotAuthMAC)), namer); ok {
			return namer, cred, true
		}
	}
	return defaultNamer, requestCred{}, false
}

// requiresMAC reports whether a request announced the signed protocol
// generation. A request that sends no X-Ver at all is a pre-v2 client and is
// not held to it, which is what keeps the dual-mode window open.
func requiresMAC(r *http.Request, namer headerNamer) bool {
	v, err := strconv.Atoi(r.Header.Get(namer.name(slotProto)))
	return err == nil && v >= authProtoVersion
}

func (st *serverState) authorizeByMAC(r *http.Request, expected, mac string, namer headerNamer) (requestCred, bool) {
	nonce := r.Header.Get(namer.name(slotAuthNonce))
	if !validAuthNonce(nonce) {
		return requestCred{}, false
	}
	// Everything the signature covers is read from the headers, not from local
	// state, so the value verified here is exactly the value the dispatcher
	// uses — the counters included, in the masked form they travel.
	proto, _ := strconv.Atoi(r.Header.Get(namer.name(slotProto)))
	var msg []byte
	if proto >= bodyProtoVersion {
		msg = v3Message(nonce, requestAuth{
			sessionID: namer.sessionIDFromRequest(r),
			network:   r.Header.Get(namer.name(slotNetwork)),
			target:    r.Header.Get(namer.name(slotTarget)),
			method:    r.Method,
			proto:     proto,
			// The kind is not read from a header of its own: it is the
			// conclusion this side draws from the same routing input it will
			// act on. A hop that adds or removes that input makes the two
			// ends draw different conclusions, and the signature is what
			// catches it.
			bodyKind: bodyKindFor(r),
		}, countersFrom(r, namer))
	} else {
		// The session id, network and target are bound into the signature so a
		// valid request cannot be replayed against a different session, aimed
		// at a different address, or switched to a different transport
		// protocol.
		msg = authMessage(nonce, namer.sessionIDFromRequest(r), r.Header.Get(namer.name(slotNetwork)), r.Header.Get(namer.name(slotTarget)))
	}
	for _, tok := range splitTokens(expected) {
		if tok == "" {
			continue
		}
		if authMACMatches(tok, msg, mac) {
			// Consume the nonce only after the signature checks out: a caller
			// who cannot sign must not be able to fill the window and evict
			// legitimate requests by flooding it.
			if !st.nonces.mark(nonce) {
				return requestCred{}, false
			}
			cred := requestCred{key: tok, nonce: nonce, proto: proto}
			if proto >= bodyProtoVersion {
				cred.mask = maskFor(reqMaskDomain, tok, nonce)
			}
			return cred, true
		}
	}
	return requestCred{}, false
}

// countersFrom reads the three sequence fields exactly as they arrived, which
// is the form they are signed and verified in.
func countersFrom(r *http.Request, namer headerNamer) counters {
	return counters{
		seq: r.Header.Get(namer.name(slotSeq)),
		ack: r.Header.Get(namer.name(slotAck)),
		pad: r.Header.Get(namer.name(slotPad)),
	}
}

// bodyKindFor says what kind of body this request is carrying, read from the
// one input that decides where the request is routed. It has to agree with the
// kind the sender signed, or the signature does not verify: a hop that labels a
// bounded body a stream would otherwise have its bytes read unverified, and
// one that labels a stream a poll would have it refused, which is the answer
// either way.
func bodyKindFor(r *http.Request) string {
	if r.Header.Get("Content-Type") == streamContentType {
		return bodyKindStream
	}
	return bodyKindPoll
}

// splitTokens splits a configured PSK list on commas and trims each element.
// Empty elements are left in place so callers can skip them explicitly.
func splitTokens(expected string) []string {
	parts := strings.Split(expected, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

// buildSessionHandler assembles the Split-HTTP session handler: the mux that
// authenticates polls, feeds the session registry and bridges long polls, plus
// the fallback camouflage and panic/active middleware. It is shared by
// listenXHTTP (self-hosted mode) and Server.Handler (mount-your-own mode), so
// both paths exercise identical session semantics.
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
	sessionConfigPath := strings.TrimRight(path, "/") + "/.well-known/session-config"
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
		if r.URL.Path == sessionConfigPath {
			xl.RequestCount.Add(1)
			st.stats.requests.Add(1)
			sessionID := sessionIDFromRequest(r, token)
			if sessionID == "" {
				nginxError(w, http.StatusBadRequest)
				return
			}
			namer, cred, ok := st.authorize(r, token, sessionID)
			if !ok {
				// Inspect every configured key independently: rotation accepts
				// one derived-name namespace per PSK, never a namespace derived
				// from the comma-joined configuration string.
				candidateKeys, candidatesWithProto, candidatesWithNonce := 0, 0, 0
				candidatesWithMAC, candidatesWithValidNonce := 0, 0
				for _, key := range splitTokens(token) {
					if key == "" {
						continue
					}
					candidateKeys++
					candidate := deriveHeaderNamer(key, sessionID)
					protoValue := r.Header.Get(candidate.name(slotProto))
					if protoValue != "" {
						candidatesWithProto++
					}
					nonce := r.Header.Get(candidate.name(slotAuthNonce))
					if nonce != "" {
						candidatesWithNonce++
					}
					if validAuthNonce(nonce) {
						candidatesWithValidNonce++
					}
					if r.Header.Get(candidate.name(slotAuthMAC)) != "" {
						candidatesWithMAC++
					}
				}
				logger.Warn("session config request authentication rejected",
					zap.Bool("has_url_session_salt", r.URL.Query().Get(saltParam) != ""),
					zap.Int("candidate_keys", candidateKeys),
					zap.Int("candidates_with_protocol", candidatesWithProto),
					zap.Int("candidates_with_nonce", candidatesWithNonce),
					zap.Int("candidates_with_valid_nonce", candidatesWithValidNonce),
					zap.Int("candidates_with_signature", candidatesWithMAC),
					zap.String("method", r.Method),
				)
				st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
				nginxError(w, http.StatusProxyAuthRequired)
				return
			}
			if cred.proto < offeredProtoVersion || !cred.signed() {
				logger.Warn("session config request rejected after authentication",
					zap.Bool("has_key", cred.key != ""),
					zap.Int("protocol", cred.proto),
					zap.Bool("signed", cred.signed()),
					zap.Int("minimum_protocol", offeredProtoVersion),
				)
				nginxError(w, http.StatusProxyAuthRequired)
				return
			}
			w.Header().Set(namer.name(slotProto), strconv.Itoa(tunnelProtoVersion))
			st.handleSessionConfigNegotiation(w, r, sessionID, cred, namer)
			return
		}
		// Per-request hot path: level-check first so the Field slice and the
		// redaction are skipped when debug logging is off. The session id is
		// read only for the tunnel path, below — the fallback branch does not
		// need it and must not touch the listener.
		if ce := logger.Check(zap.DebugLevel, "👀 [HTTP] received raw HTTP request"); ce != nil {
			ce.Write(
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
				zap.String("remote", clientIP),
			)
		}
		if r.URL.Path != path {
			// This branch is silent by default, so a client configured with the
			// wrong path leaves no trace at all: the disguise site's status code
			// (often 403) comes back and the client reports it as a target
			// refusal. Debug level, because scanners hit non-tunnel paths
			// constantly.
			if ce := logger.Check(zap.DebugLevel, "🛡️ [HTTP] path mismatch, serving fallback camouflage"); ce != nil {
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
			return
		}
		xl.RequestCount.Add(1)
		st.stats.requests.Add(1)

		// The session id is read before any protocol header: in derived mode it
		// rides the URL salt, because the server cannot read a header whose name
		// it has not derived yet — the chicken-and-egg the salt exists to break.
		sessionID := sessionIDFromRequest(r, token)

		if sessionID == "" {
			// No salt means this is not a tunnel request. When a decoy is
			// configured, unauthorized traffic is proxied to it so the endpoint
			// masquerades as a normal site; otherwise a compact nginx-style 400
			// is returned. The provisional default-name headers are only added
			// on the error path — a fallback response must not carry them.
			if fallbackProxy != nil {
				if ce := logger.Check(zap.DebugLevel, "🛡️ [HTTP] missing Session ID, serving fallback camouflage"); ce != nil {
					ce.Write(zap.String("remote", clientIP))
				}
				fallbackProxy.ServeHTTP(w, r)
				return
			}
			w.Header().Set(defaultNamer.name(slotProto), strconv.Itoa(tunnelProtoVersion))
			w.Header().Set(defaultNamer.name(slotPollTimeout), strconv.Itoa(int(st.longPollTimeout.Seconds())))
			logger.Warn("❌ [HTTP] rejected request: missing Session ID", zap.String("remote", clientIP))
			nginxError(w, http.StatusBadRequest)
			return
		}
		// The credential a request arrived with is what decides how much of it
		// can be trusted: a v3 request signed its counters and its body, and the
		// handlers below read them through this. Authentication also settles the
		// header namer — the key whose derived names the request was written
		// under — which every later read on this request and write on its
		// response goes through.
		namer, cred, ok := st.authorize(r, token, sessionID)
		if !ok {
			// Same policy as the missing-session case above: an unauthorized
			// request is proxied to the decoy when one is configured, so a probe
			// with a guessed session id sees a normal site instead of an auth
			// error. The AuthRejected event is still emitted for telemetry.
			if fallbackProxy != nil {
				if ce := logger.Check(zap.DebugLevel, "🛡️ [HTTP] bad password or unauthorized, serving fallback camouflage"); ce != nil {
					ce.Write(
						zap.String("remote", r.RemoteAddr),
						zap.Bool("signed", r.Header.Get(defaultNamer.name(slotAuthMAC)) != ""),
					)
				}
				fallbackProxy.ServeHTTP(w, r)
				return
			}
			w.Header().Set(defaultNamer.name(slotProto), strconv.Itoa(tunnelProtoVersion))
			w.Header().Set(defaultNamer.name(slotPollTimeout), strconv.Itoa(int(st.longPollTimeout.Seconds())))
			logger.Warn("❌ [HTTP] rejected request: bad password or unauthorized",
				zap.String("remote", r.RemoteAddr),
				zap.Bool("signed", r.Header.Get(defaultNamer.name(slotAuthMAC)) != ""),
			)
			st.events.emit(AuthRejected{Remote: r.RemoteAddr, Path: r.URL.Path})
			nginxError(w, http.StatusProxyAuthRequired)
			return
		}
		// The request authenticated; its namer is the one to answer under. Drop
		// the provisional default-name headers so a derived response does not
		// carry a constant-name duplicate next to the derived one.
		w.Header().Del(defaultNamer.name(slotProto))
		w.Header().Del(defaultNamer.name(slotPollTimeout))
		w.Header().Set(namer.name(slotProto), strconv.Itoa(tunnelProtoVersion))
		if ce := logger.Check(zap.DebugLevel, "🔑 [HTTP] authenticated"); ce != nil {
			ce.Write(zap.String("auth", describeAuth(r, namer)))
		}
		// How long this server parks an idle poll. The client needs this to
		// know how long a healthy request may take: without it the client
		// can only pick a request timeout for itself, and any value large
		// enough to cover a long poll is also large enough to cover a link
		// that has been silently dropped by a NAT. Telling the client the
		// server's own bound lets it fail fast on a dead path instead of
		// waiting out a timeout it chose for a different reason.
		//
		// It goes on every authenticated response, including the refusals
		// below: a client that is being turned away is exactly the one that
		// will dial again, and it should not have to learn the window from a
		// successful session first.
		w.Header().Set(namer.name(slotPollTimeout), strconv.Itoa(int(st.longPollTimeout.Seconds())))
		if st.minProto > 0 {
			if v, err := strconv.Atoi(r.Header.Get(namer.name(slotProto))); err != nil || v < st.minProto {
				logger.Warn("❌ [HTTP] rejected request: protocol version too old",
					zap.String("remote", clientIP),
					zap.String("client_proto", r.Header.Get(namer.name(slotProto))))
				http.Error(w, "upgrade required", http.StatusUpgradeRequired)
				return
			}
		}

		target := r.Header.Get(namer.name(slotTarget))
		// A "tcp://" prefix is resolved away before both the allowlist check
		// and the dial. Left in place the dialer would receive
		// "tcp://host:port" and fail with "too many colons". The strip also
		// means the prefix is dropped silently rather than honoured: the
		// client's protocol comes from X-Network, never from the target's
		// scheme, so gen-config refuses the prefix as decoration.
		_, authority := splitTargetScheme(target)
		target = authority
		network := r.Header.Get(namer.name(slotNetwork))

		if target == TargetBwExchange {
			if !st.brutalCfg.BWExchange {
				// The server does not participate in the exchange. Answer like
				// any unparseable target: the client probes once, sees a
				// non-200 and disables itself instead of retrying forever.
				nginxError(w, http.StatusNotFound)
				return
			}
			// The exchange carries no tunnel data and dials no address, so it
			// sits after authentication — the signed nonce binds this target
			// like any other — and before attachOrCreateSession, whose
			// allowlist is a policy for addresses, not protocol requests. It
			// registers no session, so it does not consume MaxSessions or the
			// per-IP budget.
			st.handleBwExchange(w, r, clientIP, namer)
			return
		}

		// Require the client to echo the authenticated answer before consuming
		// a pending config and allocating buffers. If an intermediary strips
		// this confirmation, fail closed instead of pairing different limits.
		if status := st.confirmSessionConfig(sessionID, r, cred, namer); status != 0 {
			nginxError(w, status)
			return
		}

		// Lookup, policy check and registration must be atomic: the pump's
		// workers fire their first polls concurrently, and without one
		// critical section two of them could both miss the lookup and both
		// register, pushing two bridges for a single session. The stream
		// branch shares the same helper. A created session starts both
		// sequence spaces at zero; reconnecting clients detect that via the
		// hello frame and reset their own bookkeeping.
		vConn, created, status := st.attachOrCreateSession(xl, sessionID, target, network, r.Host, r.RemoteAddr, logger)
		if status != 0 {
			nginxError(w, status)
			return
		}
		w.Header().Set(namer.name(slotPollTimeout), strconv.Itoa(int(vConn.sessionPollTimeout(st.longPollTimeout).Seconds())))

		// The pad-body capability belongs to the session, not to one request:
		// whichever request announces it first settles where padding lives for
		// both transports. See meekVirtualConn.padInTransport.
		//
		// Stored unconditionally rather than only when present: a session can
		// outlive a reconnect, and a peer that stops advertising the capability
		// has to put the frame layer back in charge — otherwise a downgraded
		// client would receive frames nobody pads.
		vConn.padInTransport.Store(hasCapValue(r.Header.Get(namer.name(slotCaps)), CapPadBody))

		// Stream-mode downlink: one persistent request whose response body is
		// a continuous frame stream (SSE-style — the one full-duplex-ish shape
		// old proxies tolerate). Must run before the poll path below.
		//
		// It is the X-Downstream header that names it, not its method: every
		// request this side answers is a POST, the streaming ones included.
		// A streaming request that arrives without the header — a hop did not
		// understand it — degrades into an ordinary idle poll, and the client
		// falls back on its own.
		if r.Header.Get(namer.name(slotDownstream)) == "1" {
			serveStreamDownlink(w, r, st, vConn, sessionID, created, cred, namer)
			return
		}
		// Stream-mode uplink: one long POST whose body is a continuous frame
		// stream fed into the session. It returns only when the client ends
		// the tunnel, so it must run before the bounded-body poll path.
		if r.Header.Get("Content-Type") == streamContentType {
			// A stream frame can retain the full 4 MiB receive window while
			// blocked. Admit one active producer, but let a reconnect take over
			// its predecessor: cancel its request context and close its body so
			// it cannot hold the session hostage until the read watchdog expires.
			upCtx, upCancel := context.WithCancel(r.Context())
			ticket := vConn.AcquireStreamUplink(r.Body, upCancel)
			defer upCancel()
			defer vConn.ReleaseStreamUplink(ticket)
			r = r.WithContext(upCtx)
			vConn.signalStreamReady()
			serveStreamUplinkWithCred(w, r, st, vConn, sessionID, cred, namer)
			return
		}

		// Bound poll request payloads/goroutines as well as the shared receive
		// window. The client's max_poll_workers is what produces these; this
		// ceiling must admit what a matching client sends (both ends are
		// raised together, the way chunk_size_kb is).
		if vConn.uploads.Add(1) > int32(vConn.sessionPollWorkers(st.maxUploadsPerSession)) {
			vConn.uploads.Add(-1)
			nginxError(w, http.StatusTooManyRequests)
			return
		}
		defer vConn.uploads.Add(-1)

		// The three sequence fields are read as they travelled and then
		// unmasked with the key that signed them, so their signature is
		// verified in auth and their meaning recovered here — and a request
		// that was not signed carries them in the clear, which decodeCounters
		// handles by leaving them alone.
		wire := countersFrom(r, namer)
		cSeq, cAck, upPad, err := decodeCounters(cred.mask, wire)
		if err != nil {
			logger.Warn("❌ [HTTP] rejected request: unreadable sequence fields", zap.Error(err))
			nginxError(w, http.StatusBadRequest)
			return
		}
		if cred.signed() && wire.pad == "" {
			// A signed request made a statement about its pad and the
			// signature vouches for that statement, not for a pad of zero.
			// Reading a missing header as "there is none" is the answer that
			// hands the padding to the reassembly as payload, so refuse
			// instead — a hop that does not forward the header cannot
			// forward this request at all.
			nginxError(w, http.StatusBadRequest)
			return
		}
		if wire.seq == "" && vConn.consumedUpSeq() > 0 {
			// X-Seq missing but the server already consumed uplink bytes:
			// the header was stripped, and the alignment logic would
			// misplace the body.
			nginxError(w, http.StatusBadRequest)
			return
		}
		if !vConn.writeBuf.validAck(cAck) {
			nginxError(w, http.StatusBadRequest)
			return
		}
		vConn.noteDownPeerAck(cAck)

		// A client that advertises pad-body prefixes its bodies with a pad
		// that says where it ends, which is what lets this side skip the
		// padding on the request and put padding on the response. Both
		// directions ride on the one capability: padding a body for a peer
		// that is not looking for it would land in its receive ring as
		// payload.
		clientPadsBody := hasCapValue(r.Header.Get(namer.name(slotCaps)), CapPadBody)

		// Inbound peers may legitimately use a larger per-client chunk than
		// this server's outbound chunk setting. Accept the protocol maximum;
		// the body remains bounded below the common 1MiB proxy limit.
		bufPtr := getSendBuf(chunkSizeBytes(900) + framePaddingBudget)
		readChunk := *bufPtr
		var totalUpBytes int
		var errBody error
		currentSeq := cSeq
		var myUpAck uint64

		if cred.signed() {
			// A signed request promises its length, so the body is read whole
			// and checked before a byte of it can reach the ring: the point of
			// the digest is that a rewritten body is refused rather than
			// reassembled.
			bodyLen := int(r.ContentLength)
			if bodyLen < 0 || bodyLen > len(readChunk) {
				safelyPutSendBuf(bufPtr)
				logger.Warn("❌ [HTTP] rejected request: body length missing or too long",
					zap.String("session", sessionID),
					zap.Int64("content_length", r.ContentLength),
				)
				nginxError(w, http.StatusBadRequest)
				return
			}
			n, readErr := io.ReadFull(r.Body, readChunk[:bodyLen])
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				safelyPutSendBuf(bufPtr)
				logger.Warn("⚠️ [HTTP] failed to read uplink body", zap.Error(readErr))
				nginxError(w, http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256(readChunk[:n])
			if !bodyMACMatches(cred.key, cred.nonce, &digest, r.Header.Get(namer.name(slotAuthBodyMAC))) {
				safelyPutSendBuf(bufPtr)
				// The pad is part of the signed bytes, so a mismatch is not a
				// client bug: something between the two ends changed them.
				// Say so, and end the session rather than go on reassembling
				// from a stream whose other half cannot be trusted.
				logger.Warn("❌ [HTTP] rejected request: body does not match its signature, closing the session",
					zap.String("session", sessionID),
					zap.Int("body", n),
				)
				st.events.emit(BodyTampered{SessionID: sessionID, Remote: r.RemoteAddr, Bytes: n})
				vConn.setCloseErr(errRequestBodyTampered)
				vConn.Close()
				nginxError(w, http.StatusBadRequest)
				return
			}
			// The pad's length is one the signature vouched for, so the
			// boundary cannot disagree with the bytes just verified.
			frames, err := splitPollBody(readChunk[:n], upPad)
			if err != nil {
				safelyPutSendBuf(bufPtr)
				logger.Warn("❌ [HTTP] rejected request: body declares a pad it cannot carry",
					zap.String("session", sessionID),
					zap.Int("pad", upPad),
					zap.Int("body", n),
				)
				nginxError(w, http.StatusBadRequest)
				return
			}
			if len(frames) > 0 {
				myUpAck, errBody = vConn.PutReadDataContext(r.Context(), cSeq, frames)
				totalUpBytes = len(frames)
			}
		} else {
			// The leading padding is not uplink data: drop it before the
			// first frame byte so the sequence arithmetic sees only frames.
			frameReader, skipErr := skipPollPad(r.Body, upPad)
			if skipErr != nil {
				safelyPutSendBuf(bufPtr)
				logger.Warn("⚠️ [HTTP] could not skip the request's leading padding", zap.Error(skipErr))
				nginxError(w, http.StatusBadRequest)
				return
			}

			for {
				n, err := frameReader.Read(readChunk)
				if n > 0 {
					myUpAck, errBody = vConn.PutReadDataContext(r.Context(), currentSeq, readChunk[:n])
					if errBody != nil {
						break
					}
					currentSeq += uint64(n)
					totalUpBytes += n
				}
				if err != nil {
					if err != io.EOF {
						errBody = err
					}
					break
				}
			}
			r.Body.Close()
		}
		safelyPutSendBuf(bufPtr)

		if errBody != nil {
			logger.Warn("⚠️ [HTTP] failed to read uplink body or it ended unexpectedly", zap.Error(errBody))
			nginxError(w, http.StatusBadRequest)
			return
		}

		if totalUpBytes == 0 {
			myUpAck = vConn.PutReadData(cSeq, nil)
		}

		if ce := logger.Check(zap.DebugLevel, "📥 [HTTP] parsing uplink request"); ce != nil {
			ce.Write(
				zap.String("session", sessionID),
				zap.Uint64("Client_Seq", cSeq),
				zap.Uint64("Client_Ack", cAck),
				zap.Int("Up_Bytes", totalUpBytes),
				zap.Uint64("Server_Expect_Ack", myUpAck),
			)
		}

		var downData []byte
		var myDownSeq uint64
		var downBufPtr *[]byte

		fetchDownData := func() bool {
			vConn.downWindowMu.Lock()
			defer vConn.downWindowMu.Unlock()

			if vConn.downDispatchSeq < cAck || r.Header.Get(namer.name(slotRetry)) == "1" {
				vConn.downDispatchSeq = cAck
			}

			downData, myDownSeq, downBufPtr = vConn.writeBuf.GetSlice(cAck, vConn.downDispatchSeq, vConn.sessionChunkSize())

			if len(downData) > 0 {
				vConn.downDispatchSeq = myDownSeq + uint64(len(downData))
				return true
			}

			vConn.downDispatchSeq = myDownSeq
			return false
		}

		// A streaming downlink response owns the dispatch cursor while it
		// lives; poll responses must not piggyback downlink alongside it or
		// the two writers would split the stream.
		streamOwns := vConn.downWriterActive()
		if totalUpBytes == 0 {
			// An idle poll takes the cursor even from a live streaming
			// writer: that is the mode-downgrade path. The client abandons the
			// stream when the path cannot sustain it, but the stale writer can
			// stay attached for as long as its socket lives. Guarding this
			// behind !downWriterActive made the takeover unreachable in exactly
			// the case it exists for, and every poll answered an immediate
			// empty 200 — no long poll, no data — turning the downgrade into a
			// request storm. Acquiring also rewinds the cursor to the peer's
			// ack, which recovers the downlink bytes an abandoned probe
			// response already consumed.
			//
			// It is the body's contents that make a poll idle, not its method:
			// an idle poll is a POST too, carrying a body of nothing but pad.
			ticket := &downWriterTicket{}
			vConn.AcquireDownWriter(ticket)
			defer vConn.ReleaseDownWriter(ticket)
			streamOwns = false
		}
		if streamOwns {
			logger.Debug("📡 [HTTP] streaming downlink owns the session; this response will not piggyback downlink data", zap.String("session", sessionID))
		} else if totalUpBytes > 0 {
			fetchDownData()
		} else if !fetchDownData() && !vConn.isClosed() {
			vConn.writeBuf.waitLongPoll(r.Context(), vConn.sessionPollTimeout(st.longPollTimeout))
			fetchDownData()
		}

		// HTTP/3 cannot write straight out of the pooled buffer. quic-go's
		// send stream holds on to the slice given to ResponseWriter.Write
		// until it has been packetised, which happens after this handler
		// returns — so recycling it here would hand the buffer to another
		// session while QUIC is still reading from it. Give QUIC a private
		// copy and put the pooled one back immediately.
		// HTTP/1.1 (copies into the bufio writer) and HTTP/2 (writeDataFrom-
		// Handler blocks until the frame is on the wire) are both safe.
		if r.ProtoMajor == 3 && len(downData) > 0 {
			owned := make([]byte, len(downData))
			copy(owned, downData)
			safelyPutSendBuf(downBufPtr)
			downData, downBufPtr = owned, nil
		}

		if ce := logger.Check(zap.DebugLevel, "📤 [HTTP] preparing downlink response"); ce != nil {
			ce.Write(
				zap.String("session", sessionID),
				zap.Uint64("Server_Seq", myDownSeq),
				zap.Uint64("Server_Ack", myUpAck),
				zap.Int("Down_Bytes", len(downData)),
			)
		}

		// Key CDN / reverse-proxy traversal headers: disable CDN edge caching and intermediate buffering
		w.Header().Set("Cache-Control", "no-cache, no-store, no-transform, must-revalidate, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Access-Control-Allow-Origin", st.corsAllowOrigin())
		// The exposed list is set further down, together with the counters, so
		// the response signature's name is added with the signature.

		// Pad the response for a client that announced pad-body. The pad goes
		// in front so the client can skip it with a bounded read and stream
		// the rest into its ring; an empty body is padded too, otherwise "no
		// downlink data yet" would be the one response size an observer can
		// pick out of the distribution.
		respPad := 0
		if clientPadsBody {
			// If the pad cannot be drawn, the body goes out with its frames
			// bare and its size unpadded — the client reads either shape, so
			// this costs the shape and not the stream.
			padded, pad, padErr := padPollBody(downData)
			if padErr != nil {
				logger.Warn("⚠️ [HTTP] could not draw response padding, sending this body bare", zap.Error(padErr))
			} else {
				downData, respPad = padded, pad
			}
		}

		// The counters leave under a mask of their own, keyed to the request's
		// nonce, and the signature covers the masked strings: what is signed
		// has to be what travels. The pad's length goes with them, so it is
		// unreadable on the wire and unforgeable without the key.
		respWire := responseCounters(myDownSeq, myUpAck, respPad, nil)
		caps := ""
		// Echo the capability only to a peer that announced it. pad-body is a
		// two-way agreement: announcing it to a client whose request header a
		// middlebox stripped would invite that client to start prefixing its
		// bodies with a pad this side has no record of expecting. The echo is
		// also what tells the client to look for a pad at all, so it has to
		// be true.
		if clientPadsBody {
			caps = CapPadBody
		}
		if cred.signed() {
			rm := maskFor(respMaskDomain, cred.key, cred.nonce)
			respWire = responseCounters(myDownSeq, myUpAck, respPad, rm)
			digest := sha256.Sum256(downData)
			w.Header().Set(namer.name(slotAuthRespMAC), respMAC(cred.key, cred.nonce, respWire, &digest))
		}
		w.Header().Set(namer.name(slotAck), respWire.ack)
		w.Header().Set(namer.name(slotSeq), respWire.seq)
		w.Header().Set(namer.name(slotPad), respWire.pad)
		w.Header().Set("Content-Length", strconv.Itoa(len(downData)))
		if caps != "" {
			w.Header().Set(namer.name(slotCaps), caps)
		}
		w.Header().Set("Access-Control-Expose-Headers", namer.exposeList(
			[]headerSlot{slotSeq, slotAck, slotSessionID, slotPad, slotCaps, slotAuthRespMAC, slotPollTimeout},
			"Content-Length"))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusOK)
		if len(downData) > 0 {
			w.Write(downData)
		}

		safelyPutSendBuf(downBufPtr)
	})

	tracker := NewActiveTracker()
	return panicRecoveryMiddleware(tracker.Middleware(mux))
}

// handleBwExchange serves the bandwidth exchange. The caller reports how fast
// it can ingest, and this server applies that as its own send rate for the
// caller's connection group; the response carries this server's advertised
// ingest capacity in the same sense. Both sides converge on the slower link.
//
// The request registers no session: it opens no bridge and costs far less
// than a poll, so it does not draw on the session budget. It is still
// authenticated, and on the client side it is bounded by bw_interval, so the
// exchange cannot be used to probe the server at high rate.
func (st *serverState) handleBwExchange(w http.ResponseWriter, r *http.Request, clientIP string, namer headerNamer) {
	logger := st.lg()
	cfg := st.brutalCfg
	groupID := cfg.GroupID
	if cfg.GroupFromRemote {
		groupID = groupIDFromRemote(r.RemoteAddr)
	}
	if raw := r.Header.Get(namer.name(slotBw)); raw != "" {
		v, ok := parseBwValue(raw)
		if ok {
			// The configured rate stays a ceiling, so a client can only lower
			// this server's send rate for its own group, never raise it — which
			// also bounds a hostile advertisement.
			st.setGroupRate(groupID, mergeBrutalRate(cfg.Rate, v))
		} else {
			// Invalid or out of range. Keep the rate that is in force: applying
			// zero would stall every connection in the group.
			logger.Warn("⚠️ [BW] ignoring an invalid bandwidth advertisement",
				zap.String("remote", clientIP), zap.String("value", raw))
		}
	}
	if ce := logger.Check(zap.DebugLevel, "📶 [BW] served a bandwidth exchange"); ce != nil {
		ce.Write(
			zap.String("remote", clientIP),
			zap.String("advertised", r.Header.Get(namer.name(slotBw))),
			zap.Uint64("group_id", groupID),
			zap.Uint64("rate", st.groupRate(groupID, cfg.Rate)),
		)
	}
	w.Header().Set(namer.name(slotCaps), CapBrutalBw)
	if cfg.BWAdvertise > 0 {
		w.Header().Set(namer.name(slotBw), strconv.FormatUint(cfg.BWAdvertise, 10))
	}
	// One tiny request per bw_interval; there is no reason to keep the socket
	// warm for it.
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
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
	// Strict mode at the low-level entry point too, matching NewServer: the
	// session handler refuses every request that carries no URL salt, so an
	// empty token would silently produce a listener that accepts nothing.
	if token == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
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

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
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
			xl.Close()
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
				<-ctx.Done()
				h3Server.Close()
			}()
		}

	} else {
		server.Handler = h2c.NewHandler(handler, &http2.Server{
			IdleTimeout: 1 * time.Hour,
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
	// No open mode: the tunnel must be authenticated, and the header names are
	// derived from the PSK, so an empty one would leave nothing to derive from
	// and nothing to authenticate against.
	if cfg.PSK == "" {
		return nil, fmt.Errorf("tunnel: a PSK is required (open/unauthenticated mode is not allowed)")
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
	xl, err := listenXHTTP(ctx, s.cfg.Listen, s.cfg.Path, s.cfg.PSK, s.cfg.CertFile, s.cfg.KeyFile, s.cfg.Fallback, s.state)
	if err != nil {
		return err
	}
	s.xl.Store(xl)
	logger.Info("🚀 Server started successfully", zap.String("listen", s.cfg.Listen))
	go func() {
		<-ctx.Done()
		logger.Info("🛑 Shutdown signal received, closing listener...")
		xl.Close()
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
		if xl := s.xl.Load(); xl != nil {
			err = xl.Close()
		}
		s.state.stop()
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
		_ = xl.Close()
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

	logger.Debug("🎯 Target routing resolved", zap.String("id", connID), zap.String("network", network), zap.String("target", target))

	if network == "tcp" {
		logger.Debug("⏳ Dialing target TCP service...", zap.String("id", connID), zap.String("target", target))
		rc, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			logger.Error("❌ Failed to connect to target TCP service", zap.String("id", connID), zap.String("target", target), zap.Error(err))
			xc.WriteCloseFrame()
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
		xc.WriteCloseFrame()
		logger.Debug("💀 TCP session cleaned up", zap.String("id", connID))

	} else if network == "udp" {
		logger.Debug("⏳ Dialing target UDP service...", zap.String("id", connID), zap.String("target", target))
		rc, err := net.DialTimeout("udp", target, 5*time.Second)
		if err != nil {
			logger.Error("❌ Failed to connect to target UDP service", zap.String("id", connID), zap.String("target", target), zap.Error(err))
			// Mirror the TCP branch: without a close frame the client
			// keeps polling a session whose target never existed.
			xc.WriteCloseFrame()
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
