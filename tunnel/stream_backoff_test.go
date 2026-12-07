package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
)

type streamTestTransport func(*http.Request) (*http.Response, error)

func (f streamTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const streamTestPSK = "stream-test-password"

func prepareAuthenticatedStreamUplinkRequest(r *http.Request) requestCred {
	namer := defaultHeaderNamer()
	r.Header.Set(namer.name(slotNetwork), "tcp")
	r.Header.Set(namer.name(slotTarget), "example.com:443")
	r.Header.Set(streamFrameAuthHeader, streamFrameAuthAlgorithm)
	return requestCred{key: streamTestPSK, proto: offeredProtoVersion}
}

type timedStreamBody struct {
	ctx    context.Context
	hello  *bytes.Reader
	timer  *time.Timer
	closed chan struct{}
	once   sync.Once
}

func (b *timedStreamBody) Read(p []byte) (int, error) {
	if b.hello.Len() > 0 {
		return b.hello.Read(p)
	}
	select {
	case <-b.timer.C:
		return 0, io.EOF
	case <-b.closed:
		return 0, io.EOF
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
}
func (b *timedStreamBody) Close() error {
	b.once.Do(func() { b.timer.Stop(); close(b.closed) })
	return nil
}

func TestStreamReconnectResetsAfterHealthyRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		retries := make(chan int, 8)
		hub := newEventHub(func(e Event) {
			if r, ok := e.(Reconnecting); ok {
				retries <- r.Nth
			}
		})
		defer hub.close()
		round := 0
		frameKeys, err := deriveStreamFrameKeys("test-stream-password", "healthy-reset", "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		rt := streamTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Content-Type") == streamContentType {
				_, err := io.Copy(io.Discard, r.Body)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
			}
			round++
			life := time.Millisecond
			if round == 3 {
				life = reconnectHealthyWindow + time.Second
			}
			if round > 3 {
				life = time.Hour
			}
			hello, err := streamFrameBytesAuthenticatedInto(nil, 0, 0, nil, frameKeys.serverToClient)
			if err != nil {
				return nil, err
			}
			body := &timedStreamBody{ctx: r.Context(), hello: bytes.NewReader(hello), timer: time.NewTimer(life), closed: make(chan struct{})}
			return &http.Response{StatusCode: 200, Header: http.Header{DownstreamAcceptedHeader: {"1"}, StreamUplinkSyncHeader: {"1"}, streamFrameAuthHeader: {streamFrameAuthAlgorithm}}, Body: body, Request: r}, nil
		})
		conn, err := dialXHTTPStream(streamDialArgs{ctx: ctx, cfg: &DialConfig{StreamMode: "stream", Password: "test-stream-password"}, rt: rt, client: &http.Client{Transport: rt}, reqURL: "http://fixture/stream", sessionID: "healthy-reset", key: "healthy-reset", targetAddr: "example.com:443", network: "tcp", logger: zap.NewNop(), events: hub})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, want := range []int{1, 2, 1} {
			select {
			case got := <-retries:
				if got != want {
					t.Fatalf("retry count %d, want %d", got, want)
				}
			case <-time.After(time.Minute):
				t.Fatal("missing reconnect event")
			}
		}
		cancel()
		conn.Close()
		synctest.Wait()
	})
}

type timeoutStreamReader struct{}

func (timeoutStreamReader) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func TestStreamReadTimeoutKeepsResumableSession(t *testing.T) {
	vc := newMeekVirtualConn("timeout-resume", nil, nil, nil)
	defer vc.Close()
	r, _ := http.NewRequest(http.MethodPost, "http://fixture/stream", io.NopCloser(timeoutStreamReader{}))
	r.Header.Set(StreamResumeHeader, "1")
	cred := prepareAuthenticatedStreamUplinkRequest(r)
	serveStreamUplinkWithCred(httptest.NewRecorder(), r, newServerState(1), vc, "timeout-resume", cred, defaultHeaderNamer())
	if vc.isClosed() {
		t.Fatal("transport read timeout destroyed resumable application state")
	}
}

type deadlineResponse struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *deadlineResponse) SetReadDeadline(t time.Time) error {
	w.deadline = t
	return nil
}

type slowProgressBody struct {
	data []byte
	w    *deadlineResponse
}

func (b *slowProgressBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	time.Sleep(3 * time.Second)
	if deadlineExpired(b.w.deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	p[0] = b.data[0]
	b.data = b.data[1:]
	return 1, nil
}

func TestStreamSlowReadProgressRefreshesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &deadlineResponse{ResponseRecorder: httptest.NewRecorder()}
		keys, err := deriveStreamFrameKeys(streamTestPSK, "slow-progress", "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		frame, err := streamFrameBytesAuthenticatedInto(nil, 0, 0, []byte("12345"), keys.clientToServer)
		if err != nil {
			t.Fatal(err)
		}
		body := &slowProgressBody{data: frame, w: w}
		r, _ := http.NewRequest(http.MethodPost, "http://fixture/stream", io.NopCloser(body))
		r.Header.Set(StreamResumeHeader, "1")
		vc := newMeekVirtualConn("slow-progress", nil, nil, nil)
		defer vc.Close()
		cred := prepareAuthenticatedStreamUplinkRequest(r)
		start := time.Now()
		serveStreamUplinkWithCred(w, r, newServerState(1), vc, "slow-progress", cred, defaultHeaderNamer())
		if time.Since(start) <= streamWatchdogTimeout {
			t.Fatal("fixture did not cross the original frame deadline")
		}
		if vc.consumedUpSeq() != 5 || vc.isClosed() {
			t.Fatal("active slow upload was interrupted by an absolute frame deadline")
		}
	})
}

// fakeUplinkReader returns one pre-built frame body and then a fixed error,
// so each test controls exactly what readStreamFrameInto sees.
type fakeUplinkReader struct {
	data []byte
	err  error
}

func (f *fakeUplinkReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// TestStreamCorruptFrameClosesResumableSession proves that a protocol
// violation on a resumable POST still closes the session. A transport error
// is recoverable; a malformed frame is not, because an attacker could
// otherwise pin a session open forever by never finishing a frame.
func TestStreamCorruptFrameClosesResumableSession(t *testing.T) {
	meta := make([]byte, 22)
	binary.BigEndian.PutUint64(meta[0:8], 0)            // seq
	binary.BigEndian.PutUint64(meta[8:16], 0)           // ack
	binary.BigEndian.PutUint32(meta[16:20], 0xFFFFFFFE) // payloadLen: not a close marker, far above max
	// padLen stays 0; the payload-length check is what fires.

	vc := newMeekVirtualConn("corrupt-resume", nil, nil, nil)
	defer vc.Close()
	r, _ := http.NewRequest(http.MethodPost, "http://fixture/stream", io.NopCloser(&fakeUplinkReader{data: meta}))
	r.Header.Set(StreamResumeHeader, "1")
	cred := prepareAuthenticatedStreamUplinkRequest(r)
	serveStreamUplinkWithCred(httptest.NewRecorder(), r, newServerState(1), vc, "corrupt-resume", cred, defaultHeaderNamer())
	if !vc.isClosed() {
		t.Fatal("corrupt frame on a resumable POST did not close the session")
	}
}

// TestStreamTransportErrorKeepsResumableSession proves that a generic
// transport error — not EOF, not a timeout, not a parse failure — preserves
// the application session for the replacement POST. This is the path that
// h2/h3 exercise when GET and POST share one multiplexed connection: a single
// hiccup must not destroy state that the client can resume.
func TestStreamTransportErrorKeepsResumableSession(t *testing.T) {
	vc := newMeekVirtualConn("transport-resume", nil, nil, nil)
	defer vc.Close()
	r, _ := http.NewRequest(http.MethodPost, "http://fixture/stream", io.NopCloser(&fakeUplinkReader{err: errors.New("connection reset by peer")}))
	r.Header.Set(StreamResumeHeader, "1")
	cred := prepareAuthenticatedStreamUplinkRequest(r)
	serveStreamUplinkWithCred(httptest.NewRecorder(), r, newServerState(1), vc, "transport-resume", cred, defaultHeaderNamer())
	if vc.isClosed() {
		t.Fatal("transport error destroyed resumable application state")
	}
}

// TestStreamTransportErrorClosesLegacySession preserves the older contract
// for clients that do not opt into resume: any read failure ends the session,
// because those clients have no way to reconnect without losing state.
func TestStreamTransportErrorClosesNonResumableSession(t *testing.T) {
	vc := newMeekVirtualConn("transport-legacy", nil, nil, nil)
	defer vc.Close()
	r, _ := http.NewRequest(http.MethodPost, "http://fixture/stream", io.NopCloser(&fakeUplinkReader{err: errors.New("connection reset by peer")}))
	cred := prepareAuthenticatedStreamUplinkRequest(r)
	serveStreamUplinkWithCred(httptest.NewRecorder(), r, newServerState(1), vc, "transport-legacy", cred, defaultHeaderNamer())
	if !vc.isClosed() {
		t.Fatal("transport error on a legacy POST did not close the session")
	}
}
