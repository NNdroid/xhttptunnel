package tunnel

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func newFuzzV6RecordLayers(tb testing.TB) (*v6RecordLayer, *v6RecordLayer) {
	tb.Helper()
	psk := [pskSize]byte{0x10, 0x20, 0x30, 0x40}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		tb.Fatal(err)
	}
	client, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		tb.Fatal(err)
	}
	server, err := newV6NoiseHandshakeState(psk, prologue, false)
	if err != nil {
		tb.Fatal(err)
	}
	msg1, _, err := writeV6NoiseHandshakeMessage(client, []byte("c"), true)
	if err != nil {
		tb.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(server, msg1, false); err != nil {
		tb.Fatal(err)
	}
	msg2, serverTransport, err := writeV6NoiseHandshakeMessage(server, []byte("s"), false)
	if err != nil {
		tb.Fatal(err)
	}
	_, clientTransport, err := readV6NoiseHandshakeMessage(client, msg2, true)
	if err != nil {
		tb.Fatal(err)
	}
	var sessionID [16]byte
	sessionID[0] = 0xAA
	cLayer, err := newV6RecordLayer(clientTransport.Send, clientTransport.Receive, sessionID, v6DirectionClientToServer, v6DirectionServerToClient)
	if err != nil {
		tb.Fatal(err)
	}
	sLayer, err := newV6RecordLayer(serverTransport.Send, serverTransport.Receive, sessionID, v6DirectionServerToClient, v6DirectionClientToServer)
	if err != nil {
		tb.Fatal(err)
	}
	return cLayer, sLayer
}

func FuzzV6HandshakeClientPayloadParser(f *testing.F) {
	valid, err := marshalV6ClientHandshakePayload(v6ClientHandshakePayload{
		Network: "tcp",
		Target:  "127.0.0.1:22",
		Offer: sessionConfigOffer{
			ProtocolVersion:        6,
			ChunkSizeBytes:         256000,
			WindowSizeBytes:        8 << 20,
			MaxPollWorkers:         8,
			LongPollTimeout:        5 * time.Second,
			Modes:                  []string{"poll", "stream"},
			PadBody:                true,
			EncryptRequestMetadata: true,
		},
	})
	if err == nil {
		f.Add(valid)
	}
	f.Add([]byte{})
	f.Add([]byte{0x06, 0x00, 0xFF})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = unmarshalV6ClientHandshakePayload(data)
	})
}

func FuzzV6HandshakeServerPayloadParser(f *testing.F) {
	offer := sessionConfigOffer{
		ProtocolVersion:        6,
		ChunkSizeBytes:         256000,
		WindowSizeBytes:        8 << 20,
		MaxPollWorkers:         8,
		LongPollTimeout:        5 * time.Second,
		Modes:                  []string{"poll"},
		PadBody:                true,
		EncryptRequestMetadata: true,
	}
	valid, err := marshalV6ServerHandshakePayload(v6ServerHandshakePayload{
		Network:     "tcp",
		Target:      "127.0.0.1:22",
		ServerOffer: offer,
		Negotiated:  offer,
	})
	if err == nil {
		f.Add(valid)
	}
	f.Add([]byte{})
	f.Add([]byte{0x06, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = unmarshalV6ServerHandshakePayload(data)
	})
}

func FuzzV6RouteCapsuleParser(f *testing.F) {
	psk := [pskSize]byte{0x42, 0x43, 0x44}
	routeKey := deriveV6RouteKey(psk)
	sessionID := [16]byte{1, 2, 3, 4}
	endpoint := v6PollEndpointPath("/stream")
	if capsule, err := sealV6RouteCapsule(sessionID, http.MethodPost, endpoint, routeKey); err == nil {
		f.Add(capsule)
	}
	f.Add("")
	f.Add("not-valid-base64!")

	f.Fuzz(func(t *testing.T, encoded string) {
		_, _ = openV6RouteCapsule(encoded, http.MethodPost, endpoint, [][pskSize]byte{psk})
	})
}

func FuzzV6RecordLayerOpen(f *testing.F) {
	cLayer, _ := newFuzzV6RecordLayers(f)
	if valid, err := cLayer.Seal(v6RecordTypeData, []byte("seed")); err == nil {
		f.Add(valid)
	}
	f.Add([]byte{})
	f.Add(make([]byte, 64))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, sLayer := newFuzzV6RecordLayers(t)
		_, _, _ = sLayer.Open(data)
	})
}

func FuzzV6StreamOpenParser(f *testing.F) {
	cLayer, _ := newFuzzV6RecordLayers(f)
	id := [16]byte{0xA1, 0xB2}
	if valid, err := marshalV6StreamOpen(v6StreamOpen{ID: id, Role: v6StreamDownlink}); err == nil {
		f.Add(valid, "")
	}
	if hdr, err := encodeV6StreamOpenHeader(cLayer, id, v6StreamDownlink); err == nil {
		f.Add([]byte{}, hdr)
	}

	f.Fuzz(func(t *testing.T, raw []byte, hdr string) {
		_, _ = unmarshalV6StreamOpen(raw)
		_, sLayer := newFuzzV6RecordLayers(t)
		_, _ = decodeV6StreamOpenHeader(sLayer, hdr, v6StreamDownlink)
	})
}

func FuzzV6StreamRecordReader(f *testing.F) {
	cLayer, _ := newFuzzV6RecordLayers(f)
	var buf bytes.Buffer
	if err := writeV6StreamRecord(&buf, cLayer, v6RecordTypeData, []byte("stream-seed")); err == nil {
		f.Add(buf.Bytes())
	}
	f.Add([]byte{})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, sLayer := newFuzzV6RecordLayers(t)
		_, _, _ = readV6StreamRecord(bytes.NewReader(data), sLayer)
	})
}

// TestV6HTTPOnlyWireConfidentiality runs both v6 Poll and v6 Stream over
// cleartext HTTP through an observing proxy and asserts that credentials,
// routed target/network, session IDs, counters, legacy headers, and plaintext
// application payloads never appear anywhere on the HTTP wire.
func TestV6HTTPOnlyWireConfidentiality(t *testing.T) {
	const (
		wirePSK       = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
		secretTarget  = "confidential.target.internal:9443"
		sentinelToken = "CONFIDENTIAL_SENTINEL_DATA_12345"
	)

	type capturedExchange struct {
		method      string
		path        string
		rawQuery    string
		reqHeaders  http.Header
		reqBody     []byte
		respHeaders http.Header
		respBody    []byte
	}

	for _, mode := range []string{"poll", "stream"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			srv, err := NewServer(ServerConfig{
				Listen: "tcp://127.0.0.1:0",
				Path:   "/stream",
				PSK:    wirePSK,
				Handler: func(conn *XHTTPConn) {
					defer conn.Close()
					_, _ = io.Copy(conn, conn)
				},
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			go func() { _ = srv.ListenAndServe(ctx) }()
			defer srv.Close()

			var addr string
			for i := 0; i < 200 && addr == ""; i++ {
				if a := srv.Addr(); a != nil {
					addr = a.String()
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if addr == "" {
				t.Fatal("server did not bind")
			}

			originURL, _ := url.Parse("http://" + addr)
			var mu sync.Mutex
			var exchanges []capturedExchange

			proxy := httputil.NewSingleHostReverseProxy(originURL)
			proxy.FlushInterval = 5 * time.Millisecond
			proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
				w.WriteHeader(http.StatusBadGateway)
			}
			var proxyWG sync.WaitGroup
			proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxyWG.Add(1)
				defer proxyWG.Done()
				reqHeaders := r.Header.Clone()
				reqCapture := &captureReadCloser{ReadCloser: r.Body}
				if r.Body != nil {
					r.Body = reqCapture
				}
				rec := &wireCaptureResponseWriter{ResponseWriter: w}
				proxy.ServeHTTP(rec, r)
				mu.Lock()
				exchanges = append(exchanges, capturedExchange{
					method:      r.Method,
					path:        r.URL.Path,
					rawQuery:    r.URL.RawQuery,
					reqHeaders:  reqHeaders,
					reqBody:     reqCapture.bytes(),
					respHeaders: rec.Header().Clone(),
					respBody:    rec.bytes(),
				})
				mu.Unlock()
			}))
			defer proxyServer.Close()

			proxyURL, _ := url.Parse(proxyServer.URL + "/stream")
			conn, err := DialXHTTP(ctx, proxyURL, &DialConfig{
				Password:   wirePSK,
				Path:       "/stream",
				ALPN:       "h1",
				StreamMode: mode,
			}, secretTarget, "tcp")
			if err != nil {
				t.Fatalf("DialXHTTP(%s): %v", mode, err)
			}

			payload := bytes.Repeat([]byte(sentinelToken+"|"), 16)
			if _, err := conn.Write(payload); err != nil {
				conn.Close()
				t.Fatalf("write(%s): %v", mode, err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				conn.Close()
				t.Fatalf("read(%s): %v", mode, err)
			}
			if !bytes.Equal(got, payload) {
				conn.Close()
				t.Fatalf("echo mismatch in %s mode", mode)
			}
			_ = conn.Close()
			proxyWG.Wait()

			forbiddenLegacyHeaders := []string{
				"X-Auth-Token", "Proxy-Authorization", "X-Req-Id", "X-Req-Sig", "X-Body-Sig",
				"X-Route", "X-Net", "X-Seq", "X-Ack", "X-Pos", "X-Cursor", "X-Offset", "X-Trace",
			}
			sensitiveStrings := []string{
				wirePSK,
				secretTarget,
				"confidential.target.internal",
				sentinelToken,
			}

			mu.Lock()
			captured := append([]capturedExchange(nil), exchanges...)
			mu.Unlock()
			if len(captured) < 3 {
				t.Fatalf("expected >= 3 captured HTTP exchanges, got %d", len(captured))
			}

			for i, ex := range captured {
				for _, legacyHdr := range forbiddenLegacyHeaders {
					if ex.reqHeaders.Get(legacyHdr) != "" {
						t.Errorf("exchange %d (%s %s) leaked legacy header %s=%q", i, ex.method, ex.path, legacyHdr, ex.reqHeaders.Get(legacyHdr))
					}
					if ex.respHeaders.Get(legacyHdr) != "" {
						t.Errorf("exchange %d response (%s) leaked legacy header %s=%q", i, ex.path, legacyHdr, ex.respHeaders.Get(legacyHdr))
					}
				}

				var headerText strings.Builder
				for k, vals := range ex.reqHeaders {
					headerText.WriteString(k)
					headerText.WriteByte(':')
					headerText.WriteString(strings.Join(vals, ","))
					headerText.WriteByte('\n')
				}
				for k, vals := range ex.respHeaders {
					headerText.WriteString(k)
					headerText.WriteByte(':')
					headerText.WriteString(strings.Join(vals, ","))
					headerText.WriteByte('\n')
				}
				for _, needle := range sensitiveStrings {
					if strings.Contains(ex.rawQuery, needle) {
						t.Errorf("exchange %d query leaked %q: %q", i, needle, ex.rawQuery)
					}
					if strings.Contains(headerText.String(), needle) {
						t.Errorf("exchange %d headers leaked %q", i, needle)
					}
					if bytes.Contains(ex.reqBody, []byte(needle)) {
						t.Errorf("exchange %d (%s) request body leaked plaintext %q", i, ex.path, needle)
					}
					if bytes.Contains(ex.respBody, []byte(needle)) {
						t.Errorf("exchange %d (%s) response body leaked plaintext %q", i, ex.path, needle)
					}
				}
			}
		})
	}
}

type captureReadCloser struct {
	io.ReadCloser
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	if c.ReadCloser == nil {
		return 0, io.EOF
	}
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.buf.Write(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

func (c *captureReadCloser) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

type wireCaptureResponseWriter struct {
	http.ResponseWriter
	mu   sync.Mutex
	body bytes.Buffer
}

func (w *wireCaptureResponseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.body.Write(p)
	w.mu.Unlock()
	return w.ResponseWriter.Write(p)
}

func (w *wireCaptureResponseWriter) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.body.Bytes()...)
}

func (w *wireCaptureResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}
