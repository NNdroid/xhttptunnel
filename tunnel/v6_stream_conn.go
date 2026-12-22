package tunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// newV6StreamXHTTPConn binds the v6 Noise record session to one persistent
// GET/POST pair. There is deliberately no stream resume: loss of either HTTP
// direction tears down this connection and its session rather than reusing a
// key/nonce space with ambiguous delivery state.
func newV6StreamXHTTPConn(
	ctx context.Context,
	session *V6Session,
	local, remote net.Addr,
	lg *zap.Logger,
) (*XHTTPConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if session == nil || session.recordLayer == nil || session.Info().Mode != "stream" {
		return nil, fmt.Errorf("tunnel: v6 session did not negotiate Stream mode")
	}
	recordLayer := session.recordLayer

	streamID, err := generateV6SessionID()
	if err != nil {
		return nil, err
	}
	makeOpenHeader := func(role v6StreamRole) (string, error) {
		payload, err := marshalV6StreamOpen(v6StreamOpen{ID: streamID, Role: role})
		if err != nil {
			return "", err
		}
		record, err := session.SealRecord(V6RecordControl, payload)
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(record), nil
	}
	getOpen, err := makeOpenHeader(v6StreamDownlink)
	if err != nil {
		return nil, err
	}
	postOpen, err := makeOpenHeader(v6StreamUplink)
	if err != nil {
		return nil, err
	}
	streamPath := v6StreamEndpointPath(session.basePath)
	getEndpoint, err := v6HandshakeURL(session.origin, streamPath, http.MethodGet, session.sessionID, session.routeKey)
	if err != nil {
		return nil, err
	}
	postEndpoint, err := v6HandshakeURL(session.origin, streamPath, http.MethodPost, session.sessionID, session.routeKey)
	if err != nil {
		return nil, err
	}

	httpClient := *session.httpClient
	httpClient.Timeout = 0
	httpClient.Jar = nil
	httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	pumpCtx, cancelPump := context.WithCancel(ctx)
	pipeReader, pipeWriter := io.Pipe()
	vc := newMeekVirtualConn(session.Info().SessionID, local, remote, lg)
	window := int(session.Info().WindowSizeBytes)
	if window <= 0 {
		window = defaultWindowBytes
	}
	vc.writeBuf = newReliableBuffer(window)
	vc.setReceiveWindow(window)

	getRequest, err := http.NewRequestWithContext(pumpCtx, http.MethodGet, getEndpoint, nil)
	if err != nil {
		cancelPump()
		_ = pipeReader.Close()
		_ = pipeWriter.Close()
		session.CloseLocal()
		return nil, err
	}
	getRequest.Header.Set("Accept", "application/octet-stream")
	getRequest.Header.Set("Accept-Encoding", "identity")
	getRequest.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	getRequest.Header.Set(v6StreamOpenHeader, getOpen)
	if session.hostOverride != "" {
		getRequest.Host = session.hostOverride
	}

	postRequest, err := http.NewRequestWithContext(pumpCtx, http.MethodPost, postEndpoint, pipeReader)
	if err != nil {
		cancelPump()
		_ = pipeReader.Close()
		_ = pipeWriter.Close()
		session.CloseLocal()
		return nil, err
	}
	postRequest.ContentLength = -1
	postRequest.Header.Set("Content-Type", "application/octet-stream")
	postRequest.Header.Set("Accept", "*/*")
	postRequest.Header.Set("Accept-Encoding", "identity")
	postRequest.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	postRequest.Header.Set(v6StreamOpenHeader, postOpen)
	if session.hostOverride != "" {
		postRequest.Host = session.hostOverride
	}

	type responseResult struct {
		response *http.Response
		err      error
	}
	getResult := make(chan responseResult, 1)
	getResultConsumed := false
	go func() {
		response, err := httpClient.Do(getRequest)
		getResult <- responseResult{response: response, err: err}
	}()

	// Start the upload request before waiting for the GET hello. The pipe keeps
	// the POST body open while the GET response proves that both directions
	// reached the origin and were paired.
	postResult := make(chan responseResult, 1)
	go func() {
		response, err := httpClient.Do(postRequest)
		postResult <- responseResult{response: response, err: err}
	}()

	failSetup := func(setupErr error, response *http.Response) (*XHTTPConn, error) {
		cancelPump()
		_ = pipeWriter.CloseWithError(setupErr)
		_ = pipeReader.CloseWithError(setupErr)
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		if !getResultConsumed {
			go func() {
				result := <-getResult
				if result.response != nil && result.response.Body != nil {
					_ = result.response.Body.Close()
				}
			}()
		}
		go func() {
			result := <-postResult
			if result.response != nil && result.response.Body != nil {
				_ = result.response.Body.Close()
			}
		}()
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = session.CloseContext(closeCtx)
		cancel()
		return nil, setupErr
	}

	var getResponse *http.Response
	select {
	case result := <-getResult:
		getResultConsumed = true
		if result.err != nil {
			return failSetup(fmt.Errorf("tunnel: v6 Stream GET: %w", result.err), nil)
		}
		getResponse = result.response
	case <-ctx.Done():
		return failSetup(ctx.Err(), nil)
	}
	if getResponse == nil || getResponse.StatusCode != http.StatusOK ||
		!strings.Contains(strings.ToLower(getResponse.Header.Get("Cache-Control")), "no-store") {
		status := 0
		if getResponse != nil {
			status = getResponse.StatusCode
		}
		if status == http.StatusGone || status == http.StatusNotFound {
			return failSetup(fmt.Errorf("%w: v6 Stream GET rejected (HTTP %d)", errServerSessionGone, status), getResponse)
		}
		return failSetup(fmt.Errorf("tunnel: v6 Stream GET rejected (HTTP %d)", status), getResponse)
	}
	mediaType, params, mediaErr := mime.ParseMediaType(getResponse.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/octet-stream" || len(params) != 0 {
		return failSetup(errors.New("tunnel: v6 Stream GET returned an invalid content type"), getResponse)
	}

	recordType, plaintext, err := readV6StreamRecord(getResponse.Body, recordLayer)
	if err != nil {
		return failSetup(fmt.Errorf("tunnel: v6 Stream hello: %w", err), getResponse)
	}
	if recordType != v6RecordTypeData {
		return failSetup(errV6RecordType, getResponse)
	}
	hello, err := unmarshalV6PollEnvelope(plaintext)
	if err != nil || len(hello.Payload) != 0 {
		return failSetup(errors.New("tunnel: invalid v6 Stream hello envelope"), getResponse)
	}

	var ackedByServer atomic.Uint64
	var remoteClosed atomic.Bool
	var closeSent atomic.Bool
	var fatalOnce sync.Once
	var wg sync.WaitGroup
	done := make(chan struct{})

	fatal := func(fatalErr error) {
		if fatalErr == nil {
			return
		}
		fatalOnce.Do(func() {
			vc.setCloseErr(fatalErr)
			cancelPump()
			_ = getResponse.Body.Close()
			_ = pipeWriter.CloseWithError(fatalErr)
			_ = pipeReader.CloseWithError(fatalErr)
			_ = vc.Close()
		})
	}

	// The session context owns both HTTP directions. Cancelling it must also
	// close the pipe endpoints and response body: in particular, an HTTP/1
	// POST can otherwise keep the pump group alive while its request body is
	// still waiting on the pipe, leaving application Read blocked until its
	// deadline. Route this through fatal so Err records the cancellation cause
	// and all transports converge on the same teardown.
	parentCancelDone := make(chan struct{})
	stopParentCancel := context.AfterFunc(ctx, func() {
		defer close(parentCancelDone)
		if err := ctx.Err(); err != nil {
			// Record the terminal error before waking Read. requestClose would
			// make Read return EOF immediately, racing the asynchronous fatal
			// path and exposing an unannotated EOF to the caller.
			fatal(fmt.Errorf("tunnel: v6 Stream context: %w", err))
		}
	})
	sendClose := func() error {
		if !closeSent.CompareAndSwap(false, true) {
			return nil
		}
		if err := writeV6SessionStreamRecord(pipeWriter, session, V6RecordClose, nil); err != nil {
			return err
		}
		return pipeWriter.Close()
	}

	chunkSize := session.Info().ChunkSizeBytes
	if chunkSize <= 0 || chunkSize > v6MaxPollPayload {
		chunkSize = v6MaxPollPayload
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if pumpCtx.Err() != nil {
				return
			}
			recordType, plaintext, readErr := readV6StreamRecord(getResponse.Body, session.recordLayer)
			if readErr != nil {
				if pumpCtx.Err() == nil {
					if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
						fatal(fmt.Errorf("%w: tunnel: v6 Stream downlink: %w", errServerSessionGone, readErr))
					} else {
						fatal(fmt.Errorf("tunnel: v6 Stream downlink: %w", readErr))
					}
				}
				return
			}
			switch recordType {
			case v6RecordTypeData:
				envelope, decodeErr := unmarshalV6PollEnvelope(plaintext)
				if decodeErr != nil || envelope.Retry || len(envelope.Payload) > chunkSize {
					fatal(errors.New("tunnel: malformed v6 Stream downlink envelope"))
					return
				}
				previousAck := ackedByServer.Load()
				if envelope.Ack < previousAck || !vc.writeBuf.validAck(envelope.Ack) {
					fatal(errors.New("tunnel: invalid v6 Stream uplink acknowledgement"))
					return
				}
				if envelope.Ack > previousAck {
					ackedByServer.Store(envelope.Ack)
					vc.writeBuf.acknowledge(envelope.Ack)
				}
				if len(envelope.Payload) > 0 {
					if _, err := vc.PutReadDataContextStrict(pumpCtx, envelope.Seq, envelope.Payload); err != nil {
						if pumpCtx.Err() == nil {
							fatal(fmt.Errorf("tunnel: accept v6 Stream downlink: %w", err))
						}
						return
					}
				}
				vc.updateActive()
			case v6RecordTypeKeepalive:
				if len(plaintext) != 0 {
					fatal(errV6RecordMalformed)
					return
				}
				vc.updateActive()
			case v6RecordTypeClose:
				if len(plaintext) != 0 {
					fatal(errV6RecordMalformed)
					return
				}
				remoteClosed.Store(true)
				vc.requestPeerClose()
				return
			default:
				fatal(errV6RecordType)
				return
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		var dispatchSeq uint64
		var lastAckSent uint64
		lastKeepalive := time.Now()
		for {
			if pumpCtx.Err() != nil {
				return
			}
			if remoteClosed.Load() {
				if err := sendClose(); err != nil && pumpCtx.Err() == nil {
					fatal(fmt.Errorf("tunnel: close v6 Stream uplink: %w", err))
				}
				return
			}

			remoteAck := ackedByServer.Load()
			if dispatchSeq < remoteAck {
				dispatchSeq = remoteAck
			}
			ack := vc.consumedUpSeq()
			payload, seq, pooled := vc.writeBuf.GetSlice(remoteAck, dispatchSeq, chunkSize)
			if len(payload) > 0 {
				owned := append([]byte(nil), payload...)
				if pooled != nil {
					safelyPutSendBuf(pooled)
				}
				plain, marshalErr := marshalV6PollEnvelope(V6PollEnvelope{
					Seq: seq, Ack: ack, Payload: owned,
				})
				if marshalErr != nil {
					fatal(marshalErr)
					return
				}
				if err := writeV6SessionStreamRecord(pipeWriter, session, V6RecordData, plain); err != nil {
					if pumpCtx.Err() == nil {
						fatal(fmt.Errorf("tunnel: write v6 Stream uplink: %w", err))
					}
					return
				}
				dispatchSeq = seq + uint64(len(owned))
				lastAckSent = ack
				lastKeepalive = time.Now()
				vc.updateActive()
				continue
			}
			if pooled != nil {
				safelyPutSendBuf(pooled)
			}
			if vc.closePending() {
				if err := sendClose(); err != nil && pumpCtx.Err() == nil {
					fatal(fmt.Errorf("tunnel: close v6 Stream uplink: %w", err))
				}
				return
			}
			if ack != lastAckSent || time.Since(lastKeepalive) >= streamUplinkKeepalive {
				plain, marshalErr := marshalV6PollEnvelope(V6PollEnvelope{Seq: dispatchSeq, Ack: ack})
				if marshalErr != nil {
					fatal(marshalErr)
					return
				}
				if err := writeV6SessionStreamRecord(pipeWriter, session, V6RecordData, plain); err != nil {
					if pumpCtx.Err() == nil {
						fatal(fmt.Errorf("tunnel: write v6 Stream ACK: %w", err))
					}
					return
				}
				lastAckSent = ack
				lastKeepalive = time.Now()
				continue
			}
			streamWait(pumpCtx, vc, time.Until(lastKeepalive.Add(streamUplinkKeepalive)))
		}
	}()

	// The POST response may arrive only after the upload body closes on h1, or
	// earlier on a duplex h2/h3 path. Drain it either way so the HTTP request
	// goroutine and its transport resources have one clear owner.
	wg.Add(1)
	go func() {
		defer wg.Done()
		result := <-postResult
		if result.err != nil {
			if pumpCtx.Err() == nil {
				fatal(fmt.Errorf("tunnel: v6 Stream POST: %w", result.err))
			}
			return
		}
		if result.response == nil {
			if pumpCtx.Err() == nil {
				fatal(errors.New("tunnel: v6 Stream POST returned no response"))
			}
			return
		}
		response := result.response
		if response.StatusCode != http.StatusOK ||
			!strings.Contains(strings.ToLower(response.Header.Get("Cache-Control")), "no-store") {
			_ = response.Body.Close()
			if pumpCtx.Err() == nil {
				if response.StatusCode == http.StatusGone || response.StatusCode == http.StatusNotFound {
					fatal(fmt.Errorf("%w: v6 Stream POST rejected (HTTP %d)", errServerSessionGone, response.StatusCode))
				} else {
					fatal(fmt.Errorf("tunnel: v6 Stream POST rejected (HTTP %d)", response.StatusCode))
				}
			}
			return
		}
		_, drainErr := io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if drainErr != nil && pumpCtx.Err() == nil {
			fatal(fmt.Errorf("tunnel: drain v6 Stream POST response: %w", drainErr))
		}
	}()

	go func() {
		wg.Wait()
		// pumpCtx is cancelled automatically when the parent context is
		// cancelled, so the pumps can finish before the AfterFunc callback
		// starts. In that window Stop may still return true and suppress the
		// callback; publish the parent cancellation synchronously before
		// stopping it so the terminal cause cannot be lost.
		if err := ctx.Err(); err != nil {
			// fatal stores closeErr before it closes the virtual connection,
			// so a concurrent Read cannot observe EOF without its cause.
			fatal(fmt.Errorf("tunnel: v6 Stream context: %w", err))
		}
		if !stopParentCancel() {
			<-parentCancelDone
		}
		_ = vc.Close()
		session.CloseLocal()
		close(done)
	}()

	closer := func() error {
		vc.requestClose()
		select {
		case <-done:
		case <-time.After(streamCloseGrace):
			cancelPump()
			_ = getResponse.Body.Close()
			_ = pipeWriter.CloseWithError(io.ErrClosedPipe)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				vc.setCloseErr(errors.New("tunnel: v6 Stream pumps did not stop"))
			}
		}
		_ = vc.Close()
		session.CloseLocal()
		closeErr := vc.getCloseErr()
		// Context cancellation is exposed through Err/Read, but it is not a
		// failure of the explicit Close operation itself.
		if errors.Is(closeErr, context.Canceled) {
			return nil
		}
		return closeErr
	}
	return newRawXHTTPConn(vc, vc, closer, local, remote, vc), nil
}

func writeV6SessionStreamRecord(writer io.Writer, session *V6Session, recordType V6RecordType, plaintext []byte) error {
	record, err := session.SealRecord(recordType, plaintext)
	if err != nil {
		return err
	}
	for len(record) > 0 {
		n, writeErr := writer.Write(record)
		if n < 0 || n > len(record) {
			return io.ErrShortWrite
		}
		record = record[n:]
		if writeErr != nil {
			return writeErr
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
