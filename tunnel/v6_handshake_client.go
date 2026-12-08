package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

var errV6HandshakeHTTP = errors.New("tunnel: v6 HTTP handshake failed")

// performV6NoiseHandshakeHTTP performs the two-message Noise exchange and
// sends the mandatory first AEAD key-confirmation record. It never retries
// through the legacy HMAC/session-config endpoint.
func performV6NoiseHandshakeHTTP(
	ctx context.Context,
	client *http.Client,
	origin string,
	basePath string,
	encodedPSK string,
	target string,
	network string,
	offer sessionConfigOffer,
) (*v6RecordLayer, negotiatedSessionConfig, [16]byte, error) {
	return performV6NoiseHandshakeHTTPWithHost(ctx, client, origin, basePath, encodedPSK, target, network, offer, "")
}

func performV6NoiseHandshakeHTTPWithHost(
	ctx context.Context,
	client *http.Client,
	origin string,
	basePath string,
	encodedPSK string,
	target string,
	network string,
	offer sessionConfigOffer,
	hostOverride string,
) (*v6RecordLayer, negotiatedSessionConfig, [16]byte, error) {
	if ctx == nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, errV6HandshakeHTTP
	}
	if client == nil {
		client = http.DefaultClient
	}
	httpClient := *client
	httpClient.Jar = nil
	httpClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	psk, err := decodePSK(encodedPSK)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	sessionID, err := generateV6SessionID()
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	offer.ProtocolVersion = 6
	clientPayload := v6ClientHandshakePayload{Network: network, Target: target, Offer: offer}
	payloadBytes, err := marshalV6ClientHandshakePayload(clientPayload)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	handshakePath := v6HandshakeEndpointPath(basePath)
	prologue, err := buildV6NoisePrologue(v6NoiseContext{SessionID: sessionID, Path: handshakePath})
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	handshakeState, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	message1, _, err := writeV6NoiseHandshakeMessage(handshakeState, payloadBytes, true)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	handshakeURL, err := v6HandshakeURL(origin, handshakePath, http.MethodPost, sessionID, deriveV6RouteKey(psk))
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	response, err := postV6HandshakeBodyWithHost(ctx, &httpClient, handshakeURL, message1, hostOverride)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	answerBytes, err := readV6HandshakeResponse(response, http.StatusOK, v6NoiseMaxMessage, true)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	if len(answerBytes) < 48 {
		return nil, negotiatedSessionConfig{}, [16]byte{}, fmt.Errorf("%w: handshake response is too short", errV6HandshakeHTTP)
	}
	serverPayloadBytes, clientStates, err := readV6NoiseHandshakeMessage(handshakeState, answerBytes, true)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	serverPayload, err := unmarshalV6ServerHandshakePayload(serverPayloadBytes)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	negotiated, err := validateV6ServerHandshakeAnswer(clientPayload, serverPayload)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	recordLayer, err := newV6RecordLayer(
		clientStates.Send, clientStates.Receive, sessionID,
		v6DirectionClientToServer, v6DirectionServerToClient,
	)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	confirmation, err := recordLayer.Seal(v6RecordTypeKeyConfirm, []byte(v6KeyConfirmPayload))
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	confirmURL, err := v6HandshakeURL(origin, v6ConfirmEndpointPath(basePath), http.MethodPost, sessionID, deriveV6RouteKey(psk))
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	confirmResponse, err := postV6HandshakeBodyWithHost(ctx, &httpClient, confirmURL, confirmation, hostOverride)
	if err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	if _, err := readV6HandshakeResponse(confirmResponse, http.StatusNoContent, 0, false); err != nil {
		return nil, negotiatedSessionConfig{}, [16]byte{}, err
	}
	return recordLayer, negotiated, sessionID, nil
}

func v6HandshakeURL(origin, endpointPath, method string, sessionID [16]byte, routeKey v6RouteKey) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || endpointPath == "" ||
		(method != http.MethodGet && method != http.MethodPost) {
		return "", errV6HandshakeHTTP
	}
	capsule, err := sealV6RouteCapsule(sessionID, method, endpointPath, routeKey)
	if err != nil {
		return "", err
	}
	u.Path = endpointPath
	u.RawPath = ""
	query := url.Values{}
	query.Set(saltParam, capsule)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func postV6HandshakeBody(ctx context.Context, client *http.Client, endpointURL string, body []byte) (*http.Response, error) {
	return postV6HandshakeBodyWithHost(ctx, client, endpointURL, body, "")
}

func postV6HandshakeBodyWithHost(ctx context.Context, client *http.Client, endpointURL string, body []byte, hostOverride string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(body))
	if err != nil {
		return nil, errV6HandshakeHTTP
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	if hostOverride != "" {
		req.Host = hostOverride
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: HTTP request failed: %v", errV6HandshakeHTTP, err)
	}
	return resp, nil
}

func readV6HandshakeResponse(resp *http.Response, status, maxBody int, requireOctetStream bool) ([]byte, error) {
	if resp == nil {
		return nil, errV6HandshakeHTTP
	}
	defer resp.Body.Close()
	if resp.StatusCode != status || !strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") {
		return nil, fmt.Errorf("%w: unexpected HTTP status %d (want %d)", errV6HandshakeHTTP, resp.StatusCode, status)
	}
	if requireOctetStream {
		mediaType, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/octet-stream" || len(params) != 0 {
			return nil, fmt.Errorf("%w: unexpected handshake content type %q", errV6HandshakeHTTP, resp.Header.Get("Content-Type"))
		}
	}
	if resp.ContentLength > int64(maxBody) {
		return nil, fmt.Errorf("%w: handshake response exceeds %d bytes", errV6HandshakeHTTP, maxBody)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
	if err != nil || len(body) > maxBody ||
		(resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength) {
		return nil, fmt.Errorf("%w: invalid handshake response body", errV6HandshakeHTTP)
	}
	return body, nil
}
