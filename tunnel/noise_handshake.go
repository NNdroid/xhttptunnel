package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/flynn/noise"
)

const (
	v6NoiseProtocolName = "Noise_NNpsk0_25519_ChaChaPoly_SHA256"
	v6NoiseMaxMessage   = 4096
	v6NoiseMaxPayload   = 2048
	v6NoiseMaxPathBytes = 1024
)

var (
	errInvalidNoisePrologue = errors.New("tunnel: invalid v6 Noise prologue context")
	errInvalidNoiseMessage  = errors.New("tunnel: invalid or oversized v6 Noise handshake message")
	errV6NoiseHandshakeAuth = errors.New("tunnel: v6 Noise handshake authentication failed")
)

type v6NoiseContext struct {
	SessionID [16]byte
	Path      string
}

// buildV6NoisePrologue creates the unique canonical prologue shared by both
// peers. Every field is length-prefixed with an unsigned big-endian uint16;
// no map serialization or optional-field omission is permitted.
func buildV6NoisePrologue(ctx v6NoiseContext) ([]byte, error) {
	if ctx.Path == "" || len(ctx.Path) > v6NoiseMaxPathBytes ||
		!utf8.ValidString(ctx.Path) || !strings.HasPrefix(ctx.Path, "/") ||
		strings.ContainsAny(ctx.Path, "?#%\\\x00") || strings.Contains(ctx.Path, "//") {
		return nil, errInvalidNoisePrologue
	}
	for _, segment := range strings.Split(ctx.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, errInvalidNoisePrologue
		}
	}

	fields := [][]byte{
		[]byte("xhttptunnel/v6/noise-prologue"),
		[]byte{0, 6}, // uint16 protocol generation
		[]byte(v6NoiseProtocolName),
		ctx.SessionID[:],
		[]byte(ctx.Path),
		[]byte("client"),
		[]byte("server"),
		[]byte("xhttp"),
	}
	var out []byte
	for _, field := range fields {
		if len(field) > 0xffff {
			return nil, errInvalidNoisePrologue
		}
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(field)))
		out = append(out, size[:]...)
		out = append(out, field...)
	}
	return out, nil
}

// newV6NoiseHandshakeState constructs one side of the exact v6 Noise
// construction. The caller must create a fresh state for every handshake;
// states are single-use and must never be shared between sessions.
func newV6NoiseHandshakeState(psk [pskSize]byte, prologue []byte, initiator bool) (*noise.HandshakeState, error) {
	if len(prologue) == 0 || len(prologue) > v6NoiseMaxMessage {
		return nil, errInvalidNoisePrologue
	}
	return noise.NewHandshakeState(noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:               noise.HandshakeNN,
		Initiator:             initiator,
		Prologue:              append([]byte(nil), prologue...),
		PresharedKey:          append([]byte(nil), psk[:]...),
		PresharedKeyPlacement: 0,
	})
}

// v6NoiseTransportStates maps Noise's Split() outputs to local send/receive
// directions. Noise always returns initiator->responder first, responder->
// initiator second, regardless of which side completed the handshake.
type v6NoiseTransportStates struct {
	Send    *noise.CipherState
	Receive *noise.CipherState
}

func mapV6NoiseTransportStates(first, second *noise.CipherState, initiator bool) (v6NoiseTransportStates, error) {
	if first == nil || second == nil {
		return v6NoiseTransportStates{}, fmt.Errorf("tunnel: v6 Noise handshake did not complete")
	}
	if initiator {
		return v6NoiseTransportStates{Send: first, Receive: second}, nil
	}
	return v6NoiseTransportStates{Send: second, Receive: first}, nil
}

// writeV6NoiseHandshakeMessage bounds payload size before handing it to the
// Noise implementation. A successful final message returns transport states.
func writeV6NoiseHandshakeMessage(state *noise.HandshakeState, payload []byte, initiator bool) ([]byte, v6NoiseTransportStates, error) {
	if state == nil || len(payload) > v6NoiseMaxPayload {
		return nil, v6NoiseTransportStates{}, errInvalidNoiseMessage
	}
	message, first, second, err := state.WriteMessage(nil, payload)
	if err != nil || len(message) == 0 || len(message) > v6NoiseMaxMessage {
		return nil, v6NoiseTransportStates{}, errInvalidNoiseMessage
	}
	states, err := mapV6NoiseTransportStates(first, second, initiator)
	if err != nil {
		return message, v6NoiseTransportStates{}, nil
	}
	return message, states, nil
}

// readV6NoiseHandshakeMessage rejects malformed sizes before the Noise parser
// allocates or processes attacker-controlled message data.
func readV6NoiseHandshakeMessage(state *noise.HandshakeState, message []byte, initiator bool) ([]byte, v6NoiseTransportStates, error) {
	if state == nil || len(message) < 48 || len(message) > v6NoiseMaxMessage {
		return nil, v6NoiseTransportStates{}, errInvalidNoiseMessage
	}
	payload, first, second, err := state.ReadMessage(nil, message)
	if err != nil || len(payload) > v6NoiseMaxPayload {
		return nil, v6NoiseTransportStates{}, errInvalidNoiseMessage
	}
	states, err := mapV6NoiseTransportStates(first, second, initiator)
	if err != nil {
		return payload, v6NoiseTransportStates{}, nil
	}
	return payload, states, nil
}

// generateV6SessionID creates a fresh opaque 128-bit session identifier.
func generateV6SessionID() ([16]byte, error) {
	var sessionID [16]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return [16]byte{}, fmt.Errorf("tunnel: generate v6 session ID: %w", err)
	}
	return sessionID, nil
}

// readV6NoiseHandshakeMessageWithPSKSet tries every configured server key
// before deciding whether the initiator's first message authenticated. It
// deliberately does not return the matching key index or stop at first match.
func readV6NoiseHandshakeMessageWithPSKSet(keys [][pskSize]byte, prologue, message []byte) (*noise.HandshakeState, []byte, error) {
	if len(keys) == 0 || len(keys) > maxPSKKeyringEntries {
		return nil, nil, errInvalidPSKSet
	}
	if len(prologue) == 0 || len(prologue) > v6NoiseMaxMessage ||
		len(message) < 48 || len(message) > v6NoiseMaxMessage {
		return nil, nil, errInvalidNoiseMessage
	}

	seen := make(map[[pskSize]byte]struct{}, len(keys))
	for _, key := range keys {
		if _, exists := seen[key]; exists {
			return nil, nil, errInvalidPSKSet
		}
		seen[key] = struct{}{}
	}

	var matchedState *noise.HandshakeState
	var matchedPayload []byte
	matches := 0
	for _, key := range keys {
		state, err := newV6NoiseHandshakeState(key, prologue, false)
		if err != nil {
			return nil, nil, err
		}
		payload, _, err := readV6NoiseHandshakeMessage(state, message, false)
		if err == nil {
			matches++
			matchedState = state
			matchedPayload = append(matchedPayload[:0], payload...)
		}
	}
	if matches != 1 {
		return nil, nil, errV6NoiseHandshakeAuth
	}
	return matchedState, matchedPayload, nil
}
