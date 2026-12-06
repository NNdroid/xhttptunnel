package tunnel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	streamFrameAuthKeySize = 32
	streamFrameAuthTagSize = 16
)

var errStreamFrameAuthentication = errors.New("stream frame authentication failed")

type streamFrameKeys struct {
	clientToServer []byte
	serverToClient []byte
}

// deriveStreamFrameKeys binds directional frame keys to the authenticated
// PSK and immutable tunnel identity. Length-prefixing avoids ambiguous context
// concatenations (for example, ["ab", "c"] vs ["a", "bc"]).
func deriveStreamFrameKeys(psk, sessionID, network, target string) (streamFrameKeys, error) {
	if psk == "" || sessionID == "" || network == "" || target == "" {
		return streamFrameKeys{}, errors.New("stream frame authentication requires PSK, session ID, network and target")
	}
	info := make([]byte, 0, 128+len(sessionID)+len(network)+len(target))
	info = append(info, "xhttptunnel/stream-frame-auth/v1"...)
	for _, value := range []string{sessionID, network, target} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		info = append(info, length[:]...)
		info = append(info, value...)
	}
	derive := func(direction string) ([]byte, error) {
		// RFC 5869 HKDF-SHA256, one expand block (32 bytes). Keeping this
		// tiny implementation local avoids introducing a runtime dependency
		// solely for a fixed-length key derivation.
		extract := hmac.New(sha256.New, []byte("xhttptunnel/stream-frame-auth/salt/v1"))
		_, _ = extract.Write([]byte(psk))
		prk := extract.Sum(nil)
		infoWithDirection := append(append([]byte(nil), info...), []byte("/"+direction)...)
		expand := hmac.New(sha256.New, prk)
		_, _ = expand.Write(infoWithDirection)
		_, _ = expand.Write([]byte{1})
		return expand.Sum(nil)[:streamFrameAuthKeySize], nil
	}
	c2s, err := derive("client-to-server")
	if err != nil {
		return streamFrameKeys{}, err
	}
	s2c, err := derive("server-to-client")
	if err != nil {
		return streamFrameKeys{}, err
	}
	return streamFrameKeys{clientToServer: c2s, serverToClient: s2c}, nil
}

func streamFrameMAC(key, metadata, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(metadata)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)[:streamFrameAuthTagSize]
}

func appendStreamFrameMAC(frame, key []byte) ([]byte, error) {
	if len(key) != streamFrameAuthKeySize {
		return nil, errors.New("invalid stream frame authentication key")
	}
	if len(frame) < streamEnvelopeHeader {
		return nil, errCorruptStreamFrame
	}
	payloadLen := binary.BigEndian.Uint32(frame[16:20])
	padLen := int(binary.BigEndian.Uint16(frame[20:22]))
	if payloadLen != ^uint32(0) && payloadLen > uint32(maxStreamFramePayload) {
		return nil, errCorruptStreamFrame
	}
	payloadStart := streamEnvelopeHeader + padLen
	if payloadStart > len(frame) || payloadLen == ^uint32(0) && payloadStart != len(frame) || payloadLen != ^uint32(0) && uint64(payloadStart)+uint64(payloadLen) != uint64(len(frame)) {
		return nil, errCorruptStreamFrame
	}
	payload := []byte(nil)
	if payloadLen != ^uint32(0) {
		payload = frame[payloadStart:]
	}
	frame = append(frame, streamFrameMAC(key, frame[:streamEnvelopeHeader], payload)...)
	return frame, nil
}

func streamFrameBytesAuthenticatedInto(scratch []byte, seq, ack uint64, payload, key []byte) ([]byte, error) {
	if len(key) != streamFrameAuthKeySize {
		return nil, errors.New("invalid stream frame authentication key")
	}
	pad := padLenFor(streamEnvelopeHeader + len(payload) + streamFrameAuthTagSize)
	frame := streamFrameStorageWithTrailer(scratch, seq, ack, len(payload), pad, streamFrameAuthTagSize)
	if pad > 0 {
		if _, err := rand.Read(frame[streamEnvelopeHeader : streamEnvelopeHeader+pad]); err != nil {
			return nil, err
		}
	}
	copy(frame[streamEnvelopeHeader+pad:], payload)
	return appendStreamFrameMAC(frame, key)
}

func streamCloseFrameBytesAuthenticated(seq, ack uint64, key []byte) ([]byte, error) {
	if len(key) != streamFrameAuthKeySize {
		return nil, errors.New("invalid stream frame authentication key")
	}
	pad := padLenFor(streamEnvelopeHeader + streamFrameAuthTagSize)
	frame := streamFrameStorageWithTrailer(nil, seq, ack, 0, pad, streamFrameAuthTagSize)
	binary.BigEndian.PutUint32(frame[16:20], ^uint32(0))
	if pad > 0 {
		if _, err := rand.Read(frame[streamEnvelopeHeader : streamEnvelopeHeader+pad]); err != nil {
			return nil, err
		}
	}
	return appendStreamFrameMAC(frame, key)
}

// readStreamFrameAuthenticatedInto consumes and authenticates one complete
// frame. No frame metadata is returned to callers until the tag has verified.
// Padding bytes are intentionally excluded from the MAC; PadLen is included in
// the authenticated metadata, so padding cannot shift the payload boundary.
func readStreamFrameAuthenticatedInto(r io.Reader, scratch *[]byte, key []byte) (streamFrame, error) {
	if len(key) != streamFrameAuthKeySize {
		return streamFrame{}, errors.New("stream frame authentication key unavailable")
	}
	var meta [streamEnvelopeHeader]byte
	if _, err := io.ReadFull(r, meta[:]); err != nil {
		return streamFrame{}, err
	}
	payloadLen := binary.BigEndian.Uint32(meta[16:20])
	padLen := int(binary.BigEndian.Uint16(meta[20:22]))
	closed := payloadLen == ^uint32(0)
	if !closed && payloadLen > uint32(maxStreamFramePayload) {
		return streamFrame{}, fmt.Errorf("%w: payloadLen=%d", errCorruptStreamFrame, payloadLen)
	}
	if padLen > framePaddingBudget {
		return streamFrame{}, fmt.Errorf("%w: padLen=%d", errCorruptStreamFrame, padLen)
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return streamFrame{}, err
		}
	}
	var payload []byte
	if !closed && payloadLen > 0 {
		if cap(*scratch) < int(payloadLen) {
			*scratch = make([]byte, int(payloadLen))
		}
		payload = (*scratch)[:int(payloadLen)]
		if _, err := io.ReadFull(r, payload); err != nil {
			return streamFrame{}, err
		}
	}
	var tag [streamFrameAuthTagSize]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return streamFrame{}, err
	}
	expected := streamFrameMAC(key, meta[:], payload)
	if !hmac.Equal(tag[:], expected) {
		return streamFrame{}, fmt.Errorf("%w: %w", errCorruptStreamFrame, errStreamFrameAuthentication)
	}
	return streamFrame{
		seq: binary.BigEndian.Uint64(meta[0:8]), ack: binary.BigEndian.Uint64(meta[8:16]),
		closed: closed, data: payload,
	}, nil
}
