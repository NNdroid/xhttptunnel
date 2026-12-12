package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	v6HandshakePayloadVersion byte = 2
	v6HandshakeRoleClient     byte = 1
	v6HandshakeRoleServer     byte = 2
	v6HandshakeMaxTargetBytes      = 1024
)

var errV6HandshakePayload = errors.New("tunnel: invalid or non-canonical v6 handshake payload")

type v6ClientHandshakePayload struct {
	Network string
	Target  string
	Offer   sessionConfigOffer
}

type v6ServerHandshakePayload struct {
	Network     string
	Target      string
	ServerOffer sessionConfigOffer
	Negotiated  sessionConfigOffer
}

type v6PayloadReader struct {
	data []byte
	off  int
}

func (r *v6PayloadReader) take(size int) ([]byte, error) {
	if size < 0 || r.off > len(r.data)-size {
		return nil, errV6HandshakePayload
	}
	out := r.data[r.off : r.off+size]
	r.off += size
	return out, nil
}

func (r *v6PayloadReader) u8() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *v6PayloadReader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *v6PayloadReader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *v6PayloadReader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

func validateV6Target(target string) error {
	if target == "" || len(target) > v6HandshakeMaxTargetBytes || !utf8.ValidString(target) {
		return errV6HandshakePayload
	}
	for _, r := range target {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return errV6HandshakePayload
		}
	}
	return nil
}

func v6NetworkCode(network string) (byte, error) {
	switch network {
	case "tcp":
		return 1, nil
	case "udp":
		return 2, nil
	default:
		return 0, errV6HandshakePayload
	}
}

func v6NetworkName(code byte) (string, error) {
	switch code {
	case 1:
		return "tcp", nil
	case 2:
		return "udp", nil
	default:
		return "", errV6HandshakePayload
	}
}

func validateV6SessionOffer(offer sessionConfigOffer) error {
	if offer.ProtocolVersion != 6 {
		return fmt.Errorf("%w: protocol version must be 6", errV6HandshakePayload)
	}
	if !offer.EncryptRequestMetadata {
		return fmt.Errorf("%w: encrypted request metadata is mandatory in v6", errV6HandshakePayload)
	}
	legacy := offer
	legacy.ProtocolVersion = offeredProtoVersion
	if err := validateSessionOffer(legacy); err != nil {
		return fmt.Errorf("%w: %v", errV6HandshakePayload, err)
	}
	return nil
}

func appendV6SessionOffer(dst []byte, offer sessionConfigOffer) ([]byte, error) {
	if err := validateV6SessionOffer(offer); err != nil {
		return nil, err
	}
	var fixed [19]byte
	binary.BigEndian.PutUint32(fixed[0:4], uint32(offer.ChunkSizeBytes))
	binary.BigEndian.PutUint64(fixed[4:12], uint64(offer.WindowSizeBytes))
	binary.BigEndian.PutUint16(fixed[12:14], uint16(offer.MaxPollWorkers))
	binary.BigEndian.PutUint32(fixed[14:18], uint32(offer.LongPollTimeout/time.Millisecond))
	fixed[18] = byte(len(offer.Modes))
	dst = append(dst, fixed[:]...)
	for _, mode := range offer.Modes {
		switch mode {
		case "stream":
			dst = append(dst, 1)
		case "poll":
			dst = append(dst, 2)
		default:
			return nil, errV6HandshakePayload
		}
	}
	var flags uint16
	if offer.PadBody {
		flags |= 1
	}
	if offer.EncryptRequestMetadata {
		flags |= 2
	}
	var flagBytes [2]byte
	binary.BigEndian.PutUint16(flagBytes[:], flags)
	dst = append(dst, flagBytes[:]...)
	return dst, nil
}

func readV6SessionOffer(r *v6PayloadReader) (sessionConfigOffer, error) {
	var offer sessionConfigOffer
	chunk, err := r.u32()
	if err != nil {
		return offer, err
	}
	window, err := r.u64()
	if err != nil {
		return offer, err
	}
	workers, err := r.u16()
	if err != nil {
		return offer, err
	}
	timeoutMS, err := r.u32()
	if err != nil {
		return offer, err
	}
	modeCount, err := r.u8()
	if err != nil || modeCount == 0 || modeCount > 2 {
		return offer, errV6HandshakePayload
	}
	offer.ProtocolVersion = 6
	offer.ChunkSizeBytes = int(chunk)
	if window > uint64(^uint64(0)>>1) {
		return offer, errV6HandshakePayload
	}
	offer.WindowSizeBytes = int64(window)
	offer.MaxPollWorkers = int(workers)
	offer.LongPollTimeout = time.Duration(timeoutMS) * time.Millisecond
	for i := byte(0); i < modeCount; i++ {
		mode, err := r.u8()
		if err != nil {
			return offer, err
		}
		switch mode {
		case 1:
			offer.Modes = append(offer.Modes, "stream")
		case 2:
			offer.Modes = append(offer.Modes, "poll")
		default:
			return offer, errV6HandshakePayload
		}
	}
	flags, err := r.u16()
	if err != nil || flags&^uint16(3) != 0 {
		return offer, errV6HandshakePayload
	}
	offer.PadBody = flags&1 != 0
	offer.EncryptRequestMetadata = flags&2 != 0
	if err := validateV6SessionOffer(offer); err != nil {
		return sessionConfigOffer{}, err
	}
	return offer, nil
}

func appendV6HandshakeHeader(dst []byte, role byte, network, target string) ([]byte, error) {
	if role != v6HandshakeRoleClient && role != v6HandshakeRoleServer {
		return nil, errV6HandshakePayload
	}
	if err := validateV6Target(target); err != nil {
		return nil, err
	}
	networkCode, err := v6NetworkCode(network)
	if err != nil {
		return nil, err
	}
	dst = append(dst, "XHP6"...)
	dst = append(dst, v6HandshakePayloadVersion, role, 0, 6, networkCode)
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(target)))
	dst = append(dst, size[:]...)
	dst = append(dst, target...)
	return dst, nil
}

func readV6HandshakeHeader(r *v6PayloadReader, expectedRole byte) (string, string, error) {
	magic, err := r.take(4)
	if err != nil || !bytes.Equal(magic, []byte("XHP6")) {
		return "", "", errV6HandshakePayload
	}
	version, err := r.u8()
	if err != nil || version != v6HandshakePayloadVersion {
		return "", "", errV6HandshakePayload
	}
	role, err := r.u8()
	if err != nil || role != expectedRole {
		return "", "", errV6HandshakePayload
	}
	proto, err := r.u16()
	if err != nil || proto != 6 {
		return "", "", errV6HandshakePayload
	}
	networkCode, err := r.u8()
	if err != nil {
		return "", "", err
	}
	network, err := v6NetworkName(networkCode)
	if err != nil {
		return "", "", err
	}
	targetLen, err := r.u16()
	if err != nil || targetLen == 0 || targetLen > v6HandshakeMaxTargetBytes {
		return "", "", errV6HandshakePayload
	}
	targetBytes, err := r.take(int(targetLen))
	if err != nil {
		return "", "", err
	}
	target := string(targetBytes)
	if err := validateV6Target(target); err != nil {
		return "", "", err
	}
	return network, target, nil
}

func marshalV6ClientHandshakePayload(payload v6ClientHandshakePayload) ([]byte, error) {
	out, err := appendV6HandshakeHeader(nil, v6HandshakeRoleClient, payload.Network, payload.Target)
	if err != nil {
		return nil, err
	}
	out, err = appendV6SessionOffer(out, payload.Offer)
	if err != nil {
		return nil, err
	}
	if len(out) > v6NoiseMaxPayload {
		return nil, errV6HandshakePayload
	}
	return out, nil
}

func unmarshalV6ClientHandshakePayload(data []byte) (v6ClientHandshakePayload, error) {
	var payload v6ClientHandshakePayload
	if len(data) == 0 || len(data) > v6NoiseMaxPayload {
		return payload, errV6HandshakePayload
	}
	r := &v6PayloadReader{data: data}
	payload.Network, payload.Target, _ = readV6HandshakeHeader(r, v6HandshakeRoleClient)
	if payload.Network == "" {
		return v6ClientHandshakePayload{}, errV6HandshakePayload
	}
	offer, err := readV6SessionOffer(r)
	if err != nil || r.off != len(data) {
		return v6ClientHandshakePayload{}, errV6HandshakePayload
	}
	payload.Offer = offer
	canonical, err := marshalV6ClientHandshakePayload(payload)
	if err != nil || !bytes.Equal(canonical, data) {
		return v6ClientHandshakePayload{}, errV6HandshakePayload
	}
	return payload, nil
}

func marshalV6ServerHandshakePayload(payload v6ServerHandshakePayload) ([]byte, error) {
	out, err := appendV6HandshakeHeader(nil, v6HandshakeRoleServer, payload.Network, payload.Target)
	if err != nil {
		return nil, err
	}
	out, err = appendV6SessionOffer(out, payload.ServerOffer)
	if err != nil {
		return nil, err
	}
	if len(payload.Negotiated.Modes) != 1 {
		return nil, errV6HandshakePayload
	}
	out, err = appendV6SessionOffer(out, payload.Negotiated)
	if err != nil {
		return nil, err
	}
	if len(out) > v6NoiseMaxPayload {
		return nil, errV6HandshakePayload
	}
	return out, nil
}

func unmarshalV6ServerHandshakePayload(data []byte) (v6ServerHandshakePayload, error) {
	var payload v6ServerHandshakePayload
	if len(data) == 0 || len(data) > v6NoiseMaxPayload {
		return payload, errV6HandshakePayload
	}
	r := &v6PayloadReader{data: data}
	payload.Network, payload.Target, _ = readV6HandshakeHeader(r, v6HandshakeRoleServer)
	if payload.Network == "" {
		return v6ServerHandshakePayload{}, errV6HandshakePayload
	}
	serverOffer, err := readV6SessionOffer(r)
	if err != nil {
		return v6ServerHandshakePayload{}, errV6HandshakePayload
	}
	negotiated, err := readV6SessionOffer(r)
	if err != nil || len(negotiated.Modes) != 1 || r.off != len(data) {
		return v6ServerHandshakePayload{}, errV6HandshakePayload
	}
	payload.ServerOffer = serverOffer
	payload.Negotiated = negotiated
	canonical, err := marshalV6ServerHandshakePayload(payload)
	if err != nil || !bytes.Equal(canonical, data) {
		return v6ServerHandshakePayload{}, errV6HandshakePayload
	}
	return payload, nil
}

func negotiateV6SessionConfig(client, server sessionConfigOffer) (negotiatedSessionConfig, error) {
	if err := validateV6SessionOffer(client); err != nil {
		return negotiatedSessionConfig{}, err
	}
	if err := validateV6SessionOffer(server); err != nil {
		return negotiatedSessionConfig{}, err
	}
	client.ProtocolVersion = offeredProtoVersion
	server.ProtocolVersion = offeredProtoVersion
	config, err := negotiateSessionConfig(client, server)
	if err != nil {
		return negotiatedSessionConfig{}, err
	}
	config.ProtocolVersion = 6
	return config, nil
}

func validateV6ServerHandshakeAnswer(client v6ClientHandshakePayload, answer v6ServerHandshakePayload) (negotiatedSessionConfig, error) {
	if client.Network != answer.Network || client.Target != answer.Target {
		return negotiatedSessionConfig{}, errV6HandshakePayload
	}
	if err := validateV6SessionOffer(client.Offer); err != nil {
		return negotiatedSessionConfig{}, err
	}
	expected, err := negotiateV6SessionConfig(client.Offer, answer.ServerOffer)
	if err != nil {
		return negotiatedSessionConfig{}, err
	}
	expectedOffer := configAsOffer(expected)
	expectedOffer.ProtocolVersion = 6
	if !equalV6SessionOffers(expectedOffer, answer.Negotiated) {
		return negotiatedSessionConfig{}, errV6HandshakePayload
	}
	return expected, nil
}

func equalV6SessionOffers(a, b sessionConfigOffer) bool {
	if a.ProtocolVersion != b.ProtocolVersion ||
		a.ChunkSizeBytes != b.ChunkSizeBytes ||
		a.WindowSizeBytes != b.WindowSizeBytes ||
		a.MaxPollWorkers != b.MaxPollWorkers ||
		a.LongPollTimeout != b.LongPollTimeout ||
		a.PadBody != b.PadBody || a.EncryptRequestMetadata != b.EncryptRequestMetadata || len(a.Modes) != len(b.Modes) {
		return false
	}
	for i := range a.Modes {
		if a.Modes[i] != b.Modes[i] {
			return false
		}
	}
	return true
}
