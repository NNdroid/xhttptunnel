package tunnel

import (
	"encoding/binary"
	"errors"
)

const (
	v6PollEnvelopeHeaderSize = 28
	v6PollEnvelopeVersion    = 1
	v6PollEnvelopeRetryFlag  = 1 << 0
	v6MaxPollPayload         = v6MaxRecordPayload - v6PollEnvelopeHeaderSize
)

var errV6PollEnvelope = errors.New("tunnel: malformed v6 poll envelope")

// V6PollEnvelope carries byte-stream offsets inside an authenticated v6 Data
// record. Seq and Ack are stream offsets, never AEAD nonces. Retry asks the
// server to rewind downlink dispatch to Ack after an earlier HTTP response
// may have been lost.
type V6PollEnvelope struct {
	Seq     uint64
	Ack     uint64
	Retry   bool
	Payload []byte
	// Closed is set only when OpenPoll authenticates a peer Close record;
	// it is not part of the serialized XVP6 envelope.
	Closed bool
}

func marshalV6PollEnvelope(envelope V6PollEnvelope) ([]byte, error) {
	if len(envelope.Payload) > v6MaxPollPayload {
		return nil, errV6PollEnvelope
	}
	wire := make([]byte, v6PollEnvelopeHeaderSize+len(envelope.Payload))
	copy(wire[:4], "XVP6")
	wire[4] = v6PollEnvelopeVersion
	if envelope.Retry {
		wire[5] = v6PollEnvelopeRetryFlag
	}
	// Bytes 6-7 are reserved and must remain zero.
	binary.BigEndian.PutUint64(wire[8:16], envelope.Seq)
	binary.BigEndian.PutUint64(wire[16:24], envelope.Ack)
	binary.BigEndian.PutUint32(wire[24:28], uint32(len(envelope.Payload)))
	copy(wire[v6PollEnvelopeHeaderSize:], envelope.Payload)
	return wire, nil
}

func unmarshalV6PollEnvelope(wire []byte) (V6PollEnvelope, error) {
	if len(wire) < v6PollEnvelopeHeaderSize ||
		string(wire[:4]) != "XVP6" ||
		wire[4] != v6PollEnvelopeVersion ||
		wire[5]&^byte(v6PollEnvelopeRetryFlag) != 0 ||
		wire[6] != 0 || wire[7] != 0 {
		return V6PollEnvelope{}, errV6PollEnvelope
	}
	payloadLen := uint64(binary.BigEndian.Uint32(wire[24:28]))
	if payloadLen > v6MaxPollPayload ||
		payloadLen != uint64(len(wire)-v6PollEnvelopeHeaderSize) {
		return V6PollEnvelope{}, errV6PollEnvelope
	}
	return V6PollEnvelope{
		Seq:     binary.BigEndian.Uint64(wire[8:16]),
		Ack:     binary.BigEndian.Uint64(wire[16:24]),
		Retry:   wire[5]&v6PollEnvelopeRetryFlag != 0,
		Payload: wire[v6PollEnvelopeHeaderSize:],
	}, nil
}
