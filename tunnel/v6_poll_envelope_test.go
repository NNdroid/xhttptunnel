package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestV6PollEnvelopeCanonicalRoundTrip(t *testing.T) {
	want := V6PollEnvelope{
		Seq:     0x0102030405060708,
		Ack:     0x1112131415161718,
		Payload: []byte("authenticated poll payload"),
	}
	wire, err := marshalV6PollEnvelope(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unmarshalV6PollEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.Seq != want.Seq || got.Ack != want.Ack || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("round trip mismatch: got=%+v want=%+v", got, want)
	}
	if string(wire[:4]) != "XVP6" || wire[4] != v6PollEnvelopeVersion {
		t.Fatalf("unexpected envelope prefix: %x", wire[:5])
	}
}

func TestV6PollEnvelopeRejectsNonCanonicalInputs(t *testing.T) {
	valid, err := marshalV6PollEnvelope(V6PollEnvelope{Seq: 1, Ack: 2, Payload: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"truncated":      valid[:len(valid)-1],
		"trailing":       append(append([]byte(nil), valid...), 0),
		"magic":          append([]byte(nil), valid...),
		"version":        append([]byte(nil), valid...),
		"flags":          append([]byte(nil), valid...),
		"reserved":       append([]byte(nil), valid...),
		"payload length": append([]byte(nil), valid...),
	}
	cases["magic"][0] ^= 1
	cases["version"][4]++
	cases["flags"][5] = 2
	cases["reserved"][6] = 1
	binary.BigEndian.PutUint32(cases["payload length"][24:28], 2)
	for name, wire := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := unmarshalV6PollEnvelope(wire); !errors.Is(err, errV6PollEnvelope) {
				t.Fatalf("error = %v, want %v", err, errV6PollEnvelope)
			}
		})
	}
}

func TestV6PollEnvelopeRetryFlagRoundTrip(t *testing.T) {
	wire, err := marshalV6PollEnvelope(V6PollEnvelope{
		Seq: 17, Ack: 23, Retry: true, Payload: []byte("retry"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if wire[5] != v6PollEnvelopeRetryFlag {
		t.Fatalf("retry flag byte = %d, want %d", wire[5], v6PollEnvelopeRetryFlag)
	}
	got, err := unmarshalV6PollEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Retry || got.Seq != 17 || got.Ack != 23 || string(got.Payload) != "retry" {
		t.Fatalf("retry envelope mismatch: %+v", got)
	}
}

func TestV6PollEnvelopeRejectsOversizedPayload(t *testing.T) {
	_, err := marshalV6PollEnvelope(V6PollEnvelope{Payload: make([]byte, v6MaxPollPayload+1)})
	if !errors.Is(err, errV6PollEnvelope) {
		t.Fatalf("oversized payload error = %v, want %v", err, errV6PollEnvelope)
	}
}

func TestV6PollEnvelopeIsProtectedByRecordLayer(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	clientSession := newV6ClientSession(
		clientLayer,
		negotiatedSessionConfig{ProtocolVersion: 6},
		[16]byte{0xA5},
		"example.com:443",
		"tcp",
		nil,
		"",
		"/tunnel",
		"",
		nil,
	)
	clientRecord, err := clientSession.SealPoll(1234, 5678, []byte("client payload"))
	if err != nil {
		t.Fatal(err)
	}
	recordType, plaintext, err := serverLayer.Open(clientRecord)
	if err != nil {
		t.Fatal(err)
	}
	if recordType != v6RecordTypeData {
		t.Fatalf("client record type = %d, want Data", recordType)
	}
	envelope, err := unmarshalV6PollEnvelope(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Seq != 1234 || envelope.Ack != 5678 || string(envelope.Payload) != "client payload" {
		t.Fatalf("unexpected authenticated client poll envelope: %+v", envelope)
	}

	serverEnvelope := V6PollEnvelope{Seq: 5678, Ack: 1234, Payload: []byte("server payload")}
	serverPlaintext, err := marshalV6PollEnvelope(serverEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	serverRecord, err := serverLayer.Seal(v6RecordTypeData, serverPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := clientSession.OpenPoll(serverRecord)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Seq != serverEnvelope.Seq || opened.Ack != serverEnvelope.Ack ||
		!bytes.Equal(opened.Payload, serverEnvelope.Payload) {
		t.Fatalf("unexpected authenticated server poll envelope: %+v", opened)
	}
}


func FuzzV6PollEnvelopeParser(f *testing.F) {
	valid, err := marshalV6PollEnvelope(V6PollEnvelope{
		Seq: 0x0102030405060708, Ack: 0x1112131415161718,
		Payload: []byte("authenticated poll payload"),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("XVP6"))
	f.Add(make([]byte, v6PollEnvelopeHeaderSize))
	f.Add(append([]byte(nil), valid[:len(valid)-1]...))

	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > v6MaxRecordSize {
			t.Skip()
		}
		got, err := unmarshalV6PollEnvelope(wire)
		if err != nil {
			return
		}
		encoded, err := marshalV6PollEnvelope(got)
		if err != nil {
			t.Fatalf("marshal accepted envelope: %v", err)
		}
		roundTrip, err := unmarshalV6PollEnvelope(encoded)
		if err != nil {
			t.Fatalf("unmarshal canonical round trip: %v", err)
		}
		if roundTrip.Seq != got.Seq || roundTrip.Ack != got.Ack ||
			roundTrip.Retry != got.Retry || !bytes.Equal(roundTrip.Payload, got.Payload) {
			t.Fatalf("round trip mismatch: got=%+v roundTrip=%+v", got, roundTrip)
		}
	})
}
