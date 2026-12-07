package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
)

const (
	v6StreamOpenVersion byte = 1
	v6StreamOpenSize         = 24
)

type v6StreamOpen struct {
	ID   [16]byte
	Role v6StreamRole
}

func marshalV6StreamOpen(open v6StreamOpen) ([]byte, error) {
	if open.ID == ([16]byte{}) || (open.Role != v6StreamDownlink && open.Role != v6StreamUplink) {
		return nil, errV6StreamRole
	}
	out := make([]byte, v6StreamOpenSize)
	copy(out[:4], "XVS6")
	out[4] = v6StreamOpenVersion
	out[5] = byte(open.Role)
	binary.BigEndian.PutUint16(out[6:8], 0)
	copy(out[8:], open.ID[:])
	return out, nil
}

func unmarshalV6StreamOpen(data []byte) (v6StreamOpen, error) {
	var open v6StreamOpen
	if len(data) != v6StreamOpenSize || !bytes.Equal(data[:4], []byte("XVS6")) ||
		data[4] != v6StreamOpenVersion || binary.BigEndian.Uint16(data[6:8]) != 0 {
		return open, errV6StreamRole
	}
	open.Role = v6StreamRole(data[5])
	copy(open.ID[:], data[8:])
	if open.ID == ([16]byte{}) || (open.Role != v6StreamDownlink && open.Role != v6StreamUplink) {
		return v6StreamOpen{}, errV6StreamRole
	}
	canonical, err := marshalV6StreamOpen(open)
	if err != nil || !bytes.Equal(canonical, data) {
		return v6StreamOpen{}, errV6StreamRole
	}
	return open, nil
}

// sealV6StreamOpen protects the per-request role and generation identifier
// inside a Control record. The HTTP handler must not trust a cleartext header
// or query parameter to choose a stream direction or generation.
func sealV6StreamOpen(layer *v6RecordLayer, id [16]byte, role v6StreamRole) ([]byte, error) {
	if layer == nil {
		return nil, errV6RecordMalformed
	}
	payload, err := marshalV6StreamOpen(v6StreamOpen{ID: id, Role: role})
	if err != nil {
		return nil, err
	}
	return layer.Seal(v6RecordTypeControl, payload)
}

// openV6StreamOpen authenticates the complete Control record before exposing
// its role or generation identifier to the stream coordinator.
func openV6StreamOpen(layer *v6RecordLayer, record []byte, expectedRole v6StreamRole) ([16]byte, error) {
	var zero [16]byte
	if layer == nil {
		return zero, errV6RecordMalformed
	}
	recordType, plaintext, err := layer.Open(record)
	if err != nil {
		return zero, err
	}
	if recordType != v6RecordTypeControl {
		return zero, errV6RecordType
	}
	open, err := unmarshalV6StreamOpen(plaintext)
	if err != nil || open.Role != expectedRole {
		return zero, errV6StreamRole
	}
	return open.ID, nil
}

const v6StreamOpenHeader = "X-V6-Stream-Open"

func encodeV6StreamOpenHeader(layer *v6RecordLayer, id [16]byte, role v6StreamRole) (string, error) {
	record, err := sealV6StreamOpen(layer, id, role)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(record), nil
}

func decodeV6StreamOpenHeader(layer *v6RecordLayer, value string, expectedRole v6StreamRole) ([16]byte, error) {
	var zero [16]byte
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(v6RecordHeaderSize+v6RecordTagSize+v6StreamOpenSize) {
		return zero, errV6StreamRole
	}
	record, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(record) != value {
		return zero, errV6StreamRole
	}
	if len(record) != v6RecordHeaderSize+v6RecordTagSize+v6StreamOpenSize {
		return zero, errV6StreamRole
	}
	return openV6StreamOpen(layer, record, expectedRole)
}
