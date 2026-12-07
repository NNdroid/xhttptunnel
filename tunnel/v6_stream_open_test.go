package tunnel

import (
	"bytes"
	"testing"
)

func TestV6StreamOpenControlRoundTrip(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	id := testV6StreamID(0x51)
	record, err := sealV6StreamOpen(client, id, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openV6StreamOpen(server, record, v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Fatalf("stream ID = %x, want %x", got, id)
	}
}

func TestV6StreamOpenControlRejectsWrongRoleAndRecordType(t *testing.T) {
	t.Run("wrong authenticated role", func(t *testing.T) {
		client, server := newV6RecordLayerPair(t)
		record, err := sealV6StreamOpen(client, testV6StreamID(0x52), v6StreamUplink)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openV6StreamOpen(server, record, v6StreamDownlink); err != errV6StreamRole {
			t.Fatalf("error = %v, want %v", err, errV6StreamRole)
		}
	})

	t.Run("non-control record", func(t *testing.T) {
		client, server := newV6RecordLayerPair(t)
		record, err := client.Seal(v6RecordTypeData, []byte("not a stream open"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openV6StreamOpen(server, record, v6StreamUplink); err != errV6RecordType {
			t.Fatalf("error = %v, want %v", err, errV6RecordType)
		}
	})
}

func TestV6StreamOpenControlRejectsNonCanonicalPayload(t *testing.T) {
	open := v6StreamOpen{ID: testV6StreamID(0x53), Role: v6StreamDownlink}
	payload, err := marshalV6StreamOpen(open)
	if err != nil {
		t.Fatal(err)
	}
	payload[7] = 1
	if _, err := unmarshalV6StreamOpen(payload); err == nil {
		t.Fatal("non-zero reserved bits were accepted")
	}
	payload[7] = 0
	payload[5] = 0xff
	if _, err := unmarshalV6StreamOpen(payload); err == nil {
		t.Fatal("unknown stream role was accepted")
	}
	if bytes.Equal(payload, nil) {
		t.Fatal("test payload unexpectedly empty")
	}
}
