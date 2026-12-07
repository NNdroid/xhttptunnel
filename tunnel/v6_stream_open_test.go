package tunnel

import (
	"errors"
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
}


func TestV6StreamOpenHeaderRequiresCanonicalBase64URL(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	value, err := encodeV6StreamOpenHeader(client, testV6StreamID(0x54), v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeV6StreamOpenHeader(server, value, v6StreamDownlink); err != nil {
		t.Fatalf("decode canonical header: %v", err)
	}
	if _, err := decodeV6StreamOpenHeader(server, value+"=", v6StreamDownlink); err == nil {
		t.Fatal("padded Base64URL stream-open header was accepted")
	}
}


func TestV6StreamOpenControlAcceptsConcurrentHTTPArrivalOrder(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	downlink, err := sealV6StreamOpen(client, testV6StreamID(0x61), v6StreamDownlink)
	if err != nil {
		t.Fatal(err)
	}
	uplink, err := sealV6StreamOpen(client, testV6StreamID(0x61), v6StreamUplink)
	if err != nil {
		t.Fatal(err)
	}

	// The two HTTP requests may be reordered by a CDN or HTTP/2 scheduler.
	// The shared Noise receive replay window must accept either arrival order.
	if _, err := openV6StreamOpen(server, uplink, v6StreamUplink); err != nil {
		t.Fatalf("open POST control record first: %v", err)
	}
	if _, err := openV6StreamOpen(server, downlink, v6StreamDownlink); err != nil {
		t.Fatalf("open GET control record second: %v", err)
	}
	if _, err := openV6StreamOpen(server, downlink, v6StreamDownlink); !errors.Is(err, errV6RecordReplay) {
		t.Fatalf("duplicate GET control record error = %v, want replay rejection", err)
	}
}
