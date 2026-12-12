package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

type v6ShortWriter struct {
	buffer bytes.Buffer
	limit  int
}

func (w *v6ShortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		p = p[:w.limit]
	}
	return w.buffer.Write(p)
}

func TestV6StreamRecordReadsConcatenatedRecords(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	first, err := client.Seal(v6RecordTypeData, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.Seal(v6RecordTypeKeepalive, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}

	wire := append(append([]byte(nil), first...), second...)
	reader := bytes.NewReader(wire)
	for _, want := range []struct {
		recordType byte
		plaintext  string
	}{
		{v6RecordTypeData, "first"},
		{v6RecordTypeKeepalive, "second"},
	} {
		recordType, plaintext, err := readV6StreamRecord(reader, server)
		if err != nil {
			t.Fatal(err)
		}
		if recordType != want.recordType || string(plaintext) != want.plaintext {
			t.Fatalf("record = (%d, %q), want (%d, %q)", recordType, plaintext, want.recordType, want.plaintext)
		}
	}
	if _, _, err := readV6StreamRecord(reader, server); !errors.Is(err, io.EOF) {
		t.Fatalf("clean end of stream error = %v, want EOF", err)
	}
}

func TestV6StreamRecordDistinguishesTruncation(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	record, err := client.Seal(v6RecordTypeData, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	for name, wire := range map[string][]byte{
		"partial header":     record[:v6RecordHeaderSize-1],
		"partial ciphertext": record[:len(record)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := readV6StreamRecord(bytes.NewReader(wire), server); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("error = %v, want unexpected EOF", err)
			}
		})
	}
}

func TestV6StreamRecordRejectsInvalidLengthBeforeReadingBody(t *testing.T) {
	_, server := newV6RecordLayerPair(t)
	header := make([]byte, v6RecordHeaderSize)
	copy(header[:4], "XTV6")
	header[4] = 6
	header[5] = v6DirectionClientToServer
	header[6] = v6RecordTypeData
	binary.BigEndian.PutUint32(header[16:20], 0)
	if _, _, err := readV6StreamRecord(bytes.NewReader(header), server); !errors.Is(err, errV6StreamRecordLength) {
		t.Fatalf("error = %v, want invalid stream record length", err)
	}

	binary.BigEndian.PutUint32(header[16:20], v6MaxRecordSize+1)
	if _, _, err := readV6StreamRecord(bytes.NewReader(header), server); !errors.Is(err, errV6StreamRecordLength) {
		t.Fatalf("oversized record error = %v, want invalid stream record length", err)
	}
}

func TestV6StreamRecordWriterHandlesShortWrites(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	writer := &v6ShortWriter{limit: 3}
	if err := writeV6StreamRecord(writer, client, v6RecordTypeData, []byte("stream payload")); err != nil {
		t.Fatal(err)
	}
	recordType, plaintext, err := readV6StreamRecord(bytes.NewReader(writer.buffer.Bytes()), server)
	if err != nil {
		t.Fatal(err)
	}
	if recordType != v6RecordTypeData || string(plaintext) != "stream payload" {
		t.Fatalf("record = (%d, %q), want data %q", recordType, plaintext, "stream payload")
	}
}
