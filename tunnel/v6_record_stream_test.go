package tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

func TestV6RecordStreamWritesBoundedRecordsAndReassembles(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	var wire bytes.Buffer
	writer, err := newV6RecordStream(bytes.NewReader(nil), &wire, clientLayer)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("v6-stream-data"), v6MaxRecordPayload/14+2)
	n, err := writer.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) {
		t.Fatalf("Write() = %d, want %d", n, len(payload))
	}

	reader, err := newV6RecordStream(bytes.NewReader(wire.Bytes()), io.Discard, serverLayer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadAll() error = %v, want unexpected EOF without authenticated Close", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("reassembled payload length = %d, want %d", len(got), len(payload))
	}
}

func TestV6RecordStreamKeepaliveAndAuthenticatedHalfClose(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	var wire bytes.Buffer
	if err := writeV6StreamRecord(&wire, serverLayer, v6RecordTypeKeepalive, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeV6StreamRecord(&wire, serverLayer, v6RecordTypeData, []byte("final")); err != nil {
		t.Fatal(err)
	}
	if err := writeV6StreamRecord(&wire, serverLayer, v6RecordTypeClose, nil); err != nil {
		t.Fatal(err)
	}

	stream, err := newV6RecordStream(bytes.NewReader(wire.Bytes()), io.Discard, clientLayer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "final" {
		t.Fatalf("ReadAll() = %q, want final", got)
	}
	if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after authenticated Close = %v, want EOF", err)
	}
}

func TestV6RecordStreamCloseWriteIsOrderedAndIdempotent(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	var wire bytes.Buffer
	stream, err := newV6RecordStream(bytes.NewReader(nil), &wire, clientLayer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("before-close")); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after CloseWrite = %v, want net.ErrClosed", err)
	}

	reader, err := newV6RecordStream(bytes.NewReader(wire.Bytes()), io.Discard, serverLayer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("ReadAll() error = %v, want clean authenticated EOF", err)
	}
	if string(got) != "before-close" {
		t.Fatalf("received %q, want bytes preceding Close", got)
	}
}

func TestV6RecordStreamRejectsTruncatedUnderlyingBody(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	record, err := clientLayer.Seal(v6RecordTypeData, []byte("partial"))
	if err != nil {
		t.Fatal(err)
	}
	stream, err := newV6RecordStream(bytes.NewReader(record[:len(record)-1]), io.Discard, serverLayer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Read(make([]byte, 32)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Read() error = %v, want unexpected EOF", err)
	}
}

func TestV6RecordStreamLatchesAuthenticationFailure(t *testing.T) {
	clientLayer, serverLayer := newV6RecordLayerPair(t)
	bad, err := clientLayer.Seal(v6RecordTypeData, []byte("must-not-leak"))
	if err != nil {
		t.Fatal(err)
	}
	bad[len(bad)-1] ^= 0x80
	good, err := clientLayer.Seal(v6RecordTypeData, []byte("later-record"))
	if err != nil {
		t.Fatal(err)
	}
	wire := append(bad, good...)

	stream, err := newV6RecordStream(bytes.NewReader(wire), io.Discard, serverLayer)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := stream.Read(buf); n != 0 || !errors.Is(err, errV6RecordMalformed) {
		t.Fatalf("first Read() = (%d, %v), want authentication failure without plaintext", n, err)
	}
	if n, err := stream.Read(buf); n != 0 || !errors.Is(err, errV6RecordMalformed) {
		t.Fatalf("second Read() = (%d, %v), want latched authentication failure", n, err)
	}
}


type v6CloseTrackingWriter struct {
	bytes.Buffer
	closed bool
}

func (w *v6CloseTrackingWriter) Close() error {
	w.closed = true
	return nil
}

func TestV6RecordStreamCloseWriteClosesRequestBodyWriter(t *testing.T) {
	client, _ := newV6RecordLayerPair(t)
	writer := &v6CloseTrackingWriter{}
	stream, err := newV6RecordStream(bytes.NewReader(nil), writer, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !writer.closed {
		t.Fatal("CloseWrite did not close the streaming request body writer")
	}
	if _, err := stream.Write([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after CloseWrite = %v, want net.ErrClosed", err)
	}
}


type v6CloseErrorWriter struct {
	bytes.Buffer
	err error
}

func (w *v6CloseErrorWriter) Close() error {
	return w.err
}

func TestV6RecordStreamCloseWritePreservesCloseError(t *testing.T) {
	client, _ := newV6RecordLayerPair(t)
	want := errors.New("request body close failed")
	writer := &v6CloseErrorWriter{err: want}
	stream, err := newV6RecordStream(bytes.NewReader(nil), writer, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); !errors.Is(err, want) {
		t.Fatalf("first CloseWrite() = %v, want %v", err, want)
	}
	if err := stream.CloseWrite(); !errors.Is(err, want) {
		t.Fatalf("second CloseWrite() = %v, want the same close error %v", err, want)
	}
}
