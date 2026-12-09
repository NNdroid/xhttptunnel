package tunnel

import (
	"bytes"
	"testing"
)

func TestReadV6HTTPBodyContentLengthAndStreamingFallback(t *testing.T) {
	want := []byte("authenticated-record-body")
	known, err := readV6HTTPBody(bytes.NewReader(want), int64(len(want)), len(want))
	if err != nil || !bytes.Equal(known, want) {
		t.Fatalf("known-length body = %q, err %v", known, err)
	}
	unknown, err := readV6HTTPBody(bytes.NewReader(want), -1, len(want))
	if err != nil || !bytes.Equal(unknown, want) {
		t.Fatalf("unknown-length body = %q, err %v", unknown, err)
	}
	if _, err := readV6HTTPBody(bytes.NewReader(want[:len(want)-1]), int64(len(want)), len(want)); err == nil {
		t.Fatal("short known-length body was accepted")
	}
	if _, err := readV6HTTPBody(bytes.NewReader(want), int64(len(want)+1), len(want)); err == nil {
		t.Fatal("declared body above the limit was accepted")
	}
	if _, err := readV6HTTPBody(bytes.NewReader(append(append([]byte(nil), want...), 0)), -1, len(want)); err == nil {
		t.Fatal("unknown-length body above the limit was accepted")
	}
}
