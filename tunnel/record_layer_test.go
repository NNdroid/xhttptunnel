package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
)

func newV6RecordLayerPair(t *testing.T) (*v6RecordLayer, *v6RecordLayer) {
	t.Helper()
	psk := [pskSize]byte{1, 2, 3, 4}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newV6NoiseHandshakeState(psk, prologue, false)
	if err != nil {
		t.Fatal(err)
	}
	message1, _, err := writeV6NoiseHandshakeMessage(client, []byte("client"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(server, message1, false); err != nil {
		t.Fatal(err)
	}
	message2, serverStates, err := writeV6NoiseHandshakeMessage(server, []byte("server"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, clientStates, err := readV6NoiseHandshakeMessage(client, message2, true); err != nil {
		t.Fatal(err)
	} else {
		var sessionID [16]byte
		sessionID[0] = 0xA5
		clientLayer, err := newV6RecordLayer(clientStates.Send, clientStates.Receive, sessionID, v6DirectionClientToServer, v6DirectionServerToClient)
		if err != nil {
			t.Fatal(err)
		}
		serverLayer, err := newV6RecordLayer(serverStates.Send, serverStates.Receive, sessionID, v6DirectionServerToClient, v6DirectionClientToServer)
		if err != nil {
			t.Fatal(err)
		}
		return clientLayer, serverLayer
	}
	return nil, nil
}

func TestV6RecordLayerRoundTripAndReplay(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	record, err := client.Seal(v6RecordTypeData, []byte("secret tunnel payload"))
	if err != nil {
		t.Fatal(err)
	}
	recordType, plaintext, err := server.Open(record)
	if err != nil {
		t.Fatal(err)
	}
	if recordType != v6RecordTypeData || string(plaintext) != "secret tunnel payload" {
		t.Fatalf("unexpected opened record: type=%d payload=%q", recordType, plaintext)
	}
	if _, _, err := server.Open(record); !errors.Is(err, errV6RecordReplay) {
		t.Fatalf("duplicate record error = %v, want replay error", err)
	}
}

func TestV6RecordLayerAuthenticatesHeaderAndSession(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	record, err := client.Seal(v6RecordTypeData, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), record...)
	tampered[6] = v6RecordTypeControl
	if _, _, err := server.Open(tampered); err == nil {
		t.Fatal("record type tampering was accepted")
	}
	tampered = append([]byte(nil), record...)
	tampered[8] ^= 1
	if _, _, err := server.Open(tampered); err == nil {
		t.Fatal("sequence tampering was accepted")
	}
	tampered = append([]byte(nil), record...)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := server.Open(tampered); err == nil {
		t.Fatal("ciphertext tampering was accepted")
	}
	if _, _, err := server.Open(record); err != nil {
		t.Fatalf("failed authentication poisoned replay state: %v", err)
	}
}

func TestV6RecordLayerAcceptsAuthenticatedReordering(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	records := make([][]byte, 3)
	for i := range records {
		record, err := client.Seal(v6RecordTypeData, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		records[i] = record
	}
	for _, i := range []int{2, 0, 1} {
		_, plaintext, err := server.Open(records[i])
		if err != nil || !bytes.Equal(plaintext, []byte{byte(i)}) {
			t.Fatalf("out-of-order record %d: plaintext=%v err=%v", i, plaintext, err)
		}
	}
}

func TestV6RecordLayerConcurrentSendAndDuplicateReceive(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	const count = 512
	records := make(chan []byte, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(value byte) {
			defer wg.Done()
			record, err := client.Seal(v6RecordTypeData, []byte{value})
			if err != nil {
				t.Errorf("Seal: %v", err)
				return
			}
			records <- record
		}(byte(i))
	}
	wg.Wait()
	close(records)

	seen := make(map[uint64]bool, count)
	all := make([][]byte, 0, count)
	for record := range records {
		sequence := binary.BigEndian.Uint64(record[8:16])
		if seen[sequence] {
			t.Fatalf("duplicate send sequence %d", sequence)
		}
		seen[sequence] = true
		all = append(all, record)
	}
	if len(seen) != count {
		t.Fatalf("got %d unique sequences, want %d", len(seen), count)
	}

	// The same authenticated record may be submitted concurrently, but only
	// one caller is allowed to commit and observe its plaintext.
	var successes atomic.Int32
	var duplicates atomic.Int32
	record := all[0]
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := server.Open(record)
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, errV6RecordReplay):
				duplicates.Add(1)
			default:
				t.Errorf("Open duplicate race: %v", err)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || duplicates.Load() != 31 {
		t.Fatalf("duplicate race: successes=%d duplicates=%d", successes.Load(), duplicates.Load())
	}
}

func TestReplayWindowShiftAndBounds(t *testing.T) {
	var window replayWindow
	window.commit(0)
	window.commit(63)
	window.commit(64)
	if window.mayAccept(0) || window.mayAccept(63) || window.mayAccept(64) {
		t.Fatal("committed sequence reported as acceptable")
	}
	window.commit(v6RecordWindowBits + 64)
	if window.mayAccept(0) {
		t.Fatal("sequence outside replay window was accepted")
	}
	if !window.mayAccept(v6RecordWindowBits + 64 - 1) {
		t.Fatal("newer unseen sequence inside replay window was rejected")
	}
}

func TestV6RecordLayerRejectsWrongDirectionAndMalformedHeader(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	record, err := client.Seal(v6RecordTypeData, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), record...)
	tampered[5] = v6DirectionServerToClient
	if _, _, err := server.Open(tampered); err == nil {
		t.Fatal("wrong direction accepted")
	}
	if _, _, err := server.Open(record[:len(record)-1]); err == nil {
		t.Fatal("truncated record accepted")
	}
	tampered = append([]byte(nil), record...)
	binary.BigEndian.PutUint32(tampered[16:20], 1)
	if _, _, err := server.Open(tampered); err == nil {
		t.Fatal("invalid ciphertext length accepted")
	}
}

func TestV6RecordLayerBindsSessionIDAndRejectsExhaustion(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	record, err := client.Seal(v6RecordTypeData, []byte("session-bound"))
	if err != nil {
		t.Fatal(err)
	}
	server.sessionID[0] ^= 0xFF
	if _, _, err := server.Open(record); err == nil {
		t.Fatal("record authenticated under a different session ID")
	}
	server.sessionID[0] ^= 0xFF
	if _, _, err := server.Open(record); err != nil {
		t.Fatalf("failed session-context authentication poisoned replay state: %v", err)
	}

	client.sendSeq.Store(math.MaxUint64)
	if _, err := client.Seal(v6RecordTypeData, []byte("must not wrap")); !errors.Is(err, errV6RecordExhausted) {
		t.Fatalf("send sequence exhaustion error = %v", err)
	}
}
