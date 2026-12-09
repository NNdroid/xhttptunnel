package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/flynn/noise"
)

type blockingV6RecordCipher struct {
	noise.Cipher
	blockSequence uint64
	entered       chan struct{}
	release       chan struct{}
}

func (c *blockingV6RecordCipher) Decrypt(out []byte, sequence uint64, ad, ciphertext []byte) ([]byte, error) {
	if sequence == c.blockSequence {
		close(c.entered)
		<-c.release
	}
	return c.Cipher.Decrypt(out, sequence, ad, ciphertext)
}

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

func TestV6RecordLayerConcurrentOutOfOrderReceive(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	const count = 512
	records := make([][]byte, count)
	for i := range records {
		record, err := client.Seal(v6RecordTypeData, []byte{byte(i), byte(i >> 8)})
		if err != nil {
			t.Fatal(err)
		}
		records[i] = record
	}

	start := make(chan struct{})
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i, record := range records {
		wg.Add(1)
		go func(i int, record []byte) {
			defer wg.Done()
			<-start
			recordType, plaintext, err := server.Open(record)
			if err != nil {
				errs <- fmt.Errorf("Open sequence %d: %w", i, err)
				return
			}
			if recordType != v6RecordTypeData || !bytes.Equal(plaintext, []byte{byte(i), byte(i >> 8)}) {
				errs <- fmt.Errorf("unexpected plaintext for sequence %d: %v", i, plaintext)
			}
		}(i, record)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestV6RecordLayerRechecksReplayWindowAfterConcurrentAdvance(t *testing.T) {
	client, server := newV6RecordLayerPair(t)
	oldRecord, err := client.Seal(v6RecordTypeData, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}

	var newestRecord []byte
	for i := uint64(1); i <= v6RecordWindowBits; i++ {
		newestRecord, err = client.Seal(v6RecordTypeData, []byte("new"))
		if err != nil {
			t.Fatal(err)
		}
	}

	blocking := &blockingV6RecordCipher{
		Cipher:        server.recvCipher,
		blockSequence: 0,
		entered:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	server.recvCipher = blocking

	oldResult := make(chan error, 1)
	go func() {
		_, _, openErr := server.Open(oldRecord)
		oldResult <- openErr
	}()

	// This signal is emitted from Decrypt, after the first replay-window check.
	<-blocking.entered
	if _, _, err := server.Open(newestRecord); err != nil {
		t.Fatalf("Open newest record while old decrypt is in flight: %v", err)
	}
	close(blocking.release)

	if err := <-oldResult; !errors.Is(err, errV6RecordReplay) {
		t.Fatalf("late old record error = %v, want replay-window rejection", err)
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

func TestReplayWindowShiftAcrossEveryWordBoundary(t *testing.T) {
	const oldHighest = uint64(8192)
	committedOffsets := []uint64{0, 1, 2, 7, 31, 62, 63, 64, 65, 66, 95, 126, 127, 128, 129, 191, 192, 255, 256, 1023, 2047, 4030, 4093, 4094, 4095}
	deltas := []uint64{1, 2, 7, 31, 32, 63, 64, 65, 66, 127, 128, 129, 255, 256, 1023, 2047, 4031, 4094, 4095}

	for _, delta := range deltas {
		t.Run(fmt.Sprintf("delta_%d", delta), func(t *testing.T) {
			var window replayWindow
			window.commit(oldHighest)
			for _, offset := range committedOffsets {
				if offset == 0 {
					continue
				}
				window.commit(oldHighest - offset)
			}

			newHighest := oldHighest + delta
			window.commit(newHighest)
			if window.highest != newHighest {
				t.Fatalf("highest = %d, want %d", window.highest, newHighest)
			}

			committed := make(map[uint64]bool, len(committedOffsets)+1)
			committed[newHighest] = true
			for _, oldOffset := range committedOffsets {
				if oldOffset+delta < v6RecordWindowBits {
					committed[oldHighest-oldOffset] = true
				}
			}

			for offset := uint64(0); offset < v6RecordWindowBits; offset++ {
				sequence := newHighest - offset
				wantAccept := !committed[sequence]
				if got := window.mayAccept(sequence); got != wantAccept {
					t.Fatalf("offset %d (sequence %d): mayAccept=%v, want %v", offset, sequence, got, wantAccept)
				}
			}
			if window.mayAccept(newHighest - v6RecordWindowBits) {
				t.Fatalf("sequence immediately outside the %d-bit window was accepted", v6RecordWindowBits)
			}
		})
	}
}

func TestReplayWindowShiftClearsAtAndBeyondWindowSize(t *testing.T) {
	for _, delta := range []uint64{v6RecordWindowBits, v6RecordWindowBits + 1, 1 << 20} {
		t.Run(fmt.Sprintf("delta_%d", delta), func(t *testing.T) {
			var window replayWindow
			window.commit(10000)
			window.commit(9999)
			window.commit(10000 - (v6RecordWindowBits - 1))
			window.commit(10000 + delta)

			for offset := uint64(1); offset < v6RecordWindowBits; offset++ {
				if !window.mayAccept(window.highest - offset) {
					t.Fatalf("old sequence at offset %d remained marked after full-window shift", offset)
				}
			}
			if window.mayAccept(window.highest - v6RecordWindowBits) {
				t.Fatal("sequence immediately outside replay window was accepted")
			}
			if window.mayAccept(window.highest) {
				t.Fatal("new highest sequence was not marked as committed")
			}
		})
	}
}
