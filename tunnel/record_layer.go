package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"github.com/flynn/noise"
)

const (
	v6RecordHeaderSize  = 20
	v6RecordTagSize     = 16
	v6RecordWindowBits  = 4096
	v6RecordWindowWords = v6RecordWindowBits / 64
	v6MaxRecordSize     = 1 << 20
	v6MaxRecordPayload  = v6MaxRecordSize - v6RecordTagSize
	v6RecordSuiteID     = "25519_ChaChaPoly_SHA256"
	v6RecordAADSize     = v6RecordHeaderSize + 16 + len(v6RecordSuiteID)
)

const (
	v6DirectionClientToServer byte = 1
	v6DirectionServerToClient byte = 2
)

const (
	v6RecordTypeData byte = iota + 1
	v6RecordTypeAck
	v6RecordTypeClose
	v6RecordTypeKeepalive
	v6RecordTypeControl
	v6RecordTypeKeyConfirm
)

var (
	errV6RecordMalformed = errors.New("tunnel: malformed v6 encrypted record")
	errV6RecordReplay    = errors.New("tunnel: replayed or out-of-window v6 record")
	errV6RecordExhausted = errors.New("tunnel: v6 record sequence exhausted")
	errV6RecordType      = errors.New("tunnel: unknown v6 record type")
)

// v6RecordLayer owns one directional send nonce space and one receive replay
// window. The v6 suite is fixed to Noise ChaChaPoly; its Cipher implementation
// wraps the concurrency-safe cipher.AEAD primitive and derives each nonce in a
// call-local array. Sequence allocation and replay-window commits remain
// synchronized independently of the AEAD operations.
type v6RecordLayer struct {
	sessionID [16]byte
	sendDir   byte
	recvDir   byte

	sendCipher noise.Cipher
	recvCipher noise.Cipher

	sendSeq atomic.Uint64
	replay  replayWindow
}

// newV6RecordLayer consumes the Noise split states. Callers must not retain or
// reuse those CipherState values after passing them here.
func newV6RecordLayer(sendState, receiveState *noise.CipherState, sessionID [16]byte, sendDirection, receiveDirection byte) (*v6RecordLayer, error) {
	if sendState == nil || receiveState == nil || sendState == receiveState ||
		(sendDirection != v6DirectionClientToServer && sendDirection != v6DirectionServerToClient) ||
		(receiveDirection != v6DirectionClientToServer && receiveDirection != v6DirectionServerToClient) ||
		sendDirection == receiveDirection {
		return nil, errV6RecordMalformed
	}
	return &v6RecordLayer{
		sessionID:  sessionID,
		sendDir:    sendDirection,
		recvDir:    receiveDirection,
		sendCipher: sendState.Cipher(),
		recvCipher: receiveState.Cipher(),
	}, nil
}

func validV6RecordType(recordType byte) bool {
	return recordType >= v6RecordTypeData && recordType <= v6RecordTypeKeyConfirm
}

func (r *v6RecordLayer) reserveSendSequence() (uint64, error) {
	for {
		current := r.sendSeq.Load()
		if current == math.MaxUint64 {
			return 0, errV6RecordExhausted
		}
		if r.sendSeq.CompareAndSwap(current, current+1) {
			return current, nil
		}
	}
}

// Seal encrypts one complete record. A sequence is consumed before
// encryption and is never reused, even if the caller later fails to write it.
func (r *v6RecordLayer) Seal(recordType byte, plaintext []byte) ([]byte, error) {
	if r == nil || !validV6RecordType(recordType) {
		return nil, errV6RecordType
	}
	if len(plaintext) > v6MaxRecordPayload {
		return nil, errV6RecordMalformed
	}
	sequence, err := r.reserveSendSequence()
	if err != nil {
		return nil, err
	}

	// Allocate the final wire record once. Noise's Cipher.Encrypt appends
	// ciphertext to its output slice, so using the header as that prefix avoids
	// a temporary AEAD output buffer and the subsequent ciphertext copy.
	record := make([]byte, v6RecordHeaderSize, v6RecordHeaderSize+len(plaintext)+v6RecordTagSize)
	copy(record[:4], "XTV6")
	record[4] = 6
	record[5] = r.sendDir
	record[6] = recordType
	record[7] = 0
	binary.BigEndian.PutUint64(record[8:16], sequence)
	binary.BigEndian.PutUint32(record[16:20], uint32(len(plaintext)+v6RecordTagSize))

	// The authenticated context has a fixed size. Keep it in a stack array
	// rather than allocating and appending a new slice for every record.
	var ad [v6RecordAADSize]byte
	copy(ad[:v6RecordHeaderSize], record)
	copy(ad[v6RecordHeaderSize:v6RecordHeaderSize+len(r.sessionID)], r.sessionID[:])
	copy(ad[v6RecordHeaderSize+len(r.sessionID):], v6RecordSuiteID)

	// reserveSendSequence guarantees a unique nonce for every concurrent
	// call. The fixed ChaChaPoly AEAD is safe for concurrent Seal operations.
	record = r.sendCipher.Encrypt(record, sequence, ad[:], plaintext)
	if len(record) != v6RecordHeaderSize+len(plaintext)+v6RecordTagSize {
		return nil, errV6RecordMalformed
	}
	return record, nil
}

// Open authenticates a complete record before committing its sequence to the
// replay window or returning plaintext. The replay lock covers authentication
// and commit, so concurrent duplicate arrivals cannot both be accepted.
func (r *v6RecordLayer) Open(record []byte) (byte, []byte, error) {
	if r == nil || len(record) < v6RecordHeaderSize+v6RecordTagSize || len(record) > v6RecordHeaderSize+v6MaxRecordSize {
		return 0, nil, errV6RecordMalformed
	}
	header := record[:v6RecordHeaderSize]
	if string(header[:4]) != "XTV6" || header[4] != 6 ||
		header[5] != r.recvDir || header[7] != 0 {
		return 0, nil, errV6RecordMalformed
	}
	recordType := header[6]
	if !validV6RecordType(recordType) {
		return 0, nil, errV6RecordType
	}
	sequence := binary.BigEndian.Uint64(header[8:16])
	if sequence == math.MaxUint64 {
		return 0, nil, errV6RecordExhausted
	}
	ciphertextLength := binary.BigEndian.Uint32(header[16:20])
	if ciphertextLength < v6RecordTagSize ||
		ciphertextLength > v6MaxRecordSize ||
		uint64(ciphertextLength) != uint64(len(record)-v6RecordHeaderSize) {
		return 0, nil, errV6RecordMalformed
	}

	var ad [v6RecordAADSize]byte
	copy(ad[:v6RecordHeaderSize], header)
	copy(ad[v6RecordHeaderSize:v6RecordHeaderSize+len(r.sessionID)], r.sessionID[:])
	copy(ad[v6RecordHeaderSize+len(r.sessionID):], v6RecordSuiteID)

	// Check once before doing the comparatively expensive AEAD operation.
	// The lock is deliberately not held while decrypting: distinct records can
	// authenticate concurrently, and unauthenticated records never mutate the
	// replay window.
	r.replay.mu.Lock()
	acceptable := r.replay.mayAccept(sequence)
	r.replay.mu.Unlock()
	if !acceptable {
		return 0, nil, errV6RecordReplay
	}

	// The v6 suite is fixed to ChaChaPoly, whose AEAD implementation supports
	// concurrent Open calls. Do not generalize this to arbitrary Noise ciphers.
	plaintext, err := r.recvCipher.Decrypt(nil, sequence, ad[:], record[v6RecordHeaderSize:])
	if err != nil {
		return 0, nil, fmt.Errorf("%w: authentication failed", errV6RecordMalformed)
	}

	// Another Open may have committed this sequence or advanced the window
	// while authentication ran. Recheck under the lock before committing.
	r.replay.mu.Lock()
	defer r.replay.mu.Unlock()
	if !r.replay.mayAccept(sequence) {
		return 0, nil, errV6RecordReplay
	}
	r.replay.commit(sequence)
	return recordType, plaintext, nil
}

type replayWindow struct {
	mu          sync.Mutex
	initialized bool
	highest     uint64
	bitmap      [v6RecordWindowWords]uint64
}

func (w *replayWindow) mayAccept(sequence uint64) bool {
	if !w.initialized || sequence > w.highest {
		return true
	}
	offset := w.highest - sequence
	if offset >= v6RecordWindowBits {
		return false
	}
	word, bit := offset/64, offset%64
	return w.bitmap[word]&(uint64(1)<<bit) == 0
}

func (w *replayWindow) commit(sequence uint64) {
	if !w.initialized {
		w.initialized = true
		w.highest = sequence
		w.bitmap[0] = 1
		return
	}
	if sequence > w.highest {
		delta := sequence - w.highest
		shiftReplayBitmap(&w.bitmap, delta)
		w.highest = sequence
		w.bitmap[0] |= 1
		return
	}
	offset := w.highest - sequence
	if offset < v6RecordWindowBits {
		w.bitmap[offset/64] |= uint64(1) << (offset % 64)
	}
}

func shiftReplayBitmap(bitmap *[v6RecordWindowWords]uint64, delta uint64) {
	if delta >= v6RecordWindowBits {
		*bitmap = [v6RecordWindowWords]uint64{}
		return
	}
	wordShift := int(delta / 64)
	bitShift := uint(delta % 64)
	for i := len(bitmap) - 1; i >= 0; i-- {
		source := i - wordShift
		if source < 0 {
			bitmap[i] = 0
			continue
		}
		value := bitmap[source] << bitShift
		if bitShift != 0 && source > 0 {
			value |= bitmap[source-1] >> (64 - bitShift)
		}
		bitmap[i] = value
	}
}
