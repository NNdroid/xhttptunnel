package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
)

var errV6StreamRecordLength = errors.New("tunnel: invalid v6 stream record length")

// readV6StreamRecord reads exactly one length-delimited AEAD record from a
// continuous HTTP body. A clean EOF is returned only when no byte of the next
// record was consumed; a truncated header or ciphertext is an error.
func readV6StreamRecord(reader io.Reader, layer *v6RecordLayer) (byte, []byte, error) {
	if reader == nil || layer == nil {
		return 0, nil, errV6RecordMalformed
	}
	var header [v6RecordHeaderSize]byte
	n, err := io.ReadFull(reader, header[:])
	if err != nil {
		if err == io.EOF && n == 0 {
			return 0, nil, io.EOF
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}

	if string(header[:4]) != "XTV6" || header[4] != 6 ||
		header[5] != layer.recvDir || header[7] != 0 || !validV6RecordType(header[6]) {
		return 0, nil, errV6RecordMalformed
	}
	ciphertextLength := binary.BigEndian.Uint32(header[16:20])
	if ciphertextLength < v6RecordTagSize || ciphertextLength > v6MaxRecordSize {
		return 0, nil, errV6StreamRecordLength
	}
	record := make([]byte, v6RecordHeaderSize+int(ciphertextLength))
	copy(record, header[:])
	if _, err := io.ReadFull(reader, record[v6RecordHeaderSize:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return layer.Open(record)
}

// writeV6StreamRecord seals and writes one complete record. It handles
// short-writing HTTP response writers and never retries a record with the
// same nonce: Seal consumes its sequence before any I/O begins.
func writeV6StreamRecord(writer io.Writer, layer *v6RecordLayer, recordType byte, plaintext []byte) error {
	if writer == nil || layer == nil {
		return errV6RecordMalformed
	}
	record, err := layer.Seal(recordType, plaintext)
	if err != nil {
		return err
	}
	for len(record) > 0 {
		n, writeErr := writer.Write(record)
		if n < 0 || n > len(record) {
			return io.ErrShortWrite
		}
		record = record[n:]
		if writeErr != nil {
			return writeErr
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
