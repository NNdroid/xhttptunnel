package tunnel

import (
	"errors"
	"io"
	"net"
	"sync"
)

// v6RecordStream adapts a continuous pair of HTTP body streams to the v6
// record layer. It does not own the surrounding HTTP request lifecycle.
type v6RecordStream struct {
	reader io.Reader
	writer io.Writer
	layer  *v6RecordLayer

	readMu  sync.Mutex
	writeMu sync.Mutex
	stateMu sync.Mutex

	readBuf       []byte
	readErr       error
	readClosed    bool
	writeClosed   bool
	writeCloseErr error
	closed        bool
	closeOnce     sync.Once
	closeErr      error
}

func newV6RecordStream(reader io.Reader, writer io.Writer, layer *v6RecordLayer) (*v6RecordStream, error) {
	if reader == nil || writer == nil || layer == nil {
		return nil, errV6RecordMalformed
	}
	return &v6RecordStream{reader: reader, writer: writer, layer: layer}, nil
}

// Read returns authenticated Data payload bytes. Keepalives are consumed
// internally; an authenticated Close record is the only protocol EOF signal.
func (s *v6RecordStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	s.stateMu.Lock()
	closed := s.closed
	s.stateMu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if s.readErr != nil {
		return 0, s.readErr
	}

	for len(s.readBuf) == 0 {
		s.stateMu.Lock()
		closed, readClosed := s.closed, s.readClosed
		s.stateMu.Unlock()
		if readClosed {
			return 0, io.EOF
		}
		if closed {
			return 0, net.ErrClosed
		}

		recordType, plaintext, err := readV6StreamRecord(s.reader, s.layer)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			s.readErr = err
			return 0, err
		}
		switch recordType {
		case v6RecordTypeData:
			s.readBuf = plaintext
		case v6RecordTypeKeepalive:
			if len(plaintext) != 0 {
				s.readErr = errV6RecordMalformed
				return 0, s.readErr
			}
		case v6RecordTypeClose:
			if len(plaintext) != 0 {
				s.readErr = errV6RecordMalformed
				return 0, s.readErr
			}
			s.stateMu.Lock()
			s.readClosed = true
			s.stateMu.Unlock()
			return 0, io.EOF
		default:
			s.readErr = errV6RecordType
			return 0, s.readErr
		}
	}
	n := copy(p, s.readBuf)
	s.readBuf = s.readBuf[n:]
	return n, nil
}

// Write segments arbitrary application writes into bounded authenticated Data
// records. A failed write never reuses the consumed record sequence.
func (s *v6RecordStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.stateMu.Lock()
	closed := s.closed || s.writeClosed
	s.stateMu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}

	written := 0
	for len(p) > 0 {
		chunk := len(p)
		if chunk > v6MaxRecordPayload {
			chunk = v6MaxRecordPayload
		}
		if err := writeV6StreamRecord(s.writer, s.layer, v6RecordTypeData, p[:chunk]); err != nil {
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

// CloseWrite sends an authenticated half-close after preceding Data records.
func (s *v6RecordStream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.stateMu.Lock()
	if s.writeClosed {
		err := s.writeCloseErr
		s.stateMu.Unlock()
		return err
	}
	if s.closed {
		s.stateMu.Unlock()
		return net.ErrClosed
	}
	s.writeClosed = true
	s.stateMu.Unlock()
	writeErr := writeV6StreamRecord(s.writer, s.layer, v6RecordTypeClose, nil)
	if closer, ok := s.writer.(io.Closer); ok {
		if closeErr := closer.Close(); writeErr == nil {
			writeErr = closeErr
		}
	}
	s.stateMu.Lock()
	s.writeCloseErr = writeErr
	s.stateMu.Unlock()
	return writeErr
}

// Close sends the write-side close record, then closes the read body when it
// is closable. The HTTP round owner remains responsible for request teardown.
func (s *v6RecordStream) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		writeErr := s.CloseWrite()
		s.stateMu.Lock()
		s.closed = true
		s.stateMu.Unlock()

		var readErr error
		if closer, ok := s.reader.(io.Closer); ok {
			readErr = closer.Close()
		}
		if writeErr != nil {
			s.closeErr = writeErr
		} else {
			s.closeErr = readErr
		}
	})
	return s.closeErr
}
