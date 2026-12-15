package tunnel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const pskSize = 32

var (
	errInvalidPSK    = errors.New("tunnel: PSK must be exactly 32 random bytes encoded as 64 hex characters or canonical unpadded Base64URL")
	errInvalidPSKSet = errors.New("tunnel: server PSK keyring must contain 1 to 8 unique valid PSKs")
)

const maxPSKKeyringEntries = 8

// decodePSKSet decodes the server's comma-separated rotation keyring. Commas
// are outside both accepted encodings, so parsing is unambiguous. Empty
// entries, whitespace, duplicates, and oversized keyrings fail closed.
func decodePSKSet(encoded string) ([][pskSize]byte, error) {
	parts := strings.Split(encoded, ",")
	if len(parts) == 0 || len(parts) > maxPSKKeyringEntries {
		return nil, errInvalidPSKSet
	}
	keys := make([][pskSize]byte, 0, len(parts))
	seen := make(map[[pskSize]byte]struct{}, len(parts))
	for _, part := range parts {
		key, err := decodePSK(part)
		if err != nil {
			return nil, errInvalidPSKSet
		}
		if _, exists := seen[key]; exists {
			return nil, errInvalidPSKSet
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys, nil
}

// ValidatePSK reports whether encoded is a canonical 32-byte PSK accepted by v6.
// It is useful to config generators that must validate a v6 key before emitting
// a file; runtime callers should continue to use decodePSK to obtain key bytes.
func ValidatePSK(encoded string) error {
	_, err := decodePSK(encoded)
	return err
}

// ValidatePSKSet reports whether encoded is a comma-separated keyring of 1 to 8
// unique canonical 32-byte PSKs accepted by v6 servers.
func ValidatePSKSet(encoded string) error {
	_, err := decodePSKSet(encoded)
	return err
}

// decodePSK accepts only the two canonical configuration encodings selected
// for protocol v6. It deliberately does not trim whitespace or hash
// passphrases: callers must provision a CSPRNG-generated 256-bit key.
func decodePSK(encoded string) ([pskSize]byte, error) {
	var key [pskSize]byte
	if len(encoded) == pskSize*2 {
		decoded, err := hex.DecodeString(encoded)
		if err == nil && len(decoded) == pskSize {
			copy(key[:], decoded)
			return key, nil
		}
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != pskSize || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return key, errInvalidPSK
	}
	copy(key[:], decoded)
	return key, nil
}

// encodePSK returns the canonical lowercase-hex representation used by
// generated configuration. The returned string is secret material and must
// never be logged except by an explicit one-time provisioning flow.
func encodePSK(key [pskSize]byte) string {
	return hex.EncodeToString(key[:])
}

// generatePSK creates a uniformly random 256-bit key. Entropy-source failure
// is fatal; there is intentionally no deterministic or passphrase fallback.
func generatePSK() ([pskSize]byte, error) {
	var key [pskSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return [pskSize]byte{}, errors.Join(errors.New("tunnel: generate PSK"), err)
	}
	return key, nil
}
