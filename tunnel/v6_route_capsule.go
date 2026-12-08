package tunnel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	v6RouteCapsuleVersion   = byte(1)
	v6RouteCapsuleNonceSize = chacha20poly1305.NonceSize
	v6RouteCapsulePlainSize = 16
	v6RouteCapsuleSize      = 1 + v6RouteCapsuleNonceSize + v6RouteCapsulePlainSize + chacha20poly1305.Overhead
	v6RouteCapsuleKeyDomain = "xhttptunnel/v6/route-capsule/key/v1"
	v6RouteCapsuleADDomain  = "xhttptunnel/v6/route-capsule/ad/v1"
)

var errV6RouteCapsule = errors.New("tunnel: invalid v6 route capsule")

type v6RouteKey [chacha20poly1305.KeySize]byte

// deriveV6RouteKey creates a routing-only key. Domain separation ensures this
// key is never shared with Noise transport, handshake, or header-name keys.
func deriveV6RouteKey(psk [pskSize]byte) v6RouteKey {
	mac := hmac.New(sha256.New, psk[:])
	_, _ = mac.Write([]byte(v6RouteCapsuleKeyDomain))
	var key v6RouteKey
	copy(key[:], mac.Sum(nil))
	return key
}

func v6RouteCapsuleAD(method, endpointPath string) []byte {
	ad := make([]byte, 0, len(v6RouteCapsuleADDomain)+len(method)+len(endpointPath)+3)
	ad = append(ad, v6RouteCapsuleADDomain...)
	ad = append(ad, 0)
	ad = append(ad, method...)
	ad = append(ad, 0)
	ad = append(ad, endpointPath...)
	return ad
}

func sealV6RouteCapsule(sessionID [16]byte, method, endpointPath string, key v6RouteKey) (string, error) {
	return sealV6RouteCapsuleWithRand(rand.Reader, sessionID, method, endpointPath, key)
}

func sealV6RouteCapsuleWithRand(random io.Reader, sessionID [16]byte, method, endpointPath string, key v6RouteKey) (string, error) {
	if sessionID == ([16]byte{}) || method == "" || endpointPath == "" || random == nil {
		return "", errV6RouteCapsule
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return "", errV6RouteCapsule
	}
	wire := make([]byte, 1+v6RouteCapsuleNonceSize, v6RouteCapsuleSize)
	wire[0] = v6RouteCapsuleVersion
	nonce := wire[1:]
	if _, err := io.ReadFull(random, nonce); err != nil {
		return "", err
	}
	ciphertext := aead.Seal(nil, nonce, sessionID[:], v6RouteCapsuleAD(method, endpointPath))
	wire = append(wire, ciphertext...)
	if len(wire) != v6RouteCapsuleSize {
		return "", errV6RouteCapsule
	}
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

// openV6RouteCapsule tries every configured PSK-derived key without exposing
// which key matched. Exactly one successful authentication is required.
func openV6RouteCapsule(encoded, method, endpointPath string, psks [][pskSize]byte) ([16]byte, error) {
	var sessionID [16]byte
	if method == "" || endpointPath == "" || len(psks) == 0 {
		return sessionID, errV6RouteCapsule
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(wire) != v6RouteCapsuleSize ||
		base64.RawURLEncoding.EncodeToString(wire) != encoded ||
		wire[0] != v6RouteCapsuleVersion {
		return sessionID, errV6RouteCapsule
	}
	var matched [16]byte
	matches := 0
	for _, psk := range psks {
		key := deriveV6RouteKey(psk)
		aead, err := chacha20poly1305.New(key[:])
		if err != nil {
			continue
		}
		plain, err := aead.Open(nil, wire[1:1+v6RouteCapsuleNonceSize], wire[1+v6RouteCapsuleNonceSize:], v6RouteCapsuleAD(method, endpointPath))
		if err == nil && len(plain) == len(matched) {
			copy(matched[:], plain)
			matches++
		}
	}
	if matches != 1 || matched == ([16]byte{}) {
		return sessionID, errV6RouteCapsule
	}
	return matched, nil
}


// v6RouteSessionIDFromRequest authenticates the per-request routing capsule.
// It deliberately accepts no plaintext session-ID fallback on v6 endpoints.
func v6RouteSessionIDFromRequest(r *http.Request, endpointPath, encodedPSKs string) ([16]byte, error) {
	var zero [16]byte
	if r == nil || r.URL == nil || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		return zero, errV6RouteCapsule
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query[saltParam]) != 1 || query.Encode() != r.URL.RawQuery {
		return zero, errV6RouteCapsule
	}
	psks, err := decodePSKSet(encodedPSKs)
	if err != nil {
		return zero, errV6RouteCapsule
	}
	return openV6RouteCapsule(query.Get(saltParam), r.Method, endpointPath, psks)
}
