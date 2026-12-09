package tunnel

import (
	"crypto/cipher"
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

func newV6RouteAEAD(key v6RouteKey) (cipher.AEAD, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, errV6RouteCapsule
	}
	return aead, nil
}

func sealV6RouteCapsuleWithRand(random io.Reader, sessionID [16]byte, method, endpointPath string, key v6RouteKey) (string, error) {
	aead, err := newV6RouteAEAD(key)
	if err != nil {
		return "", err
	}
	return sealV6RouteCapsuleWithAEAD(random, sessionID, method, endpointPath, aead)
}

func sealV6RouteCapsuleWithAEAD(random io.Reader, sessionID [16]byte, method, endpointPath string, aead cipher.AEAD) (string, error) {
	if sessionID == ([16]byte{}) || method == "" || endpointPath == "" || random == nil || aead == nil {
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
	if len(psks) == 0 {
		return [16]byte{}, errV6RouteCapsule
	}
	aeads := make([]cipher.AEAD, 0, len(psks))
	for _, psk := range psks {
		aead, err := newV6RouteAEAD(deriveV6RouteKey(psk))
		if err != nil {
			return [16]byte{}, errV6RouteCapsule
		}
		aeads = append(aeads, aead)
	}
	return openV6RouteCapsuleWithAEAD(encoded, method, endpointPath, aeads)
}

func openV6RouteCapsuleWithAEAD(encoded, method, endpointPath string, aeads []cipher.AEAD) ([16]byte, error) {
	var sessionID [16]byte
	if method == "" || endpointPath == "" || len(aeads) == 0 {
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
	for _, aead := range aeads {
		if aead == nil {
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

// v6RouteKeyring keeps decoded PSKs and their derived route AEADs cached for
// the lifetime of the server configuration. The keyring is immutable after
// construction and can be shared by concurrent request handlers.
type v6RouteKeyring struct {
	tokenHash [32]byte
	psks      [][pskSize]byte
	aeads     []cipher.AEAD
}

func (st *serverState) v6RouteKeyringFor(encodedPSKs string) (*v6RouteKeyring, error) {
	if st == nil || encodedPSKs == "" {
		return nil, errV6RouteCapsule
	}
	hash := sha256.Sum256([]byte(encodedPSKs))
	if cached := st.routeKeyring.Load(); cached != nil && cached.tokenHash == hash {
		return cached, nil
	}
	st.routeKeyringMu.Lock()
	defer st.routeKeyringMu.Unlock()
	if cached := st.routeKeyring.Load(); cached != nil && cached.tokenHash == hash {
		return cached, nil
	}
	psks, err := decodePSKSet(encodedPSKs)
	if err != nil {
		return nil, errV6RouteCapsule
	}
	aeads := make([]cipher.AEAD, 0, len(psks))
	for _, psk := range psks {
		aead, err := newV6RouteAEAD(deriveV6RouteKey(psk))
		if err != nil {
			return nil, errV6RouteCapsule
		}
		aeads = append(aeads, aead)
	}
	keyring := &v6RouteKeyring{tokenHash: hash, psks: psks, aeads: aeads}
	st.routeKeyring.Store(keyring)
	return keyring, nil
}

func (st *serverState) v6RoutePSKs(encodedPSKs string) ([][pskSize]byte, error) {
	keyring, err := st.v6RouteKeyringFor(encodedPSKs)
	if err != nil {
		return nil, err
	}
	return keyring.psks, nil
}

func routeCapsuleFromRequest(r *http.Request, endpointPath string) (string, error) {
	if r == nil || r.URL == nil || r.URL.Path != endpointPath || r.URL.RawPath != "" {
		return "", errV6RouteCapsule
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query[saltParam]) != 1 || query.Encode() != r.URL.RawQuery {
		return "", errV6RouteCapsule
	}
	return query.Get(saltParam), nil
}

func v6RouteSessionIDFromRequest(r *http.Request, endpointPath, encodedPSKs string) ([16]byte, error) {
	var zero [16]byte
	capsule, err := routeCapsuleFromRequest(r, endpointPath)
	if err != nil {
		return zero, err
	}
	psks, err := decodePSKSet(encodedPSKs)
	if err != nil {
		return zero, errV6RouteCapsule
	}
	return openV6RouteCapsule(capsule, r.Method, endpointPath, psks)
}

func (st *serverState) v6RouteSessionIDFromRequest(r *http.Request, endpointPath, encodedPSKs string) ([16]byte, error) {
	var zero [16]byte
	capsule, err := routeCapsuleFromRequest(r, endpointPath)
	if err != nil {
		return zero, err
	}
	keyring, err := st.v6RouteKeyringFor(encodedPSKs)
	if err != nil {
		return zero, err
	}
	return openV6RouteCapsuleWithAEAD(capsule, r.Method, endpointPath, keyring.aeads)
}
