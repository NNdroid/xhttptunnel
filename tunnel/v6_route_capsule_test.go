package tunnel

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestV6RouteCapsuleRoundTripAndRandomization(t *testing.T) {
	var psk [pskSize]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	key := deriveV6RouteKey(psk)
	sessionID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	nonceA := bytes.NewReader(bytes.Repeat([]byte{0xA1}, v6RouteCapsuleNonceSize))
	nonceB := bytes.NewReader(bytes.Repeat([]byte{0xB2}, v6RouteCapsuleNonceSize))
	first, err := sealV6RouteCapsuleWithRand(nonceA, sessionID, "POST", "/t/.well-known/v6/poll", key)
	if err != nil {
		t.Fatalf("seal first capsule: %v", err)
	}
	second, err := sealV6RouteCapsuleWithRand(nonceB, sessionID, "POST", "/t/.well-known/v6/poll", key)
	if err != nil {
		t.Fatalf("seal second capsule: %v", err)
	}
	if first == second {
		t.Fatal("fresh nonces produced an identical route capsule")
	}
	if len(first) != 60 {
		t.Fatalf("encoded capsule length = %d, want 60", len(first))
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("decode capsule: %v", err)
	}
	if len(decoded) != v6RouteCapsuleSize {
		t.Fatalf("wire capsule length = %d, want %d", len(decoded), v6RouteCapsuleSize)
	}
	if bytes.Contains(decoded, sessionID[:]) {
		t.Fatal("route capsule contains the plaintext session ID")
	}

	got, err := openV6RouteCapsule(first, "POST", "/t/.well-known/v6/poll", [][pskSize]byte{psk})
	if err != nil {
		t.Fatalf("open capsule: %v", err)
	}
	if got != sessionID {
		t.Fatalf("opened session ID = %x, want %x", got, sessionID)
	}
	got, err = openV6RouteCapsule(second, "POST", "/t/.well-known/v6/poll", [][pskSize]byte{psk})
	if err != nil || got != sessionID {
		t.Fatalf("open second capsule = %x, %v", got, err)
	}
}

func TestV6RouteCapsuleRejectsWrongKeyMethodAndPath(t *testing.T) {
	var psk [pskSize]byte
	psk[0] = 0x42
	var wrongPSK [pskSize]byte
	wrongPSK[0] = 0x24
	sessionID := [16]byte{0xA5}
	key := deriveV6RouteKey(psk)
	capsule, err := sealV6RouteCapsuleWithRand(bytes.NewReader(bytes.Repeat([]byte{7}, v6RouteCapsuleNonceSize)), sessionID, "POST", "/t/.well-known/v6/confirm", key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path string
		psks               [][pskSize]byte
	}{
		{name: "wrong key", method: "POST", path: "/t/.well-known/v6/confirm", psks: [][pskSize]byte{wrongPSK}},
		{name: "wrong method", method: "GET", path: "/t/.well-known/v6/confirm", psks: [][pskSize]byte{psk}},
		{name: "wrong path", method: "POST", path: "/t/.well-known/v6/poll", psks: [][pskSize]byte{psk}},
		{name: "no keys", method: "POST", path: "/t/.well-known/v6/confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := openV6RouteCapsule(capsule, tc.method, tc.path, tc.psks); err == nil {
				t.Fatal("invalid capsule context unexpectedly authenticated")
			}
		})
	}
}

func TestV6RouteCapsuleRejectsMalformedAndTamperedValues(t *testing.T) {
	var psk [pskSize]byte
	psk[0] = 0x99
	sessionID := [16]byte{0x11, 0x22}
	capsule, err := sealV6RouteCapsuleWithRand(bytes.NewReader(bytes.Repeat([]byte{3}, v6RouteCapsuleNonceSize)), sessionID, "GET", "/t/.well-known/v6/stream", deriveV6RouteKey(psk))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := base64.RawURLEncoding.DecodeString(capsule)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 0x80
	wrongVersion := append([]byte(nil), wire...)
	wrongVersion[0]++
	trailing := append(append([]byte(nil), wire...), 0)
	for name, value := range map[string]string{
		"tampered tag":   base64.RawURLEncoding.EncodeToString(tampered),
		"wrong version":  base64.RawURLEncoding.EncodeToString(wrongVersion),
		"trailing byte":  base64.RawURLEncoding.EncodeToString(trailing),
		"truncated":      base64.RawURLEncoding.EncodeToString(wire[:len(wire)-1]),
		"padding":        capsule + "=",
		"invalid base64": "not a capsule!",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := openV6RouteCapsule(value, "GET", "/t/.well-known/v6/stream", [][pskSize]byte{psk}); err == nil {
				t.Fatal("malformed or tampered capsule unexpectedly authenticated")
			}
		})
	}
}

func TestV6RouteCapsuleRequiresNonzeroSessionAndCompleteContext(t *testing.T) {
	var psk [pskSize]byte
	key := deriveV6RouteKey(psk)
	for name, tc := range map[string]struct {
		id     [16]byte
		method string
		path   string
	}{
		"zero session": {method: "POST", path: "/v6"},
		"empty method": {id: [16]byte{1}, path: "/v6"},
		"empty path":   {id: [16]byte{1}, method: "POST"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := sealV6RouteCapsuleWithRand(bytes.NewReader(make([]byte, v6RouteCapsuleNonceSize)), tc.id, tc.method, tc.path, key); err == nil {
				t.Fatal("invalid capsule input unexpectedly succeeded")
			}
		})
	}
}

func TestV6RouteCapsuleTriesKeyringWithoutWireKeyID(t *testing.T) {
	var first, second [pskSize]byte
	first[0], second[0] = 1, 2
	sessionID := [16]byte{9, 8, 7}
	capsule, err := sealV6RouteCapsuleWithRand(bytes.NewReader(bytes.Repeat([]byte{0x55}, v6RouteCapsuleNonceSize)), sessionID, "POST", "/v6", deriveV6RouteKey(second))
	if err != nil {
		t.Fatal(err)
	}
	got, err := openV6RouteCapsule(capsule, "POST", "/v6", [][pskSize]byte{first, second})
	if err != nil || got != sessionID {
		t.Fatalf("keyring open = %x, %v", got, err)
	}
}

func TestV6RouteRequestParserRejectsPlaintextAndQuerySmuggling(t *testing.T) {
	psk := [pskSize]byte{0x31, 0x32, 0x33}
	sessionID := [16]byte{0x41, 0x42, 0x43}
	const endpoint = "/t/.well-known/v6/poll"
	valid := v6TestRouteQuery(t, psk, http.MethodPost, endpoint, sessionID)
	for name, rawQuery := range map[string]string{
		"plaintext session id": saltParam + "=" + "41424300000000000000000000000000",
		"extra parameter":      valid + "&extra=1",
		"duplicate route":      valid + "&" + valid,
		"noncanonical query":   saltParam + "=%" + valid[len(saltParam)+2:],
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, endpoint+"?"+rawQuery, nil)
			if _, err := v6RouteSessionIDFromRequest(req, endpoint, encodePSK(psk)); err == nil {
				t.Fatal("invalid v6 route query unexpectedly accepted")
			}
		})
	}
}

func TestV6RouteRequestParserBindsHTTPMethodAndEndpoint(t *testing.T) {
	psk := [pskSize]byte{0x51, 0x52, 0x53}
	sessionID := [16]byte{0x61, 0x62, 0x63}
	const endpoint = "/t/.well-known/v6/stream"
	capsule := v6TestRouteQuery(t, psk, http.MethodGet, endpoint, sessionID)
	req := httptest.NewRequest(http.MethodGet, endpoint+"?"+capsule, nil)
	got, err := v6RouteSessionIDFromRequest(req, endpoint, encodePSK(psk))
	if err != nil || got != sessionID {
		t.Fatalf("valid route capsule = %x, %v", got, err)
	}
	req.Method = http.MethodPost
	if _, err := v6RouteSessionIDFromRequest(req, endpoint, encodePSK(psk)); err == nil {
		t.Fatal("GET-bound route capsule was accepted for POST")
	}
	req.Method = http.MethodGet
	if _, err := v6RouteSessionIDFromRequest(req, endpoint+"/other", encodePSK(psk)); err == nil {
		t.Fatal("route capsule was accepted for a different endpoint")
	}
}

func TestV6RouteCapsulePSKRotationAndExactlyOneMatch(t *testing.T) {
	var oldPSK, newPSK [pskSize]byte
	oldPSK[0], newPSK[0] = 0xA1, 0xB2
	sessionID := [16]byte{0x71, 0x72, 0x73}
	capsule, err := sealV6RouteCapsuleWithRand(
		bytes.NewReader(bytes.Repeat([]byte{0xC3}, v6RouteCapsuleNonceSize)),
		sessionID, http.MethodPost, "/v6/poll", deriveV6RouteKey(oldPSK),
	)
	if err != nil {
		t.Fatal(err)
	}

	// During rotation, retain the old PSK alongside the new one until every
	// session established with the old key has drained.
	got, err := openV6RouteCapsule(capsule, http.MethodPost, "/v6/poll", [][pskSize]byte{newPSK, oldPSK})
	if err != nil || got != sessionID {
		t.Fatalf("capsule did not survive overlapping keyring: got %x, err %v", got, err)
	}

	// Removing the old key intentionally retires its sessions: their route
	// capsules can no longer be authenticated.
	if _, err := openV6RouteCapsule(capsule, http.MethodPost, "/v6/poll", [][pskSize]byte{newPSK}); err == nil {
		t.Fatal("capsule authenticated after its PSK was removed")
	}

	// Even if a caller bypasses decodePSKSet's duplicate-key rejection, the
	// capsule layer itself must reject more than one successful key match.
	if _, err := openV6RouteCapsule(capsule, http.MethodPost, "/v6/poll", [][pskSize]byte{oldPSK, oldPSK}); err == nil {
		t.Fatal("capsule authenticated with multiple matching keyring entries")
	}
}

func TestV6RouteKeyringCachesDerivedKeysAndRefreshesOnRotation(t *testing.T) {
	var first, second [pskSize]byte
	first[0], second[0] = 0x31, 0x72
	state := &serverState{}

	firstEncoded := encodePSK(first)
	firstKeyring, err := state.v6RouteKeyringFor(firstEncoded)
	if err != nil {
		t.Fatalf("create first route keyring: %v", err)
	}
	reused, err := state.v6RouteKeyringFor(firstEncoded)
	if err != nil {
		t.Fatalf("reuse first route keyring: %v", err)
	}
	if firstKeyring != reused {
		t.Fatal("route keyring was rebuilt for an unchanged PSK set")
	}
	if len(firstKeyring.psks) != 1 || len(firstKeyring.aeads) != 1 {
		t.Fatalf("route keyring entries = %d PSKs / %d AEADs, want 1 / 1", len(firstKeyring.psks), len(firstKeyring.aeads))
	}
	secondKeyring, err := state.v6RouteKeyringFor(encodePSK(second))
	if err != nil {
		t.Fatalf("refresh route keyring after PSK rotation: %v", err)
	}
	if secondKeyring == firstKeyring {
		t.Fatal("route keyring was not refreshed after PSK rotation")
	}
}
