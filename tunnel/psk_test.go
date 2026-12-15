package tunnel

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestDecodePSKHex(t *testing.T) {
	want := [pskSize]byte{}
	for i := range want {
		want[i] = byte(i)
	}
	encoded := hex.EncodeToString(want[:])
	got, err := decodePSK(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("decoded key mismatch: got %x, want %x", got, want)
	}

	upper, err := decodePSK(strings.ToUpper(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if upper != want {
		t.Fatalf("uppercase hex decoded incorrectly")
	}
}

func TestDecodePSKCanonicalBase64URL(t *testing.T) {
	want := [pskSize]byte{}
	for i := range want {
		want[i] = byte(255 - i)
	}
	encoded := base64.RawURLEncoding.EncodeToString(want[:])
	got, err := decodePSK(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("decoded key mismatch: got %x, want %x", got, want)
	}
}

func TestDecodePSKRejectsWeakOrNonCanonicalInputs(t *testing.T) {
	validHex := strings.Repeat("a", pskSize*2)
	validBase64 := base64.RawURLEncoding.EncodeToString(make([]byte, pskSize))
	paddedBase64 := base64.URLEncoding.EncodeToString(make([]byte, pskSize))
	cases := []string{
		"",
		"passphrase",
		"correct horse battery staple",
		strings.Repeat("a", pskSize*2-1),
		strings.Repeat("a", pskSize*2+1),
		" " + validHex,
		validHex + " ",
		paddedBase64,
		validBase64 + "=",
	}
	for _, input := range cases {
		t.Run("rejected", func(t *testing.T) {
			if _, err := decodePSK(input); !errors.Is(err, errInvalidPSK) {
				t.Fatalf("decodePSK(%q) error = %v, want errInvalidPSK", input, err)
			}
		})
	}
}

func TestGeneratePSK(t *testing.T) {
	first, err := generatePSK()
	if err != nil {
		t.Fatal(err)
	}
	second, err := generatePSK()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("independent CSPRNG PSKs unexpectedly matched")
	}
	encoded := encodePSK(first)
	if len(encoded) != pskSize*2 {
		t.Fatalf("encoded PSK length = %d, want %d", len(encoded), pskSize*2)
	}
	roundTrip, err := decodePSK(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if roundTrip != first {
		t.Fatal("PSK encoding round trip changed key material")
	}
}

func TestDecodePSKSet(t *testing.T) {
	first := [pskSize]byte{1}
	second := [pskSize]byte{2}
	encoded := encodePSK(first) + "," + base64.RawURLEncoding.EncodeToString(second[:])
	keys, err := decodePSKSet(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != first || keys[1] != second {
		t.Fatalf("decoded keyring mismatch: %#v", keys)
	}
}

func TestDecodePSKSetRejectsInvalidKeyrings(t *testing.T) {
	key := encodePSK([pskSize]byte{1})
	cases := []string{
		"",
		"," + key,
		key + ",",
		key + ", " + key,
		key + "," + key,
		strings.Join(make([]string, maxPSKKeyringEntries+1), ","),
	}
	for _, input := range cases {
		if _, err := decodePSKSet(input); err == nil {
			t.Fatalf("decodePSKSet(%q) unexpectedly succeeded", input)
		}
	}
}
