package tunnel

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/flynn/noise"
)

func TestBuildV6NoisePrologueCanonical(t *testing.T) {
	ctx := v6NoiseContext{Path: "/stream"}
	ctx.SessionID[0] = 0x42
	first, err := buildV6NoisePrologue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildV6NoisePrologue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("same context produced different prologue")
	}
	ctx.Path = "/other"
	third, err := buildV6NoisePrologue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, third) {
		t.Fatal("path change did not change prologue")
	}
	ctx.Path = "/stream"
	ctx.SessionID[1] = 0x43
	fourth, err := buildV6NoisePrologue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, fourth) {
		t.Fatal("session ID change did not change prologue")
	}
}

func TestBuildV6NoisePrologueRejectsNonCanonicalPath(t *testing.T) {
	for _, path := range []string{"", "stream", "/a/../b", "/a/./b", "/a?x=1", "/a#fragment", "/a%2e%2e/b", "/a//b", "/a\\b", "/a\x00b"} {
		t.Run(strings.ReplaceAll(path, "/", "_"), func(t *testing.T) {
			if _, err := buildV6NoisePrologue(v6NoiseContext{Path: path}); !errors.Is(err, errInvalidNoisePrologue) {
				t.Fatalf("path %q error = %v, want errInvalidNoisePrologue", path, err)
			}
		})
	}
}

func TestV6NoiseHandshakeBindsPSKAndPrologue(t *testing.T) {
	psk := [pskSize]byte{1, 2, 3}
	clientPrologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		t.Fatal(err)
	}
	serverPrologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/other"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newV6NoiseHandshakeState(psk, clientPrologue, true)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newV6NoiseHandshakeState(psk, serverPrologue, false)
	if err != nil {
		t.Fatal(err)
	}
	message1, _, err := writeV6NoiseHandshakeMessage(client, []byte("client offer"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(server, message1, false); err == nil {
		t.Fatal("handshake accepted mismatched prologue")
	}

	wrongPSK := [pskSize]byte{9, 8, 7}
	server, err = newV6NoiseHandshakeState(wrongPSK, clientPrologue, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err = newV6NoiseHandshakeState(psk, clientPrologue, true)
	if err != nil {
		t.Fatal(err)
	}
	message1, _, err = writeV6NoiseHandshakeMessage(client, []byte("client offer"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(server, message1, false); err == nil {
		t.Fatal("handshake accepted wrong PSK")
	}
}

func TestV6NoiseHandshakeDirectionalStates(t *testing.T) {
	psk := [pskSize]byte{0x11, 0x22, 0x33}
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
	m1, _, err := writeV6NoiseHandshakeMessage(client, []byte("client"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(server, m1, false); err != nil {
		t.Fatal(err)
	}
	m2, serverStates, err := writeV6NoiseHandshakeMessage(server, []byte("server"), false)
	if err != nil {
		t.Fatal(err)
	}
	clientPayload, clientStates, err := readV6NoiseHandshakeMessage(client, m2, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(clientPayload) != "server" {
		t.Fatalf("server payload = %q", clientPayload)
	}
	clientCipher := clientStates.Send.Cipher()
	serverCipher := serverStates.Receive.Cipher()
	ciphertext := clientCipher.Encrypt(nil, 0, []byte("ad"), []byte("client data"))
	plaintext, err := serverCipher.Decrypt(nil, 0, []byte("ad"), ciphertext)
	if err != nil || string(plaintext) != "client data" {
		t.Fatalf("client-to-server transport mismatch: plaintext=%q err=%v", plaintext, err)
	}
	serverCipher = serverStates.Send.Cipher()
	clientCipher = clientStates.Receive.Cipher()
	ciphertext = serverCipher.Encrypt(nil, 0, []byte("ad"), []byte("server data"))
	plaintext, err = clientCipher.Decrypt(nil, 0, []byte("ad"), ciphertext)
	if err != nil || string(plaintext) != "server data" {
		t.Fatalf("server-to-client transport mismatch: plaintext=%q err=%v", plaintext, err)
	}
}

func TestFlynnNoiseNNpsk0ChaChaPolySHA256Vector(t *testing.T) {
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pskBytes := decode("2176657279736563726574766572797365637265747665727973656372657421")
	var psk [pskSize]byte
	copy(psk[:], pskBytes)
	client, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:     noise.HandshakeNN, Initiator: true,
		Random:       bytes.NewReader(decode("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")),
		PresharedKey: psk[:], PresharedKeyPlacement: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:     noise.HandshakeNN, Initiator: false,
		Random:       bytes.NewReader(decode("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60")),
		PresharedKey: psk[:], PresharedKeyPlacement: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	message1, _, _, err := client.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(message1); got != "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254e7136508cb8178281204abd62e9f2a3e" {
		t.Fatalf("Noise vector message 1 mismatch: %s", got)
	}
	if _, _, _, err := server.ReadMessage(nil, message1); err != nil {
		t.Fatal(err)
	}
	message2, serverFirst, serverSecond, err := server.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(message2); got != "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d48466922f3b7824001193c077abd8b7a73030" {
		t.Fatalf("Noise vector message 2 mismatch: %s", got)
	}
	_, clientFirst, clientSecond, err := client.ReadMessage(nil, message2)
	if err != nil {
		t.Fatal(err)
	}
	clientStates, err := mapV6NoiseTransportStates(clientFirst, clientSecond, true)
	if err != nil {
		t.Fatal(err)
	}
	serverStates, err := mapV6NoiseTransportStates(serverFirst, serverSecond, false)
	if err != nil {
		t.Fatal(err)
	}

	clientCipher := clientStates.Send.Cipher()
	serverCipher := serverStates.Receive.Cipher()
	clientPayload := decode("79656c6c6f777375626d6172696e65")
	ciphertext := clientCipher.Encrypt(nil, 0, nil, clientPayload)
	if got := hex.EncodeToString(ciphertext); got != "b349a522c145762c7c737ac1d1425ce1fb25c7cca626177ee4ceed3cd6fb3d" {
		t.Fatalf("Noise vector transport message 1 mismatch: %s", got)
	}
	plaintext, err := serverCipher.Decrypt(nil, 0, nil, ciphertext)
	if err != nil || !bytes.Equal(plaintext, clientPayload) {
		t.Fatalf("Noise vector transport decrypt failed: %x %v", plaintext, err)
	}

	serverCipher = serverStates.Send.Cipher()
	clientCipher = clientStates.Receive.Cipher()
	serverPayload := decode("7375626d6172696e6579656c6c6f77")
	ciphertext = serverCipher.Encrypt(nil, 0, nil, serverPayload)
	if got := hex.EncodeToString(ciphertext); got != "b41e24399dc3f1ad2faf82868700e4bf31bb89f6616e1d6a92802bb8ad80d6" {
		t.Fatalf("Noise vector transport message 2 mismatch: %s", got)
	}
	plaintext, err = clientCipher.Decrypt(nil, 0, nil, ciphertext)
	if err != nil || !bytes.Equal(plaintext, serverPayload) {
		t.Fatalf("Noise vector reverse transport decrypt failed: %x %v", plaintext, err)
	}
}

func TestV6NoiseHandshakeMessageBounds(t *testing.T) {
	psk := [pskSize]byte{1}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writeV6NoiseHandshakeMessage(state, bytes.Repeat([]byte("x"), v6NoiseMaxPayload+1), true); !errors.Is(err, errInvalidNoiseMessage) {
		t.Fatalf("oversized payload error = %v", err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(state, make([]byte, 47), true); !errors.Is(err, errInvalidNoiseMessage) {
		t.Fatalf("short message error = %v", err)
	}
	if _, _, err := readV6NoiseHandshakeMessage(state, make([]byte, v6NoiseMaxMessage+1), true); !errors.Is(err, errInvalidNoiseMessage) {
		t.Fatalf("oversized message error = %v", err)
	}
	if _, _, err := writeV6NoiseHandshakeMessage(nil, nil, true); !errors.Is(err, errInvalidNoiseMessage) {
		t.Fatalf("nil state error = %v", err)
	}
}

func TestGenerateV6SessionID(t *testing.T) {
	first, err := generateV6SessionID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateV6SessionID()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("independent session IDs unexpectedly matched")
	}
	if first == ([16]byte{}) || second == ([16]byte{}) {
		t.Fatal("CSPRNG returned an all-zero session ID")
	}
}

func TestV6NoiseHandshakePSKKeyringSelection(t *testing.T) {
	keys := [][pskSize]byte{
		{1, 2, 3},
		{4, 5, 6},
		{7, 8, 9},
	}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newV6NoiseHandshakeState(keys[1], prologue, true)
	if err != nil {
		t.Fatal(err)
	}
	message1, _, err := writeV6NoiseHandshakeMessage(client, []byte("client offer"), true)
	if err != nil {
		t.Fatal(err)
	}

	server, payload, err := readV6NoiseHandshakeMessageWithPSKSet(keys, prologue, message1)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "client offer" {
		t.Fatalf("client payload = %q", payload)
	}
	message2, serverStates, err := writeV6NoiseHandshakeMessage(server, []byte("server answer"), false)
	if err != nil {
		t.Fatal(err)
	}
	answer, clientStates, err := readV6NoiseHandshakeMessage(client, message2, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(answer) != "server answer" {
		t.Fatalf("server payload = %q", answer)
	}
	if clientStates.Send == nil || clientStates.Receive == nil ||
		serverStates.Send == nil || serverStates.Receive == nil {
		t.Fatal("keyring handshake did not produce directional transport states")
	}
}

func TestV6NoiseHandshakePSKKeyringRejectsNoMatchAndDuplicates(t *testing.T) {
	psk := [pskSize]byte{1, 2, 3}
	wrong := [pskSize]byte{9, 8, 7}
	prologue, err := buildV6NoisePrologue(v6NoiseContext{Path: "/stream"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newV6NoiseHandshakeState(psk, prologue, true)
	if err != nil {
		t.Fatal(err)
	}
	message, _, err := writeV6NoiseHandshakeMessage(client, []byte("offer"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readV6NoiseHandshakeMessageWithPSKSet([][pskSize]byte{wrong}, prologue, message); !errors.Is(err, errV6NoiseHandshakeAuth) {
		t.Fatalf("no-match error = %v, want generic handshake authentication failure", err)
	}
	if _, _, err := readV6NoiseHandshakeMessageWithPSKSet([][pskSize]byte{psk, psk}, prologue, message); !errors.Is(err, errInvalidPSKSet) {
		t.Fatalf("duplicate-key error = %v, want invalid keyring", err)
	}
}
