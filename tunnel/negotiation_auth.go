package tunnel

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// sessionConfigWireVersion versions the compact, canonical header encoding
// independently from the tunnel frame format.
const sessionConfigWireVersion = 1

const sessionConfigAuthDomain = "xhttptunnel/session-config/v1"

// marshalSessionOffer produces a canonical URL-safe header value. Field order
// is fixed and modes are kept in preference order; no JSON whitespace or map
// ordering can make equivalent offers serialize differently.
func marshalSessionOffer(in sessionConfigOffer) (string, error) {
	o := normalizeSessionOffer(in)
	if err := validateSessionOffer(o); err != nil {
		return "", err
	}
	fields := []string{
		strconv.Itoa(sessionConfigWireVersion),
		strconv.Itoa(o.ProtocolVersion),
		strconv.Itoa(o.ChunkSizeBytes),
		strconv.FormatInt(o.WindowSizeBytes, 10),
		strconv.Itoa(o.MaxPollWorkers),
		strconv.FormatInt(int64(o.LongPollTimeout/time.Millisecond), 10),
		strings.Join(o.Modes, ","),
		strconv.FormatBool(o.PadBody),
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(fields, "|"))), nil
}

func unmarshalSessionOffer(value string) (sessionConfigOffer, error) {
	var o sessionConfigOffer
	if len(value) == 0 || len(value) > 512 {
		return o, fmt.Errorf("invalid session config header length")
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return o, fmt.Errorf("decode session config: %w", err)
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 8 {
		return o, fmt.Errorf("invalid session config field count")
	}
	version, e1 := strconv.Atoi(fields[0])
	o.ProtocolVersion, e1 = strconv.Atoi(fields[1])
	o.ChunkSizeBytes, e2 := strconv.Atoi(fields[2])
	o.WindowSizeBytes, e3 := strconv.ParseInt(fields[3], 10, 64)
	o.MaxPollWorkers, e4 := strconv.Atoi(fields[4])
	timeoutMS, e5 := strconv.ParseInt(fields[5], 10, 64)
	pad, e6 := strconv.ParseBool(fields[7])
	if e0 != nil || e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return sessionConfigOffer{}, fmt.Errorf("invalid numeric or boolean session config field")
	}
	if version != sessionConfigWireVersion {
		return sessionConfigOffer{}, fmt.Errorf("unsupported session config encoding %d", version)
	}
	o.LongPollTimeout = time.Duration(timeoutMS) * time.Millisecond
	if fields[6] == "" {
		return sessionConfigOffer{}, fmt.Errorf("empty session mode list")
	}
	o.Modes = strings.Split(fields[6], ",")
	o.PadBody = pad
	if err := validateSessionOffer(o); err != nil {
		return sessionConfigOffer{}, err
	}
	// Reject non-canonical encodings so signatures always identify one exact
	// representation and malformed duplicates cannot be normalized silently.
	canonical, err := marshalSessionOffer(o)
	if err != nil || canonical != value {
		return sessionConfigOffer{}, fmt.Errorf("non-canonical session config encoding")
	}
	return o, nil
}

// sessionConfigMAC binds an offer or answer to the PSK and session identifier.
// The payload is itself canonical base64url data and is compared in constant
// time by verifySessionConfigMAC.
func sessionConfigMAC(psk, sessionID, payload string) string {
	sum := sha256.Sum256([]byte(sessionConfigAuthDomain + "\x00" + sessionID + "\x00" + payload))
	return authMAC(psk, sum[:])
}

func verifySessionConfigMAC(psk, sessionID, payload, signature string) bool {
	return authMACMatches(psk, []byte(sessionConfigAuthDomain+"\x00"+sessionID+"\x00"+payload), signature)
}
