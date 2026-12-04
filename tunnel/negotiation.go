package tunnel

import (
	"fmt"
	"time"
)

// sessionConfigOffer is the bounded set of transport capabilities exchanged
// during session setup. Values are normalized before they are serialized;
// zero values are not valid on the wire.
type sessionConfigOffer struct {
	ProtocolVersion int
	ChunkSizeBytes  int
	WindowSizeBytes int64
	MaxPollWorkers  int
	LongPollTimeout time.Duration
	Modes           []string
	PadBody         bool
}

// negotiatedSessionConfig is immutable for the lifetime of one session.
// Both peers derive the same values from the two authenticated offers.
type negotiatedSessionConfig struct {
	ProtocolVersion int
	ChunkSizeBytes  int
	WindowSizeBytes int64
	MaxPollWorkers  int
	LongPollTimeout time.Duration
	Mode            string
	PadBody         bool
}

func normalizeSessionOffer(o sessionConfigOffer) sessionConfigOffer {
	if o.ChunkSizeBytes == 0 {
		o.ChunkSizeBytes = int(currentMaxSendBufSize())
	}
	if o.WindowSizeBytes == 0 {
		o.WindowSizeBytes = 8 << 20
	}
	if o.MaxPollWorkers == 0 {
		o.MaxPollWorkers = maxPumpWorkers
	}
	if o.LongPollTimeout == 0 {
		o.LongPollTimeout = longPollTimeout
	}
	return o
}

func validateSessionOffer(o sessionConfigOffer) error {
	if o.ProtocolVersion != offeredProtoVersion {
		return fmt.Errorf("unsupported session protocol version %d (want %d)", o.ProtocolVersion, offeredProtoVersion)
	}
	if o.ChunkSizeBytes < 16*1000 || o.ChunkSizeBytes > 900*1000 {
		return fmt.Errorf("chunk size must be between 16000 and 900000 bytes")
	}
	if o.WindowSizeBytes < 1<<20 || o.WindowSizeBytes > 64<<20 {
		return fmt.Errorf("window size must be between 1 and 64 MiB")
	}
	if o.MaxPollWorkers < minPumpWorkers || o.MaxPollWorkers > maxPollWorkersLimit {
		return fmt.Errorf("poll workers must be between %d and %d", minPumpWorkers, maxPollWorkersLimit)
	}
	if o.LongPollTimeout < time.Second || o.LongPollTimeout > 60*time.Second || o.LongPollTimeout%time.Millisecond != 0 {
		return fmt.Errorf("long-poll timeout must be between 1s and 60s in whole milliseconds")
	}
	if len(o.Modes) == 0 {
		return fmt.Errorf("at least one transport mode is required")
	}
	seenModes := make(map[string]struct{}, len(o.Modes))
	for _, mode := range o.Modes {
		if mode != "stream" && mode != "poll" {
			return fmt.Errorf("unsupported transport mode %q", mode)
		}
		if _, exists := seenModes[mode]; exists {
			return fmt.Errorf("duplicate transport mode %q", mode)
		}
		seenModes[mode] = struct{}{}
	}
	return nil
}

// negotiateSessionConfig calculates the common session parameters. Chunk,
// window and worker ceilings are bounded by the smaller offer. The server's
// long-poll timeout is authoritative because it controls how long the origin
// actually parks a request. Mode follows the client's preference order, and
// transport-level padding is enabled only when both sides support it.
func negotiateSessionConfig(client, server sessionConfigOffer) (negotiatedSessionConfig, error) {
	client = normalizeSessionOffer(client)
	server = normalizeSessionOffer(server)
	if err := validateSessionOffer(client); err != nil {
		return negotiatedSessionConfig{}, fmt.Errorf("invalid client offer: %w", err)
	}
	if err := validateSessionOffer(server); err != nil {
		return negotiatedSessionConfig{}, fmt.Errorf("invalid server offer: %w", err)
	}
	if client.ProtocolVersion != server.ProtocolVersion {
		return negotiatedSessionConfig{}, fmt.Errorf("protocol version mismatch: client=%d server=%d", client.ProtocolVersion, server.ProtocolVersion)
	}

	mode := ""
	for _, preferred := range client.Modes {
		for _, supported := range server.Modes {
			if preferred == supported {
				mode = preferred
				break
			}
		}
		if mode != "" {
			break
		}
	}
	if mode == "" {
		return negotiatedSessionConfig{}, fmt.Errorf("client and server have no common transport mode")
	}

	minInt := func(a, b int) int {
		if a < b {
			return a
		}
		return b
	}
	minInt64 := func(a, b int64) int64 {
		if a < b {
			return a
		}
		return b
	}
	return negotiatedSessionConfig{
		ProtocolVersion: client.ProtocolVersion,
		ChunkSizeBytes:  minInt(client.ChunkSizeBytes, server.ChunkSizeBytes),
		WindowSizeBytes: minInt64(client.WindowSizeBytes, server.WindowSizeBytes),
		MaxPollWorkers:  minInt(client.MaxPollWorkers, server.MaxPollWorkers),
		LongPollTimeout: server.LongPollTimeout,
		Mode:            mode,
		PadBody:         client.PadBody && server.PadBody,
	}, nil
}
