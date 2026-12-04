package tunnel

import (
	"testing"
	"time"
)

func offer(chunkKB, windowMB, workers int, timeout time.Duration, modes ...string) sessionConfigOffer {
	return sessionConfigOffer{
		ProtocolVersion: offeredProtoVersion,
		ChunkSizeBytes: chunkKB * 1000,
		WindowSizeBytes: int64(windowMB) << 20,
		MaxPollWorkers: workers,
		LongPollTimeout: timeout,
		Modes: modes,
		PadBody: true,
	}
}

func TestNegotiateSessionConfig(t *testing.T) {
	tests := []struct {
		name string
		client, server sessionConfigOffer
		want negotiatedSessionConfig
	}{
		{
			name: "client chunk larger",
			client: offer(256, 16, 16, 10*time.Second, "stream", "poll"),
			server: offer(128, 8, 8, 5*time.Second, "stream", "poll"),
			want: negotiatedSessionConfig{ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 128000, WindowSizeBytes: 8 << 20, MaxPollWorkers: 8, LongPollTimeout: 5*time.Second, Mode: "stream", PadBody: true},
		},
		{
			name: "server chunk larger",
			client: offer(128, 8, 8, 10*time.Second, "poll", "stream"),
			server: offer(256, 16, 16, 3*time.Second, "stream", "poll"),
			want: negotiatedSessionConfig{ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 128000, WindowSizeBytes: 8 << 20, MaxPollWorkers: 8, LongPollTimeout: 3*time.Second, Mode: "poll", PadBody: true},
		},
		{
			name: "padding requires both peers",
			client: offer(256, 8, 8, 5*time.Second, "poll"),
			server: func() sessionConfigOffer { o := offer(256, 8, 8, 5*time.Second, "poll"); o.PadBody = false; return o }(),
			want: negotiatedSessionConfig{ProtocolVersion: offeredProtoVersion, ChunkSizeBytes: 256000, WindowSizeBytes: 8 << 20, MaxPollWorkers: 8, LongPollTimeout: 5*time.Second, Mode: "poll", PadBody: false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := negotiateSessionConfig(tt.client, tt.server)
			if err != nil { t.Fatalf("negotiateSessionConfig: %v", err) }
			if got != tt.want { t.Fatalf("negotiated config = %+v, want %+v", got, tt.want) }
		})
	}
}

func TestNegotiateSessionConfigRejectsInvalidOffers(t *testing.T) {
	valid := offer(256, 8, 8, 5*time.Second, "stream", "poll")
	tests := []struct {
		name string
		client, server sessionConfigOffer
	}{
		{name: "protocol mismatch", client: func() sessionConfigOffer { o:=valid; o.ProtocolVersion++; return o }(), server: valid},
		{name: "invalid chunk", client: func() sessionConfigOffer { o:=valid; o.ChunkSizeBytes=1; return o }(), server: valid},
		{name: "invalid window", client: func() sessionConfigOffer { o:=valid; o.WindowSizeBytes=0; return o }(), server: valid},
		{name: "invalid workers", client: func() sessionConfigOffer { o:=valid; o.MaxPollWorkers=1; return o }(), server: valid},
		{name: "no common mode", client: offer(256,8,8,5*time.Second,"stream"), server: offer(256,8,8,5*time.Second,"poll")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := negotiateSessionConfig(tt.client, tt.server); err == nil { t.Fatal("expected negotiation error") }
		})
	}
}
