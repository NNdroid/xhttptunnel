package tunnel

import (
	"fmt"
	"testing"
	"time"
)

func TestPruneProtoCacheRemovesExpiredEntries(t *testing.T) {
	protoMu.Lock()
	oldCache := protoCache
	protoCache = map[string]protoEntry{
		"expired": {protocol: "h3", expiry: time.Unix(100, 0)},
		"live":    {protocol: "h2", expiry: time.Unix(300, 0)},
	}
	pruneProtoCacheLocked(time.Unix(200, 0))
	_, expiredExists := protoCache["expired"]
	live, liveExists := protoCache["live"]
	protoCache = oldCache
	protoMu.Unlock()

	if expiredExists {
		t.Fatal("expired protocol cache entry was retained")
	}
	if !liveExists || live.protocol != "h2" {
		t.Fatal("unexpired protocol cache entry was removed")
	}
}

func TestPruneProtoCacheEnforcesCapacity(t *testing.T) {
	protoMu.Lock()
	oldCache := protoCache
	protoCache = make(map[string]protoEntry, protoCacheMaxEntries+1)
	base := time.Unix(1_000, 0)
	for i := 0; i <= protoCacheMaxEntries; i++ {
		protoCache[fmt.Sprintf("endpoint-%03d", i)] = protoEntry{
			protocol: "h2",
			expiry:   base.Add(time.Duration(i) * time.Second),
		}
	}
	pruneProtoCacheLocked(base)
	_, oldestExists := protoCache["endpoint-000"]
	length := len(protoCache)
	protoCache = oldCache
	protoMu.Unlock()

	if length != protoCacheMaxEntries {
		t.Fatalf("protocol cache size = %d, want %d", length, protoCacheMaxEntries)
	}
	if oldestExists {
		t.Fatal("protocol cache did not evict the entry closest to expiry")
	}
}
