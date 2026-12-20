package cache

import (
	"context"
	"testing"

	"github.com/apimgr/qurvynex/src/blocklist"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/geoip"
)

func TestWarmSecuritySummariesStoresOnlyMetadata(t *testing.T) {
	ctx := context.Background()
	backend := NewMemory()
	blocks, err := blocklist.Open(t.TempDir(), config.Blocklists{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	geo := geoip.Open(t.TempDir(), true, config.GeoIPDatabases{ASN: true, Country: true, City: true})
	WarmSecuritySummaries(ctx, backend, blocks, geo)

	blocklistValue, ok := backend.Get(ctx, "security:blocklist")
	if !ok {
		t.Fatal("security:blocklist was not warmed")
	}
	if summary, ok := blocklistValue.(blocklist.Summary); !ok || summary.TotalRules != 0 {
		t.Fatalf("security:blocklist = %#v, want a zero-rule summary", blocklistValue)
	}
	geoValue, ok := backend.Get(ctx, "geoip:info")
	if !ok {
		t.Fatal("geoip:info was not warmed")
	}
	if info, ok := geoValue.(geoip.DatabaseInfo); !ok || len(info.Databases) != 0 {
		t.Fatalf("geoip:info = %#v, want empty metadata", geoValue)
	}
}
