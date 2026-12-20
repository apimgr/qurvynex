package cache

import (
	"context"

	"github.com/apimgr/qurvynex/src/blocklist"
	"github.com/apimgr/qurvynex/src/geoip"
)

// WarmSecuritySummaries stores metadata only; blocklist rules and GeoIP data
// files remain in their dedicated managers and never enter the cache.
func WarmSecuritySummaries(ctx context.Context, backend Cache, blocks *blocklist.Manager, geo *geoip.Manager) {
	if backend == nil {
		return
	}
	if blocks != nil {
		backend.Set(ctx, "security:blocklist", blocks.Summary(), TTLBlocklist)
	}
	if geo != nil {
		backend.Set(ctx, "geoip:info", geo.Info(), TTLGeoIP)
	}
}
