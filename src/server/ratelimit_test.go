package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/metrics"
	"github.com/apimgr/qurvynex/src/security"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func testRateLimitConfig() config.RateLimit {
	return config.RateLimit{
		Read:        config.RateLimitClass{Requests: 2, Window: 60},
		Write:       config.RateLimitClass{Requests: 1, Window: 60},
		Health:      config.RateLimitClass{Requests: 5, Window: 60},
		GlobalBurst: 10,
	}
}

func TestRateLimiterPublishesCacheMetrics(t *testing.T) {
	m := metrics.New(config.Metrics{Enabled: true})
	rl := NewRateLimiter(testRateLimitConfig())
	rl.SetMetrics(m)
	rl.Allow("192.0.2.10", rlRead)
	rl.Allow("192.0.2.10", rlRead)
	if got := testutil.ToFloat64(m.CacheMissesTotal.WithLabelValues("rate_limit")); got != 1 {
		t.Errorf("misses = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.CacheHitsTotal.WithLabelValues("rate_limit")); got != 1 {
		t.Errorf("hits = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.CacheSize.WithLabelValues("rate_limit")); got != 2 {
		t.Errorf("size = %v, want 2", got)
	}
}

func TestRateLimiterAllowsWithinLimit(t *testing.T) {
	rl := NewRateLimiter(testRateLimitConfig())

	allowed, _ := rl.Allow("1.2.3.4", rlRead)
	if !allowed {
		t.Fatal("first request should be allowed")
	}
	allowed, _ = rl.Allow("1.2.3.4", rlRead)
	if !allowed {
		t.Fatal("second request (at limit) should be allowed")
	}
}

func TestRateLimiterBlocksOverLimit(t *testing.T) {
	rl := NewRateLimiter(testRateLimitConfig())

	rl.Allow("1.2.3.4", rlRead)
	rl.Allow("1.2.3.4", rlRead)
	allowed, retryAfter := rl.Allow("1.2.3.4", rlRead)
	if allowed {
		t.Fatal("third request should be blocked (limit is 2)")
	}
	if retryAfter < 1 {
		t.Errorf("retryAfter = %d, want >= 1", retryAfter)
	}
}

func TestRateLimiterSetConfigAppliesWithoutResettingCounters(t *testing.T) {
	rl := NewRateLimiter(testRateLimitConfig())
	if allowed, _ := rl.Allow("192.0.2.44", rlRead); !allowed {
		t.Fatal("initial request should be allowed")
	}
	updated := testRateLimitConfig()
	updated.Read.Requests = 1
	rl.SetConfig(updated)
	if allowed, _ := rl.Allow("192.0.2.44", rlRead); allowed {
		t.Fatal("request exceeded the reloaded rate limit")
	}
}

func TestWeightedRateLimitCountsDeniedAttemptsAndWeightsPreviousWindow(t *testing.T) {
	counters := map[string]weightedCounter{}
	start := time.Unix(120, 0)
	for i := 0; i < 3; i++ {
		if allowed, _ := incrementWeighted(counters, "opaque", time.Minute, 3, start); !allowed {
			t.Fatalf("request %d should fit at the limit", i+1)
		}
	}
	if allowed, _ := incrementWeighted(counters, "opaque", time.Minute, 3, start); allowed {
		t.Fatal("fourth request should be denied")
	}
	if got := counters["opaque"].count; got != 4 {
		t.Fatalf("denied attempt count = %d, want 4", got)
	}
	if allowed, _ := incrementWeighted(counters, "opaque", time.Minute, 3, start.Add(90*time.Second)); !allowed {
		t.Fatal("weighted previous-window traffic should decay to the limit in the next window")
	}
}

func TestRateLimitStorageKeysAreHMACDerived(t *testing.T) {
	key := security.RateLimitKey("installation-secret", "192.0.2.1", "read")
	if strings.Contains(key, "192.0.2.1") || len(key) != 64 {
		t.Fatalf("rate-limit key = %q, want opaque SHA-256 hex digest", key)
	}
}

func TestStrictAndFailedAuthenticationCounters(t *testing.T) {
	cfg := testRateLimitConfig()
	cfg.Strict = config.RateLimitClass{Requests: 1, Window: 900}
	cfg.AuthFailures = config.RateLimitClass{Requests: 2, Window: 900}
	rl := NewRateLimiter(cfg)
	rl.ConfigurePersistence("secret", nil)
	if allowed, _ := rl.AllowStrict("owner:one"); !allowed {
		t.Fatal("first strict action should be allowed")
	}
	if allowed, _ := rl.AllowStrict("owner:one"); allowed {
		t.Fatal("second strict action should be limited")
	}
	if allowed, _ := rl.AllowStrict("owner:two"); !allowed {
		t.Fatal("strict limits should be independent per owner")
	}
	if allowed, _ := rl.AllowAuthFailure("192.0.2.7", true); !allowed {
		t.Fatal("first failed authentication should remain below lockout threshold")
	}
	if allowed, _ := rl.AllowAuthFailure("192.0.2.7", true); allowed {
		t.Fatal("the attempt reaching the lockout threshold should be blocked")
	}
	if allowed, _ := rl.AllowAuthFailure("192.0.2.7", false); allowed {
		t.Fatal("a valid request from a locked-out IP should remain blocked")
	}
	if allowed, _ := rl.AllowAuthFailure("192.0.2.8", false); !allowed {
		t.Fatal("another IP should not inherit the lockout")
	}
}

func TestRateLimiterShutdownFlushesSnapshot(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("db.Open(): %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("store.Close(): %v", err)
		}
	})
	rl := NewRateLimiter(testRateLimitConfig())
	rl.ConfigurePersistence("installation-secret", store)
	rl.Allow("192.0.2.10", rlRead)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rl.stopPersistence(ctx); err != nil {
		t.Fatalf("stopPersistence(): %v", err)
	}
	stored, err := db.LoadRateLimitCounters(ctx, store)
	if err != nil {
		t.Fatalf("LoadRateLimitCounters(): %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("persisted counters = %d, want class and global pair", len(stored))
	}
	for _, counter := range stored {
		if strings.Contains(counter.Key, "192.0.2.10") {
			t.Error("persisted counter contains raw client IP")
		}
	}
}

func TestServerShutdownFlushesAPIAndReportCounters(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("db.Open(): %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("store.Close(): %v", err)
		}
	})
	rl := NewRateLimiter(testRateLimitConfig())
	rl.ConfigurePersistence("installation-secret", store)
	rl.Allow("192.0.2.10", rlRead)
	reports := newReportLimiter(config.Reports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10}, reportLimiterOptions{secret: "installation-secret", store: store})
	reports.allow("192.0.2.10", time.Now())
	srv := &Server{stats: NewStats(), reportLimiter: reports, runtimeDeps: &deps{rateLimiter: rl}}
	if err := srv.Shutdown(); err != nil {
		t.Fatalf("Server.Shutdown(): %v", err)
	}
	stored, err := db.LoadRateLimitCounters(context.Background(), store)
	if err != nil {
		t.Fatalf("LoadRateLimitCounters(): %v", err)
	}
	if len(stored) != 3 {
		t.Fatalf("persisted API/report counters = %d, want 3", len(stored))
	}
}

func TestRateLimiterIndependentPerIP(t *testing.T) {
	rl := NewRateLimiter(testRateLimitConfig())

	rl.Allow("1.2.3.4", rlRead)
	rl.Allow("1.2.3.4", rlRead)
	allowed, _ := rl.Allow("5.6.7.8", rlRead)
	if !allowed {
		t.Error("a different IP should have its own independent window")
	}
}

func TestRateLimiterIndependentPerClass(t *testing.T) {
	rl := NewRateLimiter(testRateLimitConfig())

	rl.Allow("1.2.3.4", rlWrite)
	allowed, _ := rl.Allow("1.2.3.4", rlWrite)
	if allowed {
		t.Fatal("write class limit is 1, second write should be blocked")
	}
	allowed, _ = rl.Allow("1.2.3.4", rlRead)
	if !allowed {
		t.Error("read class should be unaffected by write class exhaustion")
	}
}

func TestRateLimiterGlobalBurst(t *testing.T) {
	cfg := config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1000, Window: 60},
		Write:       config.RateLimitClass{Requests: 1000, Window: 60},
		Health:      config.RateLimitClass{Requests: 1000, Window: 60},
		GlobalBurst: 2,
	}
	rl := NewRateLimiter(cfg)

	rl.Allow("1.2.3.4", rlRead)
	rl.Allow("1.2.3.4", rlWrite)
	allowed, _ := rl.Allow("1.2.3.4", rlHealth)
	if allowed {
		t.Fatal("global burst of 2 should block the third request across classes")
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		method string
		path   string
		want   rlClass
	}{
		{"GET", "/api/v1/items", rlRead},
		{"HEAD", "/api/v1/items", rlRead},
		{"POST", "/api/v1/items", rlWrite},
		{"DELETE", "/api/v1/items", rlWrite},
		{"GET", "/server/healthz", rlHealth},
		{"GET", "/healthz", rlHealth},
		{"GET", "/api/healthz", rlHealth},
		{"GET", "/api/v1/server/healthz", rlHealth},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			if got := classify(tt.method, tt.path); got != tt.want {
				t.Errorf("classify(%q, %q) = %v, want %v", tt.method, tt.path, got, tt.want)
			}
		})
	}
}
