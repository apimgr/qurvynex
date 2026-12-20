package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/blocklist"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
)

// TestAllowlistLookupContains covers a matching CIDR, a non-matching IP,
// an unparseable IP, an empty lookup, and a malformed config entry that
// must be skipped rather than crashing NewAllowlistLookup.
func TestAllowlistLookupContains(t *testing.T) {
	l := NewAllowlistLookup([]config.AllowlistEntry{
		{CIDR: "10.0.0.0/8"},
		{CIDR: "not-a-cidr"},
	})

	if !l.Contains("10.1.2.3") {
		t.Error("expected 10.1.2.3 to be allowlisted under 10.0.0.0/8")
	}
	if l.Contains("192.168.1.1") {
		t.Error("expected 192.168.1.1 to not be allowlisted")
	}
	if l.Contains("not-an-ip") {
		t.Error("expected an unparseable address to never match")
	}

	empty := NewAllowlistLookup(nil)
	if empty.Contains("10.1.2.3") {
		t.Error("expected an empty allowlist to match nothing")
	}
	var nilLookup *AllowlistLookup
	if nilLookup.Contains("10.1.2.3") {
		t.Error("expected a nil *AllowlistLookup to match nothing")
	}
}

func TestBlockStorePersistsTemporaryBlocksAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, err := db.Open(path, db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	first := NewBlockStore(nil, nil, store)
	if err := first.BlockTemporarily("203.0.113.8", "request flood", time.Hour, now); err != nil {
		t.Fatalf("persist block: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Open(path, db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened database: %v", err)
		}
	})
	second := NewBlockStore(nil, nil, reopened)
	if err := second.LoadError(); err != nil {
		t.Fatalf("restore blocks: %v", err)
	}
	block, blocked := second.Blocked("203.0.113.8", now.Add(time.Minute))
	if !blocked || block.Reason != "request flood" || block.OffenseCount != 1 {
		t.Fatalf("restored block = %#v, %v", block, blocked)
	}
	allow := NewAllowlistLookup([]config.AllowlistEntry{{CIDR: "203.0.113.8/32"}})
	if released, err := second.ReleaseAllowlisted(allow); err != nil || released != 1 {
		t.Fatalf("release allowlisted block = %d, err=%v; want 1, nil", released, err)
	}
	var persisted int
	if err := reopened.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM ip_blocks WHERE ip = ?`, "203.0.113.8").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatal("allowlisted block remained persisted after release")
	}

	if err := db.SaveIPBlock(context.Background(), reopened, db.IPBlockRecord{
		IP: "198.51.100.9", Reason: "expired", BlockedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Hour), OffenseCount: 1, AutoBlocked: true,
	}); err != nil {
		t.Fatal(err)
	}
	third := NewBlockStore(nil, nil, reopened)
	if _, blocked := third.Blocked("198.51.100.9", now); blocked {
		t.Fatal("expired persisted block remained active after load")
	}
	var expired int
	if err := reopened.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM ip_blocks WHERE ip = ?`, "198.51.100.9").Scan(&expired); err != nil {
		t.Fatal(err)
	}
	if expired != 0 {
		t.Fatal("expired persisted block was not removed during load")
	}
}

func TestBlocklistMiddlewareRejectsDownloadedIPAndDomain(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "firehol_level1.txt"), []byte("203.0.113.55\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "domains.txt"), []byte("blocked.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := blocklist.Open(dir, config.Blocklists{Enabled: true, ExtraSources: []config.BlocklistSource{{ID: "domains", Type: "domain", URL: "https://example.test/feed"}}})
	if err != nil {
		t.Fatal(err)
	}
	d := testDeps(t)
	d.blocklists = manager
	d.resolver = NewProxyResolver(nil)
	cfg := config.Default("unused")
	cfg.Server.Security.Blocklists.RejectMessage = "Access denied by this server."
	d.runtimeConfig = newBrandingStateStore(cfg)
	h := d.allowlistMiddleware(d.blocklistMiddleware(okHandler()))
	tests := []struct {
		name, remote, origin string
		want                 int
	}{
		{name: "IP source", remote: "203.0.113.55:1234", want: http.StatusForbidden},
		{name: "domain source", remote: "9.9.9.9:1234", origin: "https://blocked.example", want: http.StatusForbidden},
		{name: "unlisted", remote: "9.9.9.9:1234", origin: "https://ok.example", want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Accept", "application/json")
			req.RemoteAddr = tt.remote
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
			if tt.name != "unlisted" {
				var payload struct {
					Message string `json:"message"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
					t.Fatalf("decode blocklist response: %v", err)
				}
				if payload.Message != "Access denied by this server." {
					t.Errorf("blocklist message = %q, want configured operator message", payload.Message)
				}
			}
		})
	}
	resolver := NewProxyResolver(nil)
	resolver.SetOverlayHost(OverlayTor, "abc123def456.onion")
	d.resolver = resolver
	torRequest := httptest.NewRequest(http.MethodGet, "http://abc123def456.onion/", nil)
	torRequest.RemoteAddr = "127.0.0.1:1234"
	torRequest.Header.Set("Origin", "https://blocked.example")
	torResponse := httptest.NewRecorder()
	h.ServeHTTP(torResponse, torRequest)
	if torResponse.Code != http.StatusOK {
		t.Errorf("Tor request matched clearnet domain blocklist: status = %d, want %d", torResponse.Code, http.StatusOK)
	}
}

// TestBlockStorePermanentBlock proves a config-file entry blocks matching
// IPs and carries its configured reason.
func TestBlockStorePermanentBlock(t *testing.T) {
	s := NewBlockStore([]config.BlockedIPEntry{
		{CIDR: "203.0.113.0/24", Description: "known spammer"},
	}, nil)

	block, blocked := s.Blocked("203.0.113.5", time.Now())
	if !blocked {
		t.Fatal("expected 203.0.113.5 to be blocked by the permanent entry")
	}
	if block.Type != BlockTypePermanent {
		t.Errorf("Type = %q, want permanent", block.Type)
	}
	if block.Reason != "known spammer" {
		t.Errorf("Reason = %q, want %q", block.Reason, "known spammer")
	}

	if _, blocked := s.Blocked("198.51.100.1", time.Now()); blocked {
		t.Error("expected an unrelated IP to not be blocked")
	}
}

// TestBlockStoreTemporaryBlockExpiry proves a temporary block is active
// before its window ends and is treated as released at read time (even
// before ReleaseExpired runs), and that BlockTemporarily bumps the offense
// count across calls for the same IP.
func TestBlockStoreTemporaryBlockExpiry(t *testing.T) {
	s := NewBlockStore(nil, nil)
	now := time.Now()

	if err := s.BlockTemporarily("9.9.9.9", "request flood", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if _, blocked := s.Blocked("9.9.9.9", now.Add(30*time.Second)); !blocked {
		t.Error("expected the IP to still be blocked inside its window")
	}
	if _, blocked := s.Blocked("9.9.9.9", now.Add(2*time.Minute)); blocked {
		t.Error("expected the IP to be released once its window has passed, even without a sweep")
	}

	// A fresh IP is used here so the count starts from zero — offense
	// counts are cumulative per IP and the address above already has one.
	if err := s.BlockTemporarily("9.9.9.10", "request flood", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	block, _ := s.Blocked("9.9.9.10", now)
	if block.OffenseCount != 1 {
		t.Errorf("first BlockTemporarily OffenseCount = %d, want 1", block.OffenseCount)
	}
	if err := s.BlockTemporarily("9.9.9.10", "request flood", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	block2, _ := s.Blocked("9.9.9.10", now)
	if block2.OffenseCount != 2 {
		t.Errorf("second BlockTemporarily OffenseCount = %d, want 2 (cumulative)", block2.OffenseCount)
	}
}

// TestBlockStoreUnblock covers removing an existing temporary block and
// the false-return no-op when the IP was never blocked.
func TestBlockStoreUnblock(t *testing.T) {
	s := NewBlockStore(nil, nil)
	now := time.Now()
	if err := s.BlockTemporarily("9.9.9.9", "flood", time.Hour, now); err != nil {
		t.Fatal(err)
	}

	if ok, err := s.Unblock("9.9.9.9", "manual release"); err != nil || !ok {
		t.Fatal("expected Unblock to report true for an existing temporary block")
	}
	if _, blocked := s.Blocked("9.9.9.9", now); blocked {
		t.Error("expected the IP to be unblocked")
	}
	if ok, err := s.Unblock("9.9.9.9", "manual release"); err != nil || ok {
		t.Error("expected Unblock to report false for an already-released IP")
	}
}

// TestBlockStoreReleaseExpired proves the sweep releases only expired
// entries and reports the correct count.
func TestBlockStoreReleaseExpired(t *testing.T) {
	s := NewBlockStore(nil, nil)
	now := time.Now()
	if err := s.BlockTemporarily("1.1.1.1", "flood", time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if err := s.BlockTemporarily("2.2.2.2", "flood", time.Hour, now); err != nil {
		t.Fatal(err)
	}

	released, err := s.ReleaseExpired(now.Add(2 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if released != 1 {
		t.Fatalf("ReleaseExpired() = %d, want 1", released)
	}
	if _, blocked := s.Blocked("1.1.1.1", now.Add(2*time.Minute)); blocked {
		t.Error("expected 1.1.1.1 to be released")
	}
	if _, blocked := s.Blocked("2.2.2.2", now.Add(2*time.Minute)); !blocked {
		t.Error("expected 2.2.2.2 to still be blocked")
	}

	if got, err := s.ReleaseExpired(now.Add(2 * time.Minute)); err != nil || got != 0 {
		t.Errorf("second ReleaseExpired() = %d, want 0 (already released)", got)
	}
}

// TestBlockStoreReleaseAllowlisted proves an IP that is added to the
// allowlist has its temporary block released, and that a nil allowlist is
// a safe no-op.
func TestBlockStoreReleaseAllowlisted(t *testing.T) {
	s := NewBlockStore(nil, nil)
	now := time.Now()
	if err := s.BlockTemporarily("5.5.5.5", "flood", time.Hour, now); err != nil {
		t.Fatal(err)
	}

	if got, err := s.ReleaseAllowlisted(nil); err != nil || got != 0 {
		t.Errorf("ReleaseAllowlisted(nil) = %d, want 0", got)
	}
	if _, blocked := s.Blocked("5.5.5.5", now); !blocked {
		t.Fatal("expected the block to still be present after a nil allowlist call")
	}

	allow := NewAllowlistLookup([]config.AllowlistEntry{{CIDR: "5.5.5.5/32"}})
	if got, err := s.ReleaseAllowlisted(allow); err != nil || got != 1 {
		t.Errorf("ReleaseAllowlisted() = %d, want 1", got)
	}
	if _, blocked := s.Blocked("5.5.5.5", now); blocked {
		t.Error("expected 5.5.5.5 to be released once allowlisted")
	}
}

// TestAbuseDetectorUsesFixedAlwaysOnValues verifies that abuse detection
// cannot be disabled and that its block duration is fixed.
func TestAbuseDetectorUsesFixedAlwaysOnValues(t *testing.T) {
	d := NewAbuseDetector(config.RateLimit{Read: config.RateLimitClass{Requests: 1, Window: 60}, GlobalBurst: 1})
	if d == nil {
		t.Fatal("expected abuse detector to always be enabled")
	}
	var nilDetector *AbuseDetector
	if ipFlood, tokenAbuse := nilDetector.Record("1.2.3.4", "", rlRead, time.Now()); ipFlood || tokenAbuse {
		t.Error("expected a nil detector's Record to return false")
	}
	if d.BlockDuration() != time.Hour {
		t.Errorf("BlockDuration() = %v, want 1h", d.BlockDuration())
	}
}

// TestAbuseDetectorClassThreshold verifies the class-specific 10x trigger.
func TestAbuseDetectorClassThreshold(t *testing.T) {
	d := NewAbuseDetector(config.RateLimit{Read: config.RateLimitClass{Requests: 1, Window: 60}, GlobalBurst: 100})
	now := time.Now()
	for i := 0; i < 10; i++ {
		if ipFlood, _ := d.Record("1.2.3.4", "", rlRead, now); ipFlood {
			t.Fatalf("flood triggered early on request %d", i+1)
		}
	}
	if ipFlood, _ := d.Record("1.2.3.4", "", rlRead, now); !ipFlood {
		t.Error("expected request flood after exceeding 10x the class limit")
	}
}

// TestAbuseDetectorGlobalBurstAndTokenScope verifies independent global
// and token-scoped thresholds.
func TestAbuseDetectorGlobalBurstAndTokenScope(t *testing.T) {
	d := NewAbuseDetector(config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1, Window: 60},
		Write:       config.RateLimitClass{Requests: 10, Window: 60},
		GlobalBurst: 100,
	})
	now := time.Now()
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		ipFlood, tokenAbuse := d.Record(ip, "token:secret-hash", rlRead, now)
		if ipFlood || tokenAbuse {
			t.Fatalf("unexpected early flood signal on request %d", i+1)
		}
	}
	if ipFlood, tokenAbuse := d.Record("203.0.113.11", "token:secret-hash", rlRead, now); ipFlood || !tokenAbuse {
		t.Fatalf("token threshold result = (%t,%t), want (false,true)", ipFlood, tokenAbuse)
	}
	global := NewAbuseDetector(config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1, Window: 60},
		Write:       config.RateLimitClass{Requests: 1, Window: 60},
		Health:      config.RateLimitClass{Requests: 1, Window: 60},
		GlobalBurst: 1,
	})
	classes := []rlClass{rlRead, rlWrite, rlHealth}
	for i := 0; i < 10; i++ {
		if ipFlood, _ := global.Record("203.0.113.5", "", classes[i%len(classes)], now); ipFlood {
			t.Fatalf("global flood triggered early on request %d", i+1)
		}
	}
	if ipFlood, _ := global.Record("203.0.113.5", "", rlHealth, now); !ipFlood {
		t.Error("expected global burst detection across endpoint classes")
	}
}

// TestAbuseDetectorWindowReset verifies expired events leave the sliding window.
func TestAbuseDetectorWindowReset(t *testing.T) {
	d := NewAbuseDetector(config.RateLimit{Read: config.RateLimitClass{Requests: 1, Window: 60}, GlobalBurst: 100})
	now := time.Now()
	for i := 0; i < 10; i++ {
		if ipFlood, _ := d.Record("1.2.3.4", "", rlRead, now); ipFlood {
			t.Fatal("flood triggered before exceeding the class threshold")
		}
	}
	if ipFlood, _ := d.Record("1.2.3.4", "", rlRead, now.Add(2*time.Minute)); ipFlood {
		t.Error("expired class-window events triggered a flood")
	}
}
