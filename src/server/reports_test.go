package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/go-chi/chi/v5"
)

func testReportDeps(t *testing.T) *reportDeps {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatalf("applog.NewAuditLogger() error = %v", err)
	}
	t.Cleanup(func() {
		if err := audit.Close(); err != nil {
			t.Errorf("audit.Close() error = %v", err)
		}
	})
	cfg := config.Default(":memory:")
	return newReportDeps(cfg, NewProxyResolver(nil), audit)
}

// TestReportHandlerAlways204 proves supported media types receive an empty
// 204 response regardless of payload validity, per the reporting contract.
func TestReportHandlerAlways204(t *testing.T) {
	for _, tt := range []struct {
		group string
		body  string
	}{
		{"csp", `{"csp-report":{"violated-directive":"script-src","blocked-uri":"https://evil.example"}}`},
		{"nel", `[{"type":"network-error","body":{"type":"dns.name_not_resolved"}}]`},
		{"default", `not even valid json`},
		{"default", ``},
	} {
		rd := testReportDeps(t)
		h := rd.handler(tt.group)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/"+tt.group, bytes.NewReader([]byte(tt.body)))
		if tt.group == "csp" {
			req.Header.Set("Content-Type", "application/csp-report")
		} else {
			req.Header.Set("Content-Type", "application/reports+json")
		}
		rec := httptest.NewRecorder()
		h(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Errorf("group %q body %q: status = %d, want 204", tt.group, tt.body, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("group %q: expected empty body, got %q", tt.group, rec.Body.String())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("handler set Access-Control-Allow-Origin without request origin: %q", got)
		}
	}
}

// TestReportHandlerRegistersRoutes proves registerReportRoutes mounts all
// three POST-only endpoints.
func TestReportHandlerRegistersRoutes(t *testing.T) {
	rd := testReportDeps(t)
	r := chi.NewRouter()
	rd.registerReportRoutes(r)

	for _, path := range []string{"/server/reports/csp", "/server/reports/nel", "/server/reports/default", "/server/reports/deprecation", "/server/reports/intervention", "/server/reports/crash", "/server/reports/error"} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(nil))
		if strings.HasSuffix(path, "/csp") {
			req.Header.Set("Content-Type", "application/csp-report")
		} else if strings.HasSuffix(path, "/error") {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Content-Type", "application/reports+json")
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Errorf("POST %s: status = %d, want 204", path, rec.Code)
		}
	}
}

func TestReportLogPreservesIPAndSanitizesCSPFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default(":memory:")
	rd := newReportDeps(cfg, NewProxyResolver(nil), audit, reportLimiterOptions{secret: "installation-secret"})
	rd.record("csp", "application/csp-report", "192.0.2.10", []byte(`{"csp-report":{"violated-directive":"script-src 'self'","blocked-uri":"https://example.test/path?token=secret#fragment"}}`))
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Actor struct {
			IP string `json:"ip"`
		} `json:"actor"`
		Details map[string]any `json:"details"`
		Event   string         `json:"event"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.csp_violation" {
		t.Fatalf("event = %q, want security.csp_violation", entry.Event)
	}
	if entry.Actor.IP != "192.0.2.10" {
		t.Fatalf("actor IP = %q, want the real client IP", entry.Actor.IP)
	}
	if entry.Details["violated_directive"] != "script-src" || entry.Details["blocked_uri"] != "https://example.test" {
		t.Fatalf("CSP details = %#v, want directive token and origin only", entry.Details)
	}
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "/path") {
		t.Fatalf("audit log contains report secret or path: %s", data)
	}
}

func TestReportLogIncludesNonCSPRouteMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	rd := newReportDeps(config.Default(":memory:"), NewProxyResolver(nil), audit, reportLimiterOptions{secret: "installation-secret"})
	rd.record("nel", "application/reports+json", "192.0.2.10", []byte(`[{"type":"network-error","body":{"type":"dns.name_not_resolved"}}]`))
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event string `json:"event"`
		Actor struct {
			IP string `json:"ip"`
		} `json:"actor"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.browser_report" || entry.Actor.IP != "192.0.2.10" {
		t.Fatalf("event/ip = %q/%q, want browser_report with real IP", entry.Event, entry.Actor.IP)
	}
	if entry.Details["route"] != "nel" || entry.Details["media_type"] != "application/reports+json" || entry.Details["report_count"] != float64(1) || len(entry.Details) != 3 {
		t.Fatalf("browser report details = %#v, want route, media_type, report_count only", entry.Details)
	}
}

// TestReportLimiterAllow proves the token bucket capacity, refill, and
// per-IP identity.
func TestReportLimiterAllow(t *testing.T) {
	l := newReportLimiter(config.Reports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 2}, reportLimiterOptions{secret: "test-secret"})
	now := time.Unix(120, 0)

	if allowed, _ := l.allow("1.1.1.1", now); !allowed {
		t.Fatal("expected the 1st request to be allowed")
	}
	if allowed, _ := l.allow("1.1.1.1", now); !allowed {
		t.Fatal("expected the 2nd request to be allowed (burst = 2)")
	}
	if allowed, retry := l.allow("1.1.1.1", now); allowed || retry < 1 {
		t.Error("expected the 3rd request to be denied (burst exceeded)")
	}

	// A different IP has its own independent counter.
	if allowed, _ := l.allow("2.2.2.2", now); !allowed {
		t.Error("expected a different IP to have its own counter")
	}

	// Refill is continuous at one token per second for this fixture.
	if allowed, _ := l.allow("1.1.1.1", now.Add(20*time.Second)); !allowed {
		t.Error("expected a token to refill after elapsed time")
	}
	for key, counter := range l.counters {
		if strings.Contains(key, "1.1.1.1") {
			t.Error("rate-limit state contains a raw IP address")
		}
		if counter.windowStart == 0 {
			t.Errorf("counter %q has no persisted activity timestamp", key)
		}
	}
}

// TestReportLimiterRefillRate verifies the configured continuous refill rate.
func TestReportLimiterRefillRate(t *testing.T) {
	l := newReportLimiter(config.Reports{RateLimitPerMinute: 1, RateLimitPerIPBurst: 2})
	now := time.Unix(120, 0)

	if allowed, _ := l.allow("1.1.1.1", now); !allowed {
		t.Fatal("expected the 1st request to be allowed")
	}
	if allowed, _ := l.allow("1.1.1.1", now); !allowed {
		t.Fatal("expected the initially full bucket to allow its second request")
	}
	if allowed, retry := l.allow("1.1.1.1", now); allowed || retry != 60 {
		t.Fatalf("empty bucket result = allowed %t, retry %d; want blocked for 60 seconds", allowed, retry)
	}
	if allowed, _ := l.allow("1.1.1.1", now.Add(time.Minute)); !allowed {
		t.Error("expected one token to refill after one minute")
	}
}

func TestReportLimiterRestoresAndRefillsPersistedBucket(t *testing.T) {
	now := time.Unix(1200, 0)
	stored := weightedCounter{
		count:       0,
		prevCount:   now.Add(-30 * time.Second).UnixMilli(),
		windowStart: now.Add(-3 * time.Minute).Unix(),
	}
	key := "reports_bucket:test"
	counters := map[string]weightedCounter{key: stored}

	allowed, _ := takeReportToken(counters, key, 2, 1, now)
	if allowed {
		t.Fatal("restored depleted bucket allowed a request before one token refilled")
	}
	allowed, _ = takeReportToken(counters, key, 2, 1, now.Add(31*time.Second))
	if !allowed {
		t.Fatal("restored bucket did not allow a request after its token refilled")
	}
}

// TestReportLimiterZeroBurstDeniesEverything covers the disabled boundary.
func TestReportLimiterZeroBurstDeniesEverything(t *testing.T) {
	l := newReportLimiter(config.Reports{RateLimitPerMinute: 5, RateLimitPerIPBurst: 0})
	if allowed, _ := l.allow("1.1.1.1", time.Now()); allowed {
		t.Error("expected a zero burst to deny every request")
	}
}

// TestReportHandlerRateLimited proves a limited IP receives the endpoint's
// specified empty 429 response with Retry-After.
func TestReportHandlerRateLimited(t *testing.T) {
	rd := testReportDeps(t)
	rd.limiter = newReportLimiter(config.Reports{RateLimitPerMinute: 1, RateLimitPerIPBurst: 1})
	h := rd.handler("csp")

	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", bytes.NewReader([]byte(`{"csp-report":{"violated-directive":"script-src"}}`)))
	req1.Header.Set("Content-Type", "application/csp-report")
	req1.RemoteAddr = "3.3.3.3:1234"
	h(httptest.NewRecorder(), req1)

	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", bytes.NewReader([]byte(`{"csp-report":{"violated-directive":"script-src"}}`)))
	req2.Header.Set("Content-Type", "application/csp-report")
	req2.RemoteAddr = "3.3.3.3:1234"
	rec2 := httptest.NewRecorder()
	h(rec2, req2)

	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429 when rate-limited", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Error("rate-limited response is missing Retry-After")
	}
	if rec2.Body.Len() != 0 {
		t.Errorf("rate-limited body = %q, want empty body", rec2.Body.String())
	}
}

func TestReportHandlerRejectsUnsupportedMediaType(t *testing.T) {
	rd := testReportDeps(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/nel", strings.NewReader(`[]`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rd.handler("nel")(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("status = %d, want 415", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "UNSUPPORTED_MEDIA_TYPE") {
		t.Errorf("unsupported media type response = %q, want canonical error envelope", rec.Body.String())
	}
}
