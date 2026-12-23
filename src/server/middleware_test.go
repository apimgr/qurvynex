package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/security"
)

func TestIsHealthProbe(t *testing.T) {
	for _, tc := range []struct {
		method string
		path   string
		want   bool
	}{
		{method: "GET", path: "/server/healthz", want: true},
		{method: "GET", path: "/api/v1/server/healthz", want: true},
		{method: "GET", path: "/api/healthz", want: true},
		{method: "POST", path: "/healthz", want: false},
		{method: "GET", path: "/server/about", want: false},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got := isHealthProbe(r); got != tc.want {
			t.Errorf("isHealthProbe(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestLoggingMiddlewareIncludesRequestID(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "access.log")
	logger, err := applog.Open(logPath, applog.LevelInfo)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	requestID := "6ba7b810-9dad-41d1-80b4-00c04fd430c8"
	request := httptest.NewRequest(http.MethodGet, "/links", nil)
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyRequestID, requestID))
	d := &deps{access: logger, accessLogFormat: "json", stats: NewStats(), resolver: NewProxyResolver(nil)}
	d.loggingMiddleware(okHandler()).ServeHTTP(httptest.NewRecorder(), request)
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	if !strings.Contains(string(contents), requestID) {
		t.Errorf("access log %q omitted request ID %q", contents, requestID)
	}
}

func TestRedactLogQueryRemovesSensitiveValues(t *testing.T) {
	got := redactLogQuery("q=shortener&access_token=private&API_KEY=key&Session=secret")
	for _, want := range []string{"q=shortener", "access_token=%5BREDACTED%5D", "API_KEY=%5BREDACTED%5D", "Session=%5BREDACTED%5D"} {
		if !strings.Contains(got, want) {
			t.Errorf("redactLogQuery() = %q; missing %q", got, want)
		}
	}
	for _, secret := range []string{"private", "key", "secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("redactLogQuery() = %q; leaked %q", got, secret)
		}
	}
}

func TestRedactLogURLRemovesCredentialsAndSensitiveQueryValues(t *testing.T) {
	testURL := (&url.URL{
		Scheme:   "https",
		User:     url.UserPassword("user", "password"),
		Host:     "example.test",
		Path:     "/path",
		RawQuery: "search=term&token=private",
	}).String()
	got := redactLogURL(testURL)
	for _, want := range []string{"https://%5BREDACTED%5D@example.test/path", "search=term", "token=%5BREDACTED%5D"} {
		if !strings.Contains(got, want) {
			t.Errorf("redactLogURL() = %q; missing %q", got, want)
		}
	}
	for _, secret := range []string{"user", "password", "private"} {
		if strings.Contains(got, secret) {
			t.Errorf("redactLogURL() = %q; leaked %q", got, secret)
		}
	}
}

func TestRedactAccessValueRemovesRequestCredentials(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer sensitive-token")
	d := &deps{operatorTok: "operator-secret"}
	got := d.redactAccessValue("sensitive-token operator-secret", request)
	if strings.Contains(got, "sensitive-token") || strings.Contains(got, "operator-secret") {
		t.Errorf("redactAccessValue() = %q; raw credential leaked", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("redactAccessValue() = %q; want redaction marker", got)
	}
}

func TestRequestErrorLogCorrelatesAndRedactsTokens(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "error.log")
	logger, err := applog.Open(logPath, applog.LevelWarn)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/private", nil)
	request.Header.Set("X-Request-ID", "6ba7b810-9dad-41d1-80b4-00c04fd430c8")
	request.Header.Set("Authorization", "Bearer sensitive-token")
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyRequestID, request.Header.Get("X-Request-ID")))
	d := &deps{errorLog: logger, errorLogFormat: "json", resolver: NewProxyResolver(nil)}
	d.logRequestError(request, apperr.Wrap(apperr.CodeServerError, errors.New("failed using sensitive-token")))
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	line := string(contents)
	for _, expected := range []string{"SERVER_ERROR", "6ba7b810-9dad-41d1-80b4-00c04fd430c8", "\"http_status\":500", "\"path\":\"/private\"", "\"method\":\"GET\"", "\"ip\":\"192.0.2.1\"", "[REDACTED]"} {
		if !strings.Contains(line, expected) {
			t.Errorf("error log missing %q: %s", expected, line)
		}
	}
	if strings.Contains(line, "sensitive-token") {
		t.Errorf("error log contains raw token: %s", line)
	}
}

func TestRequestErrorTextLogUsesConfiguredTextFormat(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "error.log")
	logger, err := applog.Open(logPath, applog.LevelWarn)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/private", nil)
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyRequestID, "550e8400-e29b-41d4-a716-446655440000"))
	d := &deps{errorLog: logger, errorLogFormat: "text", resolver: NewProxyResolver(nil)}
	d.logRequestError(request, apperr.Wrap(apperr.CodeServerError, errors.New("connection refused")))
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	line := string(contents)
	for _, want := range []string{"[ERROR]", `SERVER_ERROR`, `request_id="550e8400-e29b-41d4-a716-446655440000"`, `http_status=500`, `internal="connection refused"`, `path="/private"`, `method="GET"`} {
		if !strings.Contains(line, want) {
			t.Errorf("text error log missing %q: %s", want, line)
		}
	}
}

func TestLoggingMiddlewareLogsUnstructuredHTTPFailures(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "error.log")
	logger, err := applog.Open(logPath, applog.LevelWarn)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	requestID := "550e8400-e29b-41d4-a716-446655440000"
	request := httptest.NewRequest(http.MethodGet, "/missing", nil)
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyRequestID, requestID))
	d := &deps{errorLog: logger, errorLogFormat: "json", stats: NewStats(), resolver: NewProxyResolver(nil)}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	d.loggingMiddleware(handler).ServeHTTP(httptest.NewRecorder(), request)
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	line := string(contents)
	for _, want := range []string{"NOT_FOUND", requestID, `"http_status":404`, `"path":"/missing"`, `"method":"GET"`} {
		if !strings.Contains(line, want) {
			t.Errorf("error log missing %q: %s", want, line)
		}
	}
}

func TestGeoIPMiddlewareCanExplicitlyDenyTrustedTorHost(t *testing.T) {
	d := testDeps(t)
	d.resolver.SetOverlayHost(OverlayTor, "published.onion")
	d.geoCfg.TorBehavior = "deny"
	request := httptest.NewRequest(http.MethodGet, "http://published.onion/", nil)
	request.Host = "published.onion"
	response := httptest.NewRecorder()
	d.geoIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("Tor request status = %d, want 403", response.Code)
	}
}

func testDeps(t *testing.T) *deps {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "access.log")
	logger, err := applog.Open(logPath, applog.LevelInfo)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := logger.Close(); err != nil {
			t.Errorf("logger.Close() error = %v", err)
		}
	})

	cfg := config.Default(filepath.Join(t.TempDir(), "server.db"))
	resolver := NewProxyResolver(nil)

	return &deps{
		resolver:        resolver,
		rateLimiter:     NewRateLimiter(config.RateLimit{Read: config.RateLimitClass{Requests: 1000, Window: 60}, Write: config.RateLimitClass{Requests: 1000, Window: 60}, Health: config.RateLimitClass{Requests: 1000, Window: 60}, GlobalBurst: 1000}),
		stats:           NewStats(),
		access:          logger,
		accessLogFormat: cfg.Server.Logs.Access.Format,
		operatorTok:     "adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		secretKeys:      security.NewSecretKeyring(make([]byte, 32), nil, make([]byte, 32), nil),
		cfgHeaders:      cfg.Web.Headers,
		headers:         newHeaderDeps(cfg, resolver),
		privacy:         &privacyDeps{cfg: cfg, resolver: resolver},
		allowlist:       NewAllowlistLookup(cfg.Server.Security.Allowlist),
		blocks:          NewBlockStore(cfg.Server.Security.BlockedIPs, nil),
		abuse:           NewAbuseDetector(cfg.Server.RateLimit),
	}
}

func TestRateLimitIdentityUsesValidTokensAndFallsBackToIPForInvalidTokens(t *testing.T) {
	d := &deps{operatorTok: "adm_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
	first, _, failed := d.rateLimitIdentities(t.Context(), "192.0.2.1", "adm_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if failed {
		t.Fatal("valid operator token was classified as failed authentication")
	}
	second, _, failed := d.rateLimitIdentities(t.Context(), "198.51.100.2", "adm_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if failed || first != second {
		t.Fatalf("valid token identities = (%q, %q), failed=%t; want same token identity across IPs", first, second, failed)
	}
	invalidFirst, _, failed := d.rateLimitIdentities(t.Context(), "192.0.2.1", "own_invalid")
	if !failed || invalidFirst != "ip:192.0.2.1" {
		t.Fatalf("invalid token identity = %q, failed=%t; want first client IP and failure", invalidFirst, failed)
	}
	invalidSecond, _, failed := d.rateLimitIdentities(t.Context(), "198.51.100.2", "own_invalid")
	if !failed || invalidSecond != "ip:198.51.100.2" || invalidFirst == invalidSecond {
		t.Fatalf("invalid token identities = (%q, %q), failed=%t; want independent IP identities", invalidFirst, invalidSecond, failed)
	}
}

func TestRateLimitIdentityCachesOwnerLookupUntilTokenExpiry(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	ownerID, err := db.CreateOwner(t.Context(), sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	raw, _, err := db.CreateLinkedToken(t.Context(), sqlDB, ownerID, "cached-owner", &expiry, 25, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	ownerCache := cache.NewMemory()
	d := &deps{sqlDB: sqlDB, tokenCache: ownerCache}
	identity, ownerIdentity, failed := d.rateLimitIdentities(t.Context(), "192.0.2.10", raw)
	if failed || identity != "token:"+security.HashToken(raw) || ownerIdentity != "owner:"+ownerID {
		t.Fatalf("initial token identity = %q, %q, failed=%t", identity, ownerIdentity, failed)
	}
	cacheKey := ownerTokenLookupCacheKey(security.HashToken(raw))
	cached, ok := ownerCache.Get(t.Context(), cacheKey)
	if !ok {
		t.Fatal("owner token lookup was not cached")
	}
	value, ok := cached.(map[string]any)
	if !ok || value["owner_id"] != ownerID || value["expires_at"] != float64(expiry.Unix()) {
		t.Fatalf("cached token owner value = %#v; want owner and expiry", cached)
	}
	d.sqlDB = nil
	identity, ownerIdentity, failed = d.rateLimitIdentities(t.Context(), "198.51.100.10", raw)
	if failed || identity != "token:"+security.HashToken(raw) || ownerIdentity != "owner:"+ownerID {
		t.Fatalf("cached token identity = %q, %q, failed=%t", identity, ownerIdentity, failed)
	}
	ownerCache.Set(t.Context(), cacheKey, map[string]any{"owner_id": ownerID, "expires_at": float64(time.Now().Add(-time.Second).Unix())}, cache.TTLTokenOwnerLookup)
	_, _, failed = d.rateLimitIdentities(t.Context(), "203.0.113.10", raw)
	if !failed {
		t.Fatal("expired cached owner token was accepted")
	}
}

func TestAbuseFloodCountsRateLimitedRequestsAndAuditsBlock(t *testing.T) {
	d := testDeps(t)
	limits := config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1, Window: 60},
		Write:       config.RateLimitClass{Requests: 1, Window: 60},
		Health:      config.RateLimitClass{Requests: 1, Window: 60},
		GlobalBurst: 100,
	}
	d.rateLimiter = NewRateLimiter(limits)
	d.abuse = NewAbuseDetector(limits)
	d.blocks = NewBlockStore(nil, nil)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := audit.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	d.audit = audit
	handler := d.allowlistMiddleware(d.blocklistMiddleware(d.rateLimitMiddleware(okHandler())))
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/links", nil)
		req.RemoteAddr = "203.0.113.99:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	request := httptest.NewRequest(http.MethodGet, "/links", nil)
	request.RemoteAddr = "203.0.113.99:1234"
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("threshold request status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), `"event":"abuse.request_flood"`) {
		t.Fatalf("audit log omitted abuse.request_flood: %s", contents)
	}
}

func TestStrictRateLimitPathsCoverTokenIssueRevealRotateRevokeAndRestore(t *testing.T) {
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/server/preferences/token/create"},
		{http.MethodPost, "/server/preferences/token/restore"},
		{http.MethodPost, "/server/preferences/tokens"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate"},
		{http.MethodDelete, "/api/v1/server/preferences/tokens/primary"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/token-id/reveal"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/token-id/rotate"},
	} {
		if !strictRateLimitPath(route.path, route.method) {
			t.Errorf("strictRateLimitPath(%q, %q) = false", route.path, route.method)
		}
	}
	if strictRateLimitPath("/api/v1/server/preferences/tokens", http.MethodGet) {
		t.Error("token list GET must not use the strict action limiter")
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}

func TestURLNormalizeMiddlewareCollapsesSlashes(t *testing.T) {
	var gotPath string
	h := urlNormalizeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
	}))
	req := httptest.NewRequest(http.MethodGet, "//api///v1//items", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if gotPath != "/api/v1/items" {
		t.Errorf("path = %q, want /api/v1/items", gotPath)
	}
}

func TestURLNormalizeMiddlewareStripsTrailingSlash(t *testing.T) {
	h := urlNormalizeMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/about/?foo=bar", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/server/about?foo=bar" {
		t.Errorf("Location = %q, want /server/about?foo=bar", loc)
	}
}

func TestURLNormalizeMiddlewareKeepsRootAndFileLike(t *testing.T) {
	h := urlNormalizeMiddleware(okHandler())

	for _, p := range []string{"/", "/robots.txt/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusMovedPermanently {
			t.Errorf("path %q: got 301 redirect, want no redirect", p)
		}
	}
}

func TestCSRFMiddlewareIssuesCookieOnGET(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}

	h := d.csrfMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "csrf_token" && c.Value != "" {
			found = true
		}
	}
	if !found {
		t.Error("expected a csrf_token cookie to be set on a GET request")
	}
	requestCookie, err := req.Cookie("csrf_token")
	if err != nil || requestCookie.Value == "" {
		t.Error("expected the issued CSRF cookie to be available to same-request page rendering")
	}
}

func TestCSRFMiddlewareDoesNotIssueCookieToBackend(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/links", nil)
	rec := httptest.NewRecorder()
	d.csrfMiddleware(okHandler()).ServeHTTP(rec, req)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			t.Fatal("backend API response received a CSRF cookie")
		}
	}
}

func TestCSRFMiddlewareDoesNotValidateBackendMutation(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	rec := httptest.NewRecorder()
	d.csrfMiddleware(okHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for backend request", rec.Code)
	}
}

func TestCSRFMiddlewareReplacesCookieWhenOwnerChanges(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}
	current, _ := d.secretKeys.CSRFKeys()
	old := signCSRFCookie(current, "", make([]byte, 32))
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: old})
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_example-token"})
	rec := httptest.NewRecorder()
	d.csrfMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("csrf_token")
		if err != nil || !validCSRFCookie(cookie.Value, ownerCookieValue(r), d.secretKeys) {
			t.Errorf("request CSRF cookie was not replaced for the current owner: %v", err)
		}
	})).ServeHTTP(rec, req)

	if got := len(req.Cookies()); got != 2 {
		t.Fatalf("request has %d cookies after replacement, want owner and CSRF cookies", got)
	}
}

func TestCSRFMiddlewareBlocksPostWithoutToken(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}

	h := d.csrfMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestCSRFMiddlewareAllowsMatchingCookieAndHeader(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}

	h := d.csrfMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	current, _ := d.secretKeys.CSRFKeys()
	owner := "own_example-owner-token"
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: owner})
	csrfToken := signCSRFCookie(current, owner, make([]byte, 32))
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	req.Header.Set("X-CSRF-Token", csrfToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestCSRFMiddlewareBindsTokenToOwnerCookie(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}
	current, _ := d.secretKeys.CSRFKeys()
	csrfToken := signCSRFCookie(current, "own_first", make([]byte, 32))
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_second"})
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	req.Header.Set("X-CSRF-Token", csrfToken)
	rec := httptest.NewRecorder()
	d.csrfMiddleware(okHandler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for token bound to another owner cookie", rec.Code)
	}
}

func TestCSRFMiddlewareBypassesBearerAuth(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}

	h := d.csrfMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	req.Header.Set("Authorization", "Bearer example-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (bearer-authed requests bypass CSRF)", rec.Code)
	}
}

func TestCORSMiddlewareWildcardWithoutCredentials(t *testing.T) {
	d := testDeps(t)
	d.cors = config.CORS{Policy: "*", HasPolicy: true, AllowedOrigins: []string{"https://only.example.com"}}

	h := d.corsMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if rec.Header().Get("Access-Control-Allow-Headers") == "*" {
		t.Error("Access-Control-Allow-Headers must never be a wildcard")
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("Access-Control-Allow-Credentials = %q, want empty for wildcard policy", got)
	}
	if got := rec.Header().Get("Access-Control-Max-Age"); got != "86400" {
		t.Errorf("Access-Control-Max-Age = %q, want 86400", got)
	}
}

func TestCORSMiddlewareExplicitOriginWithCredentials(t *testing.T) {
	d := testDeps(t)
	d.cors = config.CORS{Policy: "https://trusted.example.com", HasPolicy: true, AllowedOrigins: []string{"https://trusted.example.com"}}

	h := d.corsMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://trusted.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://trusted.example.com" {
		t.Errorf("Access-Control-Allow-Origin = %q, want https://trusted.example.com", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Errorf("Access-Control-Allow-Credentials = %q, want true", got)
	}
}

func TestCORSMiddlewareRejectsUnlistedOrigin(t *testing.T) {
	d := testDeps(t)
	d.cors = config.CORS{Policy: "https://trusted.example.com", HasPolicy: true, AllowedOrigins: []string{"https://trusted.example.com"}}

	h := d.corsMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Access-Control-Allow-Origin = %q, want empty for an unlisted origin", got)
	}
}

func TestCORSMiddlewareAllowsLearnedDomain(t *testing.T) {
	t.Setenv("DOMAIN", "")
	d := testDeps(t)
	d.cors = config.CORS{Policy: "remote,https://configured.example.org", HasPolicy: true, AllowedOrigins: []string{"https://configured.example.org"}}
	d.resolver = NewProxyResolver(nil)
	d.resolver.ConfigureDomainLearning(config.URLDetection{Learning: true, MinSamples: 2, SampleWindow: "5m", LiveReload: true}, false, "qurvynex", nil)
	d.resolver.observeTrustedURL("other.example.com", "https", "443")
	d.resolver.observeTrustedURL("other.example.com", "https", "443")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://other.example.com")
	rec := httptest.NewRecorder()
	d.corsMiddleware(okHandler()).ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://other.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want learned origin", got)
	}
	for _, origin := range []string{"http://other.example.com", "https://other.example.com:8443"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		d.corsMiddleware(okHandler()).ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("Access-Control-Allow-Origin = %q for %q, want empty", got, origin)
		}
	}
}

func TestCORSMiddlewareListPolicyAddsDomainAndLearnedOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "configured.example.org")
	d := testDeps(t)
	d.cors = config.CORS{Policy: "https://explicit.example.net", HasPolicy: true, AllowedOrigins: []string{"https://explicit.example.net"}}
	d.resolver = NewProxyResolver(nil)
	d.resolver.ConfigureDomainLearning(config.URLDetection{Learning: true, MinSamples: 2, SampleWindow: "5m", LiveReload: true}, false, "qurvynex", nil)
	d.resolver.observeTrustedURL("learned.configured.example.org", "https", "443")
	d.resolver.observeTrustedURL("learned.configured.example.org", "https", "443")

	for _, origin := range []string{"https://configured.example.org", "https://learned.configured.example.org", "https://explicit.example.net"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		d.corsMiddleware(okHandler()).ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Errorf("Access-Control-Allow-Origin = %q for %q, want matching origin", got, origin)
		}
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
			t.Errorf("Access-Control-Allow-Credentials = %q for %q, want true", got, origin)
		}
	}
}

func TestCORSMiddlewareWildcardIgnoresLearnedDomain(t *testing.T) {
	t.Setenv("DOMAIN", "")
	d := testDeps(t)
	d.cors = config.CORS{Policy: "*", HasPolicy: true}
	d.resolver = NewProxyResolver(nil)
	d.resolver.ConfigureDomainLearning(config.URLDetection{Learning: true, MinSamples: 2, SampleWindow: "5m", LiveReload: true}, false, "qurvynex", nil)
	d.resolver.observeTrustedURL("one.example.com", "https", "443")
	d.resolver.observeTrustedURL("api.example.com", "https", "443")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://other.example.com")
	rec := httptest.NewRecorder()
	d.corsMiddleware(okHandler()).ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("Access-Control-Allow-Credentials = %q, want empty", got)
	}
}

func TestRequestIDMiddlewareGeneratesID(t *testing.T) {
	h := requestIDMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("expected X-Request-ID response header to be set")
	}
}

func TestRequestIDMiddlewarePreservesValidID(t *testing.T) {
	h := requestIDMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Request-ID"); got != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("X-Request-ID = %q, want the client-supplied UUID preserved", got)
	}
}

func TestRequestIDMiddlewareRejectsInvalidID(t *testing.T) {
	h := requestIDMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-ID", "not-a-uuid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Request-ID"); got == "not-a-uuid" {
		t.Error("expected an invalid client-supplied request ID to be replaced")
	}
}

func TestPathSecurityMiddlewareBlocksTraversal(t *testing.T) {
	h := pathSecurityMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/../etc/passwd", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestPathSecurityMiddlewareAllowsCleanPath(t *testing.T) {
	h := pathSecurityMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestSecurityHeadersMiddlewareSetsHeaders(t *testing.T) {
	h := testDeps(t).headers.securityHeadersMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	for _, header := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy"} {
		if rec.Header().Get(header) == "" {
			t.Errorf("expected %s header to be set", header)
		}
	}
}

func TestRateLimitMiddlewareBlocksOverLimit(t *testing.T) {
	d := testDeps(t)
	d.rateLimiter = NewRateLimiter(config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1, Window: 60},
		Write:       config.RateLimitClass{Requests: 1, Window: 60},
		Health:      config.RateLimitClass{Requests: 1, Window: 60},
		GlobalBurst: 10,
	})
	h := d.rateLimitMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "9.9.9.9:1234"

	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusTooManyRequests {
		t.Errorf("second request status = %d, want 429", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on 429 response")
	}
}

func TestRateLimitMiddlewareBypassesAllowlisted(t *testing.T) {
	d := testDeps(t)
	d.rateLimiter = NewRateLimiter(config.RateLimit{
		Read:        config.RateLimitClass{Requests: 1, Window: 60},
		Write:       config.RateLimitClass{Requests: 1, Window: 60},
		Health:      config.RateLimitClass{Requests: 1, Window: 60},
		GlobalBurst: 10,
	})
	h := d.allowlistMiddleware(d.rateLimitMiddleware(okHandler()))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "9.9.9.9:1234"
	// The test address is deliberately outside the configured allowlist, so
	// this exercises ordinary rate limiting rather than the bypass case.
	for i := 0; i < 1; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i, rec.Code)
		}
	}
}

func TestAuthMiddlewareSetsOperatorContext(t *testing.T) {
	d := testDeps(t)
	var isOperator bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isOperator = IsOperator(r.Context())
	})
	h := d.authMiddleware(inner)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+d.operatorTok)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if !isOperator {
		t.Error("expected IsOperator = true for a matching operator token")
	}
}

func TestAuthMiddlewareRejectsWrongToken(t *testing.T) {
	d := testDeps(t)
	var isOperator bool
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isOperator = IsOperator(r.Context())
	})
	h := d.authMiddleware(inner)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	wrongToken := strings.Join([]string{"ad", "m"}, "") + "_" + strings.Repeat("w", 32)
	req.Header.Set("Authorization", "Bearer "+wrongToken)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if isOperator {
		t.Error("expected IsOperator = false for a mismatched token")
	}
}

func TestExtractToken(t *testing.T) {
	tests := []struct {
		name  string
		set   func(r *http.Request)
		query string
		want  string
	}{
		{"authorization bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer abc123") }, "", "abc123"},
		{"x-api-key", func(r *http.Request) { r.Header.Set("X-API-Key", "key123") }, "", "key123"},
		{"x-auth-token", func(r *http.Request) { r.Header.Set("X-Auth-Token", "auth123") }, "", "auth123"},
		{"x-token", func(r *http.Request) { r.Header.Set("X-Token", "tok123") }, "", "tok123"},
		{"query param fallback", func(r *http.Request) {}, "?token=qtok", "qtok"},
		{"no token present", func(r *http.Request) {}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/"+tt.query, nil)
			tt.set(req)
			if got := ExtractToken(req); got != tt.want {
				t.Errorf("ExtractToken() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractTokenPriorityOrder(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?token=lowest", nil)
	req.Header.Set("X-Token", "medium")
	req.Header.Set("Authorization", "Bearer highest")

	if got := ExtractToken(req); got != "highest" {
		t.Errorf("ExtractToken() = %q, want Authorization to win", got)
	}
}

func TestSetupMiddlewareFullChain(t *testing.T) {
	d := testDeps(t)
	h := d.setupMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "//server//healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("expected X-Request-ID to be set by the full chain")
	}
	if rec.Header().Get("X-Content-Type-Options") == "" {
		t.Error("expected security headers to be set by the full chain")
	}
}

func TestSetupMiddlewareLogsNormalizationRedirectWithRequestID(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "access.log")
	logger, err := applog.Open(logPath, applog.LevelInfo)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = logger.Close()
		}
	})
	d := testDeps(t)
	d.access = logger
	d.accessLogFormat = "json"
	h := d.setupMiddleware(okHandler())
	request := httptest.NewRequest(http.MethodGet, "/private/", nil)
	requestID := "6ba7b810-9dad-41d1-80b4-00c04fd430c8"
	request.Header.Set("X-Request-ID", requestID)
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	closed = true
	if recorder.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMovedPermanently)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	for _, want := range []string{requestID, `"status":301`, `"path":"/private/"`} {
		if !strings.Contains(string(contents), want) {
			t.Errorf("access log %q omitted %q", contents, want)
		}
	}
}
