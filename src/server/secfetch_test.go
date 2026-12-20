package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/qurvynex/src/config"
)

// TestStateChangingMethod covers every mutating verb plus GET/HEAD, which
// must never be treated as state-changing.
func TestStateChangingMethod(t *testing.T) {
	tests := []struct {
		method string
		want   bool
	}{
		{http.MethodPost, true},
		{http.MethodPut, true},
		{http.MethodPatch, true},
		{http.MethodDelete, true},
		{http.MethodGet, false},
		{http.MethodHead, false},
		{http.MethodOptions, false},
	}
	for _, tt := range tests {
		if got := stateChangingMethod(tt.method); got != tt.want {
			t.Errorf("stateChangingMethod(%q) = %v, want %v", tt.method, got, tt.want)
		}
	}
}

// TestIsCSRFExempt covers a prefix match and a non-matching path.
func TestIsCSRFExempt(t *testing.T) {
	csrf := config.CSRF{ExemptPaths: []string{"/server/callback"}}
	if !isCSRFExempt("/server/callback/provider", csrf) {
		t.Error("expected configured frontend path to be CSRF-exempt")
	}
	if isCSRFExempt("/server/consent", csrf) {
		t.Error("expected unconfigured frontend path to require CSRF")
	}
}

// TestSecFetchMiddlewareDisabled proves the whole check is skipped when
// SecFetchValidation is off, even for a cross-site POST.
func TestSecFetchMiddlewareDisabled(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = false

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 when validation is disabled", rec.Code)
	}
}

// TestSecFetchMiddlewareGetBypasses proves a non-state-changing method
// never triggers validation, regardless of Sec-Fetch-Site.
func TestSecFetchMiddlewareGetBypasses(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/consent", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a GET regardless of Sec-Fetch-Site", rec.Code)
	}
}

// TestSecFetchMiddlewareBlocksCrossSitePost proves a cross-site,
// non-exempt, non-token POST is rejected.
func TestSecFetchMiddlewareBlocksCrossSitePost(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for a cross-site POST", rec.Code)
	}
}

// TestSecFetchMiddlewareAllowsCrossSiteWithBearerToken proves a Bearer
// token exempts the request from the Sec-Fetch-Site cross-site rejection,
// since a cross-site form POST cannot carry it.
func TestSecFetchMiddlewareAllowsCrossSiteWithBearerToken(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Authorization", "Bearer example-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a cross-site request carrying a bearer token", rec.Code)
	}
}

// TestSecFetchMiddlewareAllowsCrossSiteOnExemptPath proves the CSRF
// exempt-path list also exempts the Sec-Fetch-Site check.
func TestSecFetchMiddlewareAllowsCrossSiteOnExemptPath(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a cross-site request on an exempt path", rec.Code)
	}
}

// TestSecFetchMiddlewareLeavesBackendRequestsAlone proves the frontend-only
// Fetch Metadata layer does not apply to backend API requests.
func TestSecFetchMiddlewareLeavesBackendRequestsAlone(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for a backend API request", rec.Code)
	}
}

func TestSecFetchMiddlewareBlocksUnapprovedCrossSiteIframe(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true
	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Dest", "iframe")
	req.Header.Set("Origin", "https://embed.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unapproved iframe status = %d, want 403", rec.Code)
	}
}

func TestSecFetchMiddlewareAllowsConfiguredFrameAncestor(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true
	d.headers.cfg.Web.CSP.FrameAncestorsExtra = "https://embed.example"
	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Dest", "iframe")
	req.Header.Set("Origin", "https://embed.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("configured iframe status = %d, want 200", rec.Code)
	}
}

func TestSecFetchMiddlewareRejectsNonUserInitiatedOperatorFlow(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true
	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/preferences/token/revoke", nil)
	req.Header.Set("Sec-Fetch-User", "?0")
	req.Header.Set("Authorization", "Bearer "+d.operatorTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-user-initiated operator request status = %d, want 403", rec.Code)
	}
}

// TestSecFetchMiddlewareAllowsAbsentHeaders proves that missing Fetch
// Metadata headers (older browsers) fall through as a legacy pass-through.
func TestSecFetchMiddlewareAllowsAbsentHeaders(t *testing.T) {
	d := testDeps(t)
	d.cfgHeaders.SecFetchValidation = true

	h := d.secFetchMiddleware(okHandler())
	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 when Fetch Metadata headers are entirely absent", rec.Code)
	}
}
