package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOfflineCacheEligibility(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		page   string
		cookie *http.Cookie
		want   bool
	}{
		{name: "DPO page", method: http.MethodGet, path: "/server/dpo", page: "dpo", want: true},
		{name: "security page", method: http.MethodGet, path: "/server/security", page: "security", want: true},
		{name: "acknowledgments", method: http.MethodGet, path: "/server/security/thanks", page: "security_thanks", want: true},
		{name: "link list", method: http.MethodGet, path: "/list", page: "list", want: true},
		{name: "link stats", method: http.MethodGet, path: "/example/stats", page: "stats", want: true},
		{name: "owner cookie", method: http.MethodGet, path: "/list", page: "list", cookie: &http.Cookie{Name: ownerTokenCookieName, Value: "owner-token"}},
		{name: "session cookie", method: http.MethodGet, path: "/list", page: "list", cookie: &http.Cookie{Name: "qurvynex_session", Value: "session"}},
		{name: "non-GET", method: http.MethodHead, path: "/list", page: "list"},
		{name: "form page", method: http.MethodGet, path: "/", page: "home"},
		{name: "custom terms page", method: http.MethodGet, path: "/server/terms", page: "terms"},
		{name: "path mismatch", method: http.MethodGet, path: "/server/about", page: "dpo"},
		{name: "stats path mismatch", method: http.MethodGet, path: "/server/stats", page: "stats"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.cookie != nil {
				r.AddCookie(tt.cookie)
			}
			if got := offlineCacheEligible(r, tt.page); got != tt.want {
				t.Errorf("offlineCacheEligible(%q, %q) = %t, want %t", tt.path, tt.page, got, tt.want)
			}
		})
	}
}

func TestEligibleOfflinePageResponseSignalsCacheVariant(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.branding = newBrandingStateStore(fd.cfg)
	fd.cfg.Server.Compliance.GDPR = true
	req := httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	rec := httptest.NewRecorder()
	fd.dpoHandler(&requestAwareResponseWriter{ResponseWriter: rec, request: req}, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("DPO page status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("X-Offline-Cache = %q, want public", got)
	}
	if got := rec.Header().Get("X-Offline-Variant"); got != "dark.en.none" {
		t.Fatalf("X-Offline-Variant = %q, want dark.en.none", got)
	}
	if !strings.Contains(rec.Body.String(), `<meta name="offline-variant" content="dark.en.none">`) {
		t.Fatal("eligible public page does not carry its offline cache variant in the head")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	for _, expected := range []string{"Cookie", "Accept-Language"} {
		found := false
		for _, value := range rec.Header().Values("Vary") {
			for _, part := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(part), expected) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("Vary is missing %q: %v", expected, rec.Header().Values("Vary"))
		}
	}

	privateRequest := httptest.NewRequest(http.MethodGet, "/server/dpo", nil)
	privateRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "owner-token"})
	privateRec := httptest.NewRecorder()
	fd.dpoHandler(&requestAwareResponseWriter{ResponseWriter: privateRec, request: privateRequest}, privateRequest)
	if got := privateRec.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("owner-cookie page X-Offline-Cache = %q, want omitted", got)
	}
	if got := privateRec.Header().Get("X-Offline-Variant"); got != "" {
		t.Fatalf("owner-cookie page X-Offline-Variant = %q, want omitted", got)
	}
}

func TestOfflineVariantContainsOnlyValidatedDisplayPreferences(t *testing.T) {
	for _, tt := range []struct {
		theme, lang, consent, want string
	}{
		{theme: "dark", lang: "en", consent: "none", want: "dark.en.none"},
		{theme: "auto", lang: "pt-BR", consent: "e-pfalse-afalse", want: "auto.pt-BR.e-pfalse-afalse"},
		{theme: "../token", lang: "en", consent: "none"},
		{theme: "dark", lang: "en", consent: "owner/token"},
	} {
		if got := offlineVariant(tt.theme, tt.lang, tt.consent); got != tt.want {
			t.Errorf("offlineVariant(%q, %q, %q) = %q, want %q", tt.theme, tt.lang, tt.consent, got, tt.want)
		}
	}
}
