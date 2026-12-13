package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apimgr/shortner/src/config"
)

func TestTrackerForEncodesConfiguration(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Tracking
		want string
	}{
		{"google", config.Tracking{Type: "google", ID: "G-ABC123"}, "gtag('config',\"G-ABC123\")"},
		{"matomo", config.Tracking{Type: "matomo", ID: "7", URL: "https://stats.example"}, `https://stats.example/matomo.php`},
		{"owa", config.Tracking{Type: "owa", ID: "site", URL: "https://owa.example"}, `https://owa.example/`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := trackerFor(tt.cfg)
			if !ok || !strings.Contains(got.body, tt.want) {
				t.Fatalf("trackerFor() = (%+v, %t), want body containing %q", got, ok, tt.want)
			}
		})
	}
}

func TestTrackingMarkupRequiresConsentAndNonOverlay(t *testing.T) {
	cfg := config.Tracking{Type: "simple"}
	if got := trackingMarkup(cfg, false, false); got != "" {
		t.Fatalf("markup without consent = %q", got)
	}
	if got := trackingMarkup(cfg, true, true); got != "" {
		t.Fatalf("overlay markup = %q", got)
	}
	if got := trackingMarkup(cfg, true, false); !strings.Contains(string(got), "scripts.simpleanalyticscdn.com") {
		t.Fatalf("consented markup = %q", got)
	}
	if got := trackingNoscript(cfg, true, false); !strings.Contains(string(got), "queue.simpleanalyticscdn.com") {
		t.Fatalf("noscript = %q", got)
	}
}

func TestTrackingNoscriptFollowsToastAndDialogs(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Tracking = config.Tracking{Type: "simple"}
	fd.cfg.Server.Privacy.Cookies.Analytics.Enabled = true
	consent, err := json.Marshal(consentChoice{Essential: true, Analytics: true})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.PathEscape(string(consent))})
	rec := httptest.NewRecorder()
	if err := renderPage(&requestAwareResponseWriter{ResponseWriter: rec, request: req}, http.StatusOK, "home", fd.homepageData(req)); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	toast := strings.Index(body, `id="toast-container"`)
	dialog := strings.Index(body, `<dialog`)
	pixel := strings.Index(body, "queue.simpleanalyticscdn.com")
	script := strings.Index(body, `<script data-loading-label=`)
	if toast < 0 || toast >= dialog || dialog >= pixel || pixel >= script {
		t.Fatalf("tracking noscript pixel order is invalid: toast=%d dialog=%d pixel=%d script=%d", toast, dialog, pixel, script)
	}
}

func TestTrackingScriptHandlerRequiresConsentAndUsesNoCache(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Tracking = config.Tracking{Type: "simple"}
	req := httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	rec := httptest.NewRecorder()
	fd.trackingScriptHandler(rec, req)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("without consent: status=%d cache=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	consent, err := json.Marshal(consentChoice{Essential: true, Analytics: true})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	req.AddCookie(&http.Cookie{Name: consentCookieName, Value: url.PathEscape(string(consent))})
	fd.cfg.Server.Tracking = config.Tracking{Type: "google", ID: "G-ABC123"}
	rec = httptest.NewRecorder()
	fd.trackingScriptHandler(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(rec.Body.String(), "G-ABC123") {
		t.Fatalf("consented script: status=%d cache=%q body=%q", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
}

func TestTrackingCSPHostsAreProviderSpecific(t *testing.T) {
	got := trackingCSPHosts(config.Tracking{Type: "umami", ID: "123e4567-e89b-42d3-a456-426614174000", URL: "https://stats.example/base"}, "script-src")
	if len(got) != 1 || got[0] != "https://stats.example" {
		t.Fatalf("trackingCSPHosts() = %v", got)
	}
	if got := trackingCSPHosts(config.Tracking{Type: "simple"}, "img-src"); len(got) != 1 || got[0] != "https://queue.simpleanalyticscdn.com" {
		t.Fatalf("simple img-src hosts = %v", got)
	}
}
