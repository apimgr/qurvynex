package server

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/apimgr/shortner/src/config"
)

func TestRuntimeCSSIsAlwaysGeneratedWithRuntimeTokens(t *testing.T) {
	cfg := config.Default("shortner")
	fd := &frontendDeps{cfg: cfg, branding: newBrandingStateStore(cfg)}
	if css, stamp := fd.runtimeCSS(); stamp == "" || !strings.Contains(css, "--toast-duration:3s") || !strings.Contains(css, "--toast-duration-warning:5s") || strings.Contains(css, "--color-primary:") {
		t.Fatalf("default runtime CSS = (%q, %q), want duration tokens only", css, stamp)
	}
	cfg.Web.UI.Accent = "#336699"
	fd.branding.store(cfg)
	css, stamp := fd.runtimeCSS()
	if stamp == "" || !strings.Contains(css, "@layer tokens") || !strings.Contains(css, "--color-primary:") {
		t.Fatalf("accent runtime CSS = (%q, %q), want generated accent tokens", css, stamp)
	}
	cfg.Web.UI.Accent = "invalid"
	cfg.Server.Notifications.WebUI.WarningDuration = 8
	fd.branding.store(cfg)
	css, stamp = fd.runtimeCSS()
	if stamp == "" || strings.Contains(css, "--color-primary:") || !strings.Contains(css, "--toast-duration-warning:8s") {
		t.Fatalf("toast runtime CSS = (%q, %q), want warning token only", css, stamp)
	}
}

func TestThemeToggleHasNoJSSafetyAndInPlaceEnhancement(t *testing.T) {
	js, err := os.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	template, err := os.ReadFile("template/partial/public/header.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		".theme-toggle-form",
		"credentials: \"same-origin\"",
		"new FormData(form)",
		"redirect: \"manual\"",
		"response.status !== 303",
		"document.documentElement.classList.add(\"theme-\" + next)",
		"form.submit()",
	} {
		if !strings.Contains(string(js), required) {
			t.Errorf("theme enhancement is missing %q", required)
		}
	}
	for _, required := range []string{
		`method="POST"`,
		`class="theme-toggle-form"`,
		`name="csrf_token"`,
		`name="theme"`,
	} {
		if !strings.Contains(string(template), required) {
			t.Errorf("server-rendered theme form is missing %q", required)
		}
	}
}

func TestRuntimeCSSHandlerETagAndDefaultConfig(t *testing.T) {
	cfg := config.Default("shortner")
	fd := &frontendDeps{cfg: cfg, branding: newBrandingStateStore(cfg)}
	rec := httptest.NewRecorder()
	fd.runtimeCSSHandler(rec, httptest.NewRequest("GET", "/static/css/runtime.css", nil))
	if rec.Code != 200 || rec.Header().Get("ETag") == "" || !strings.Contains(rec.Body.String(), "--toast-duration:3s") {
		t.Fatalf("default runtime CSS response = %d, ETag %q, body %q", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	cfg.Server.Notifications.WebUI.Duration = 4
	fd.branding.store(cfg)
	rec = httptest.NewRecorder()
	fd.runtimeCSSHandler(rec, httptest.NewRequest("GET", "/static/css/runtime.css", nil))
	if rec.Code != 200 || rec.Header().Get("ETag") == "" {
		t.Fatalf("runtime CSS response = %d, ETag %q", rec.Code, rec.Header().Get("ETag"))
	}
	req := httptest.NewRequest("GET", "/static/css/runtime.css", nil)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	rec304 := httptest.NewRecorder()
	fd.runtimeCSSHandler(rec304, req)
	if rec304.Code != 304 {
		t.Fatalf("conditional runtime CSS status = %d, want 304", rec304.Code)
	}
}
