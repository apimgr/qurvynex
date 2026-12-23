package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/pgp"
)

// testWellKnownDeps builds a wellKnownDeps with an isolated config directory.
func testWellKnownDeps(t *testing.T) *wellKnownDeps {
	t.Helper()
	t.Setenv("DOMAIN", "example.com")
	cfg := config.Default(":memory:")
	return &wellKnownDeps{
		cfg:           cfg,
		resolver:      NewProxyResolver(nil),
		configDir:     t.TempDir(),
		dataDir:       t.TempDir(),
		installSecret: "test-install-secret",
	}
}

func TestLLMCustomSectionValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		section config.LLMCustomSection
		want    bool
	}{
		{"valid", config.LLMCustomSection{Title: "Notes", Content: "See [docs](https://example.test/docs)"}, true},
		{"unsafe link", config.LLMCustomSection{Title: "Notes", Content: "[bad](javascript:alert(1))"}, false},
		{"relative link", config.LLMCustomSection{Title: "Notes", Content: "[docs](/docs)"}, true},
		{"title too long", config.LLMCustomSection{Title: strings.Repeat("x", 81)}, false},
		{"body too long", config.LLMCustomSection{Title: "Notes", Content: strings.Repeat("x", 4097)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validLLMCustomSection(tc.section); got != tc.want {
				t.Fatalf("validLLMCustomSection() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestWellKnownHandlerMethodNotAllowed proves a non-GET/HEAD request gets
// 405 with the required Allow header, per the namespace contract.
func TestWellKnownHandlerMethodNotAllowed(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/security.txt", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
		t.Errorf("Allow = %q, want %q", got, "GET, HEAD")
	}
}

// TestWellKnownHandlerBareDirectoryIs404 proves the bare /.well-known/
// path never serves a directory index.
func TestWellKnownHandlerBareDirectoryIs404(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for the bare directory", rec.Code)
	}
}

// TestWellKnownHandlerNestedPathIs404 proves a nested path under a flat
// entry is treated as a different, non-existent resource.
func TestWellKnownHandlerNestedPathIs404(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt/extra", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for a nested path", rec.Code)
	}
}

// TestWellKnownHandlerUnknownEntryIs404 proves an entry outside the
// allowlist 404s and never redirects.
func TestWellKnownHandlerUnknownEntryIs404(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/change-password", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for an unlisted entry", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Errorf("expected no Location header (no redirect), got %q", loc)
	}
}

// TestWellKnownHandlerUndefinedFeatureIs404 proves this project does not
// mount optional features it does not define.
func TestWellKnownHandlerUndefinedFeatureIs404(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/webfinger", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for a disabled optional entry", rec.Code)
	}
}

// TestWellKnownHandlerSecurityTxt proves security.txt renders with the
// expected content type and body markers.
func TestWellKnownHandlerSecurityTxt(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if !strings.Contains(rec.Body.String(), "Contact:") {
		t.Errorf("expected a Contact: line, got: %s", rec.Body.String())
	}
	// The scheme comes from the request, which is plain HTTP here, so the
	// canonical URL is matched by path rather than by a hardcoded scheme.
	if !strings.Contains(rec.Body.String(), "Canonical: http://example.com/.well-known/security.txt") {
		t.Errorf("expected a Canonical line, got: %s", rec.Body.String())
	}
}

// TestWellKnownHandlerHEADHasNoBody proves a HEAD request writes the
// status and headers but no body.
func TestWellKnownHandlerHEADHasNoBody(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodHead, "/.well-known/security.txt", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("expected an empty body for HEAD, got %q", rec.Body.String())
	}
}

// TestWellKnownHandlerPGPKeyMissingIs404 proves /.well-known/pgp-key.asc
// 404s when no keypair has been generated.
func TestWellKnownHandlerPGPKeyMissingIs404(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when no PGP key exists", rec.Code)
	}
}

// TestWellKnownHandlerPGPKeyServedWhenPresent proves the key is served
// once the generated file exists on disk.
func TestWellKnownHandlerPGPKeyServedWhenPresent(t *testing.T) {
	wd := testWellKnownDeps(t)
	keyPath := filepath.Join(wd.configDir, "security", "pgp.pub.asc")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil)
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/pgp-keys" {
		t.Errorf("Content-Type = %q, want application/pgp-keys", got)
	}
	if !strings.Contains(rec.Body.String(), "BEGIN PGP PUBLIC KEY") {
		t.Errorf("expected the key body, got: %s", rec.Body.String())
	}
}

// TestRobotsHandler proves the generated body reflects the configured
// allow/deny lists and includes a Sitemap line.
func TestRobotsHandler(t *testing.T) {
	wd := testWellKnownDeps(t)
	wd.cfg.Web.Robots.Allow = []string{"/", "/api"}
	wd.cfg.Web.Robots.Deny = []string{"/admin"}

	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	wd.robotsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Allow: /api") || !strings.Contains(body, "Disallow: /admin") {
		t.Errorf("expected allow/deny lines, got: %s", body)
	}
	if !strings.Contains(body, "Sitemap: http://example.com/sitemap.xml") {
		t.Errorf("expected a Sitemap line, got: %s", body)
	}
}

// TestRobotsHandlerMethodNotAllowed proves /robots.txt enforces the same
// GET/HEAD-only rule as the rest of the well-known namespace.
func TestRobotsHandlerMethodNotAllowed(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodPost, "/robots.txt", nil)
	rec := httptest.NewRecorder()
	wd.robotsHandler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

// TestLlmsHandlerAlwaysServed proves the required discovery file has no toggle.
func TestLlmsHandlerAlwaysServed(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	rec := httptest.NewRecorder()
	wd.llmsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 for required llms.txt", rec.Code)
	}
}

func TestLlmsOperatorOverrideIsClearnetOnly(t *testing.T) {
	wd := testWellKnownDeps(t)
	path := filepath.Join(wd.dataDir, "web", ".well-known", "llms.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("operator override\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clearnet := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	clearnet.Host = "example.com"
	clearnetRec := httptest.NewRecorder()
	wd.llmsHandler(clearnetRec, clearnet)
	if !strings.Contains(clearnetRec.Body.String(), "operator override") {
		t.Fatal("clearnet response did not use the operator override")
	}
	tor := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	tor.Host = "exampleonionaddress.onion"
	wd.resolver.SetOverlayHost(OverlayTor, tor.Host)
	torRec := httptest.NewRecorder()
	wd.llmsHandler(torRec, tor)
	if strings.Contains(torRec.Body.String(), "operator override") {
		t.Fatal("Tor response used the operator override")
	}
}

func TestLlmsHandlerEnabled(t *testing.T) {
	wd := testWellKnownDeps(t)
	wd.cfg.Web.LLMs.IncludeEndpoints = true
	wd.cfg.Server.Compliance.GDPR = true

	req := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	wd.llmsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"## API", "## Endpoints", "GET /server/healthz", "## Capabilities", "GeoIP", "Compliance mode: gdpr"} {
		if !strings.Contains(body, want) {
			t.Errorf("expected llms.txt to contain %q, got: %s", want, body)
		}
	}
	if strings.Contains(body, "/server/metrics") {
		t.Error("metrics endpoints must never be advertised in llms.txt")
	}
}

// TestLlmsHandlerMethodNotAllowed covers the shared method gate.
func TestLlmsHandlerMethodNotAllowed(t *testing.T) {
	wd := testWellKnownDeps(t)
	req := httptest.NewRequest(http.MethodPut, "/llms.txt", nil)
	rec := httptest.NewRecorder()
	wd.llmsHandler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestWellKnownWKDServesOnlyTheMatchingClearnetContact(t *testing.T) {
	wd := testWellKnownDeps(t)
	key, err := pgp.Generate("Qurvynex", "ALICE+tag@example.com", time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	armored, err := key.ArmorPublic()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := wd.pgpPublicKeyPath()
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(armored), 0o600); err != nil {
		t.Fatal(err)
	}
	wd.cfg.Server.Contact.Security.Email = "ALICE+tag@example.com"

	clearnet := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/hu/9ekj9x9d919itb5zf8ctegz9s6efz4xx?l=ignored", nil)
	clearnet.Host = "example.com"
	if !wd.wkdEnabled(clearnet) || !wd.wkdAddressMatches(clearnet, "9ekj9x9d919itb5zf8ctegz9s6efz4xx") {
		t.Fatal("matching clearnet contact should enable its WKD hash")
	}
	rec := httptest.NewRecorder()
	wd.wellKnownHandler(rec, clearnet)
	if rec.Code != http.StatusOK {
		t.Fatalf("WKD key status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("WKD Content-Type = %q, want application/octet-stream", got)
	}
	var expected bytes.Buffer
	if err := key.Entity.Serialize(&expected); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Body.Bytes(), expected.Bytes()) {
		t.Error("WKD response did not contain the stored public key in binary form")
	}

	policy := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/policy", nil)
	policy.Host = "example.com"
	policyRec := httptest.NewRecorder()
	wd.wellKnownHandler(policyRec, policy)
	if policyRec.Code != http.StatusOK || policyRec.Body.Len() != 0 {
		t.Errorf("WKD policy response = %d with %d body bytes, want 200 and empty", policyRec.Code, policyRec.Body.Len())
	}

	wrongHash := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/hu/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil)
	wrongHash.Host = "example.com"
	wrongHashRec := httptest.NewRecorder()
	wd.wellKnownHandler(wrongHashRec, wrongHash)
	if wrongHashRec.Code != http.StatusNotFound {
		t.Errorf("unmatched WKD hash status = %d, want 404", wrongHashRec.Code)
	}

	wrongHost := httptest.NewRequest(http.MethodGet, "/.well-known/openpgpkey/policy", nil)
	wrongHost.Host = "other.example.com"
	wrongHostRec := httptest.NewRecorder()
	wd.wellKnownHandler(wrongHostRec, wrongHost)
	if wrongHostRec.Code != http.StatusNotFound {
		t.Errorf("WKD policy on a different host status = %d, want 404", wrongHostRec.Code)
	}
}
