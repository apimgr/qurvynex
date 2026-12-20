package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
)

// testSecurityFrontendDeps builds a frontendDeps with the resolver,
// installSecret, audit logger, and configDir the PART 11 security pages
// depend on — testFrontendDeps in frontend_test.go leaves these zero,
// which would nil-panic here.
func testSecurityFrontendDeps(t *testing.T) *frontendDeps {
	t.Helper()
	ld, _ := testLinkDeps(t)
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
	store, err := db.Open(filepath.Join(t.TempDir(), "security-pages.sqlite"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("db.Open() error = %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &frontendDeps{
		cfg:           cfg,
		version:       "test",
		buildDate:     "2026-01-01",
		ld:            ld,
		resolver:      NewProxyResolver(nil),
		installSecret: "test-install-secret",
		audit:         audit,
		configDir:     t.TempDir(),
		store:         store,
	}
}

// TestSecurityHandlerRendersConfiguredValues proves the page picks up
// live config (report URL, PGP key presence, thanks) rather than static
// content.
func TestSecurityHandlerRendersConfiguredValues(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Web.Security.ReportURL = "https://example.com/security/report"

	req := htmlRequest(http.MethodGet, "/server/security", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	fd.securityHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "https://example.com/security/report") {
		t.Errorf("expected the configured report URL in body, got: %s", rec.Body.String())
	}
}

// TestSecurityHandlerHasPGPKeyReflectsFileState proves HasPGPKey tracks
// the actual on-disk key rather than a fixed value.
func TestSecurityHandlerHasPGPKeyReflectsFileState(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	if fd.hasPGPKey() {
		t.Fatal("expected hasPGPKey() = false before any key file exists")
	}

	keyPath := filepath.Join(fd.configDir, "security", "pgp.pub.asc")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !fd.hasPGPKey() {
		t.Error("expected hasPGPKey() = true once the key file exists")
	}
}

// TestSecurityPolicyHandlerDefaultPolicy proves the built-in policy text
// renders (split into paragraphs) when no operator policy is configured.
func TestSecurityPolicyHandlerDefaultPolicy(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	req := htmlRequest(http.MethodGet, "/server/security/policy", nil)
	rec := httptest.NewRecorder()
	fd.securityPolicyHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "coordinated disclosure") {
		t.Errorf("expected the default disclosure policy text, got: %s", rec.Body.String())
	}
}

// TestSecurityPolicyHandlerOperatorPolicy proves an operator-supplied
// policy replaces the built-in default.
func TestSecurityPolicyHandlerOperatorPolicy(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Web.Security.Policy = "Custom policy paragraph one.\n\nCustom policy paragraph two."

	req := htmlRequest(http.MethodGet, "/server/security/policy", nil)
	rec := httptest.NewRecorder()
	fd.securityPolicyHandler(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "Custom policy paragraph one.") || !strings.Contains(body, "Custom policy paragraph two.") {
		t.Errorf("expected both custom paragraphs, got: %s", body)
	}
	if strings.Contains(body, "coordinated disclosure") {
		t.Errorf("expected the default policy text to be fully replaced, got: %s", body)
	}
}

// TestSecurityThanksHandlerRendersEntries proves the acknowledgments page
// lists disclosed reports from the database.
func TestSecurityThanksHandlerRendersEntries(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	if _, err := fd.store.Exec(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES(?,?,?,?)`, "thanks_test", "Jane Researcher", "high", "2025-04-02"); err != nil {
		t.Fatalf("insert security thanks: %v", err)
	}

	req := htmlRequest(http.MethodGet, "/server/security/thanks", nil)
	rec := httptest.NewRecorder()
	fd.securityThanksHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Jane Researcher") || !strings.Contains(rec.Body.String(), "2025-04-02") || !strings.Contains(rec.Body.String(), "high") {
		t.Errorf("expected the thanks entry to render, got: %s", rec.Body.String())
	}
}

// TestDpoHandlerNotFoundByDefault proves the DPO page 404s when no
// compliance standard requiring it is enabled.
func TestDpoHandlerNotFoundByDefault(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	req := htmlRequest(http.MethodGet, "/server/dpo", nil)
	rec := httptest.NewRecorder()
	fd.dpoHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when no compliance standard requires a DPO", rec.Code)
	}
}

// TestDpoHandlerRendersWhenGDPREnabled proves GDPR enables the page and
// carries the configured DPO contact through.
func TestDpoHandlerRendersWhenGDPREnabled(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Server.Compliance.GDPR = true
	fd.cfg.Server.Contact.DPO.Name = "Data Officer"
	fd.cfg.Server.Contact.DPO.Email = "dpo@example.com"

	req := htmlRequest(http.MethodGet, "/server/dpo", nil)
	rec := httptest.NewRecorder()
	fd.dpoHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "dpo@example.com") {
		t.Errorf("expected the configured DPO email, got: %s", rec.Body.String())
	}
}

// TestDpoHandlerRendersWhenLGPDEnabled proves LGPD alone (without GDPR)
// also unlocks the page, per RequiresDPOContact's OR condition.
func TestDpoHandlerRendersWhenLGPDEnabled(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Server.Compliance.LGPD = true

	req := htmlRequest(http.MethodGet, "/server/dpo", nil)
	rec := httptest.NewRecorder()
	fd.dpoHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 when LGPD is enabled", rec.Code)
	}
}

// TestSecurityContactEmailFallsBackToFQDN proves the configured security
// contact is used before the security@{fqdn} fallback.
func TestSecurityContactEmailFallsBackToFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "qurvynex.example")
	fd := testSecurityFrontendDeps(t)
	req := htmlRequest(http.MethodGet, "/server/security", nil)
	req.Host = "qurvynex.example"

	if got := fd.securityContactEmail(req); got != "security@qurvynex.example" {
		t.Errorf("securityContactEmail() = %q, want security@qurvynex.example", got)
	}

	fd.cfg.Server.Contact.Security.Email = "explicit@example.com"
	if got := fd.securityContactEmail(req); got != "explicit@example.com" {
		t.Errorf("securityContactEmail() = %q, want configured server contact", got)
	}
}

func TestSecurityContactEmailUsesOnlyTorContactOnionRequests(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Server.Contact.Security.Email = "clearnet@example.com"
	fd.resolver.SetOverlayHost(OverlayTor, "qurvynexexample.onion")
	req := htmlRequest(http.MethodGet, "/server/security", nil)
	req.Host = "qurvynexexample.onion"
	if got := fd.securityContactEmail(req); got != "" {
		t.Fatalf("unset Tor contact = %q, want omitted", got)
	}
	fd.cfg.Server.Tor.ContactEmail = "tor@example.com"
	if got := fd.securityContactEmail(req); got != "tor@example.com" {
		t.Fatalf("Tor contact = %q, want configured Tor-only address", got)
	}
}

func TestSecurityContactEmailIsOmittedForI2PRequests(t *testing.T) {
	fd := testSecurityFrontendDeps(t)
	fd.cfg.Server.Contact.Security.Email = "clearnet@example.com"
	fd.cfg.Server.Tor.ContactEmail = "tor@example.com"
	fd.resolver.SetOverlayHost(OverlayI2P, "qurvynexexample.b32.i2p")
	req := htmlRequest(http.MethodGet, "/server/security", nil)
	req.Host = "qurvynexexample.b32.i2p"
	if got := fd.securityContactEmail(req); got != "" {
		t.Fatalf("I2P contact = %q, want omitted", got)
	}
}
