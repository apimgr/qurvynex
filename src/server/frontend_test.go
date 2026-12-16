package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"

	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/pgp"
	"github.com/apimgr/shortner/src/security"
)

func testFrontendDeps(t *testing.T) (*frontendDeps, *linkDeps) {
	t.Helper()
	t.Setenv("DOMAIN", "example.com")
	ld, _ := testLinkDeps(t)
	cfg := config.Default(":memory:")
	store, err := db.Open(filepath.Join(t.TempDir(), "contact.sqlite"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("open contact test store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	fd := &frontendDeps{cfg: cfg, version: "test", buildDate: "2026-01-01", ld: ld, resolver: NewProxyResolver(nil), store: store, installSecret: "test-install-secret", secretKeys: security.NewSecretKeyring(make([]byte, 32), nil, make([]byte, 32), nil)}
	fd.routeMatch = func(path string) (string, map[string]string, bool) {
		if path == "/server/about" {
			return "/server/about", nil, true
		}
		return "", nil, false
	}
	fd.setContactAntispam(cfg.Server.Pages.Contact.Antispam)
	return fd, ld
}

func TestAPIContactFailureUsesCanonicalErrorEnvelope(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", nil)
	fd.writeAPIContactFailure(recorder, request, http.StatusBadRequest, "invalid form", false)

	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode contact failure: %v", err)
	}
	if recorder.Code != http.StatusBadRequest || payload["ok"] != false || payload["error"] != "VALIDATION_FAILED" || payload["message"] != "invalid form" {
		t.Fatalf("contact failure = status %d, payload %#v", recorder.Code, payload)
	}
	for key := range payload {
		if key != "ok" && key != "error" && key != "message" && key != "details" {
			t.Errorf("noncanonical top-level error field %q", key)
		}
	}
}

func TestStoreSecurityReportUsesProjectPGPKeyWhenConfigured(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.configDir = t.TempDir()
	fd.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	key, err := pgp.Generate("Shortner", "security@example.test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := pgp.NewStore(fd.configDir).Write(key, fd.installSecret); err != nil {
		t.Fatal(err)
	}
	form := securityReportForm{Summary: "private report body", Severity: "high", Component: "API", SecurityID: security.SecurityID(fd.installSecret, time.Now())}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.Header.Set("Accept-Language", "en")
	id, statusToken, err := fd.storeSecurityReport(context.Background(), form, request)
	if err != nil {
		t.Fatalf("storeSecurityReport() error = %v", err)
	}
	report, err := db.GetSecurityReport(context.Background(), fd.ld.sqlDB, id)
	if err != nil {
		t.Fatal(err)
	}
	if !pgp.IsArmoredMessage(report.Sealed) {
		t.Fatal("stored report is not PGP-encrypted")
	}
	if report.BodyAlg != "pgp" || len(report.ContactEnc) == 0 || !security.ValidReportStatusToken(report.TokenHash, statusToken) {
		t.Fatal("report metadata, encrypted contact, or stored one-time status token is missing")
	}
	if (form.Email != "" && strings.Contains(string(report.ContactEnc), form.Email)) || strings.Contains(report.Sealed, form.Summary) {
		t.Fatal("report body or contact was persisted in plaintext")
	}
	plain, err := pgp.DecryptArmored(key, report.Sealed)
	if err != nil {
		t.Fatalf("DecryptArmored() error = %v", err)
	}
	var got securityReportForm
	if err := json.Unmarshal(plain, &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary != form.Summary {
		t.Errorf("decrypted summary = %q, want %q", got.Summary, form.Summary)
	}
	if got.SecurityID != "" {
		t.Error("decrypted report retained the rotating security id")
	}
}

func TestStoreSecurityReportUsesAESWhenNoProjectPGPKey(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.configDir = t.TempDir()
	keyBytes := make([]byte, 32)
	fd.cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(keyBytes)
	form := securityReportForm{Summary: "private report body", Severity: "high", Component: "API", SecurityID: security.SecurityID(fd.installSecret, time.Now())}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.Header.Set("Accept-Language", "en")
	id, statusToken, err := fd.storeSecurityReport(context.Background(), form, request)
	if err != nil {
		t.Fatalf("storeSecurityReport() error = %v", err)
	}
	report, err := db.GetSecurityReport(context.Background(), fd.ld.sqlDB, id)
	if err != nil {
		t.Fatal(err)
	}
	if pgp.IsArmoredMessage(report.Sealed) {
		t.Fatal("stored fallback report unexpectedly uses PGP")
	}
	if report.BodyAlg != "aes-256-gcm" || len(report.ContactEnc) == 0 || !security.ValidReportStatusToken(report.TokenHash, statusToken) {
		t.Fatal("AES report metadata, encrypted contact, or stored one-time status token is missing")
	}
	if (form.Email != "" && strings.Contains(string(report.ContactEnc), form.Email)) || strings.Contains(report.Sealed, form.Summary) {
		t.Fatal("report body or contact was persisted in plaintext")
	}
	plain, err := security.Open(keyBytes, report.Sealed)
	if err != nil {
		t.Fatalf("security.Open() error = %v", err)
	}
	var got securityReportForm
	if err := json.Unmarshal(plain, &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary != form.Summary {
		t.Errorf("decrypted summary = %q, want %q", got.Summary, form.Summary)
	}
	if got.SecurityID != "" {
		t.Error("decrypted report retained the rotating security id")
	}
}

func htmlRequest(method, target string, form url.Values) *http.Request {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if method == http.MethodPost {
		scheme := req.URL.Scheme
		if scheme == "" {
			scheme = "http"
		}
		req.Header.Set("Origin", scheme+"://"+req.Host)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	rctx := chi.NewRouteContext()
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	return req
}

func TestHomeHandler_GETRendersForm(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Branding.Title = "Shortner Test"
	fd.cfg.Server.Branding.Description = "A configured description"
	fd.cfg.Server.SEO.Keywords = []string{"short links", "privacy"}
	fd.cfg.Server.SEO.Verification.Google = "abc_123"
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, htmlRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `form method="POST" action="/"`) {
		t.Errorf("expected the create-link form in body, got: %s", rec.Body.String())
	}
	for _, want := range []string{"Shortner Test", `name="robots" content="index,follow"`, `name="keywords" content="short links, privacy"`, `google-site-verification" content="abc_123"`, `property="og:site_name" content="Shortner Test"`, `property="og:image" content="http://example.com/static/images/shortner-og.png?v=test-"`, `name="twitter:image" content="http://example.com/static/images/shortner-og.png?v=test-"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page metadata missing %q", want)
		}
	}
	if !strings.Contains(rec.Body.String(), `id="homepage-section-create-link"`) {
		t.Error("homepage is missing the stable create-link section")
	}
}

func TestHomepageLinksRespectBaseURL(t *testing.T) {
	items := []homepageItem{{ID: "list", Label: "List", Description: "All links", URL: "https://example.com/docs"}}
	data := homePageData{
		Base:            PageData{Lang: "en", Dir: "ltr", Theme: "dark", CurrentPath: "/"},
		HomeTitle:       "Example",
		HomeDescription: "Welcome",
		Actions:         []homepageAction{{ID: "docs", Label: "Docs", URL: "/server/help", Primary: true}},
		Sections:        []homepageSection{{ID: "links", Title: "Links", Items: &items}},
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/project/", nil)
	req = req.WithContext(context.WithValue(req.Context(), requestBaseURLKey{}, "/project"))
	rec := httptest.NewRecorder()
	if err := renderPage(&requestAwareResponseWriter{ResponseWriter: rec, request: req}, http.StatusOK, "home", data); err != nil {
		t.Fatalf("render homepage: %v", err)
	}
	for _, expected := range []string{`href="/project/server/help"`, `href="https://example.com/docs"`, `id="homepage-item-links-list"`} {
		if !strings.Contains(rec.Body.String(), expected) {
			t.Errorf("homepage is missing %q", expected)
		}
	}
}

func TestHomepageAPIUsesCanonicalHomepageContract(t *testing.T) {
	t.Setenv("DOMAIN", "")
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Branding.Title = "Shortner Test"
	fd.cfg.Server.Branding.Description = "A configured description"
	req := htmlRequest(http.MethodGet, "/", nil)
	want := fd.homepageData(req)
	rec := httptest.NewRecorder()
	fd.homepageAPIHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		OK   bool             `json:"ok"`
		Data homepageResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode homepage response: %v", err)
	}
	if !envelope.OK {
		t.Fatalf("homepage response is not successful: %s", rec.Body.String())
	}
	if envelope.Data.Title != want.HomeTitle || envelope.Data.Description != want.HomeDescription || !reflect.DeepEqual(envelope.Data.Actions, want.Actions) || !reflect.DeepEqual(envelope.Data.Sections, want.Sections) {
		t.Errorf("homepage data = %#v, want title %q, description %q, actions %#v and sections %#v", envelope.Data, want.HomeTitle, want.HomeDescription, want.Actions, want.Sections)
	}
	if len(envelope.Data.Sections) != 1 || envelope.Data.Sections[0].Component != "Short link creation" || envelope.Data.Sections[0].Items != nil {
		t.Errorf("functional homepage section must expose its component without items: %#v", envelope.Data.Sections)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode homepage envelope fields: %v", err)
	}
	var dataFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["data"], &dataFields); err != nil {
		t.Fatalf("decode homepage data fields: %v", err)
	}
	if len(dataFields) != 4 {
		t.Errorf("homepage data has %d fields, want exactly title, description, actions, sections", len(dataFields))
	}
	for _, key := range []string{"title", "description", "actions", "sections"} {
		if _, ok := dataFields[key]; !ok {
			t.Errorf("homepage data is missing %q", key)
		}
	}
}

func TestHomeHandler_POSTCreatesLink(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	form := url.Values{"url": {"https://example.com/page"}}
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, htmlRequest(http.MethodPost, "/", form))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	get := htmlRequest(http.MethodGet, "/", nil)
	for _, cookie := range rec.Result().Cookies() {
		get.AddCookie(cookie)
	}
	head := htmlRequest(http.MethodHead, "/", nil)
	for _, cookie := range rec.Result().Cookies() {
		head.AddCookie(cookie)
	}
	headResult := httptest.NewRecorder()
	fd.homeHandler(headResult, head)
	if headResult.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", headResult.Code)
	}
	result := httptest.NewRecorder()
	fd.homeHandler(result, get)
	if result.Code != http.StatusOK {
		t.Fatalf("redirected GET status = %d, body: %s", result.Code, result.Body.String())
	}
	body := result.Body.String()
	if !strings.Contains(body, "Success") || !strings.Contains(body, "api-token") {
		t.Errorf("expected success state with owner token, got: %s", body)
	}
	tokenCard := strings.Index(body, `id="home-token-title"`)
	successCard := strings.Index(body, `id="home-success-title"`)
	if tokenCard < 0 || successCard < 0 || tokenCard >= successCard {
		t.Errorf("one-time token card must precede the resource result: %s", body)
	}
	for _, want := range []string{`data-js-copy-visible-token`, "Saved in this browser. Shown once, on this page load.", "/server/preferences/tokens"} {
		if !strings.Contains(body, want) {
			t.Errorf("one-time token card is missing %q", want)
		}
	}
	second := httptest.NewRecorder()
	fd.homeHandler(second, htmlRequest(http.MethodGet, "/", nil))
	if strings.Contains(second.Body.String(), "api-token") {
		t.Error("one-time owner token was shown again after consuming the result")
	}
}

func TestHomeHandler_POSTInvalidURLPreservesSavedTokenState(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	req := htmlRequest(http.MethodPost, "/", url.Values{"url": {"not-a-url"}})
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	masked := db.MaskAPIToken(&db.APIToken{TokenLast4: raw[len(raw)-4:]})
	if !strings.Contains(rec.Body.String(), masked) || !strings.Contains(rec.Body.String(), "Saved in this browser") {
		t.Fatalf("validation error page lost saved-token state %q: %s", masked, rec.Body.String())
	}
}

func TestHomeHandler_POSTInvalidURL(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	form := url.Values{"url": {"not-a-url"}}
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, htmlRequest(http.MethodPost, "/", form))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "valid http") {
		t.Errorf("expected validation error message, got: %s", rec.Body.String())
	}
}

func TestHomeHandler_POSTReservedSlug(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	form := url.Values{"url": {"https://example.com"}, "slug": {"@ＡＰＩ"}}
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, htmlRequest(http.MethodPost, "/", form))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "already in use") {
		t.Errorf("reserved-slug response exposed a different error message: %s", rec.Body.String())
	}
	if got := testOwnerCount(t, ld.sqlDB); got != 1 {
		t.Errorf("owner count after reserved slug = %d, want only the reserved system owner", got)
	}
}

func TestHomeHandler_POSTCustomSlugTaken(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	if _, err := db.CreateLinkCustomSlug(context.Background(), ld.sqlDB, "myslug", "https://example.com", nil); err != nil {
		t.Fatalf("seed CreateLinkCustomSlug: %v", err)
	}
	ownerCountBefore := testOwnerCount(t, ld.sqlDB)
	form := url.Values{"url": {"https://example.com/other"}, "slug": {"myslug"}}
	rec := httptest.NewRecorder()
	fd.homeHandler(rec, htmlRequest(http.MethodPost, "/", form))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "already in use") {
		t.Errorf("taken-slug response did not use the generic slug error: %s", rec.Body.String())
	}
	if got := testOwnerCount(t, ld.sqlDB); got != ownerCountBefore {
		t.Errorf("owner count after duplicate slug = %d, want %d", got, ownerCountBefore)
	}
}

func TestAboutHandler(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	rec := httptest.NewRecorder()
	fd.aboutHandler(rec, htmlRequest(http.MethodGet, "/server/about", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "About") {
		t.Errorf("expected About heading, got: %s", rec.Body.String())
	}
	for _, required := range []string{"test", "github.com/apimgr/shortner", "apimgr-shortner.readthedocs.io", "IP Geolocation by DB-IP", "sapics/ip-location-db", "PDDL", "CC BY 4.0", "Original content", "Owned by casjay"} {
		if !strings.Contains(rec.Body.String(), required) {
			t.Errorf("about page is missing %q", required)
		}
	}
	if strings.Contains(rec.Body.String(), "Country and ASN data licensed CC BY 4.0") {
		t.Error("about page contains incorrect GeoIP license attribution")
	}
}

func TestHelpHandler(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	t.Setenv("DOMAIN", "shortner.test")
	fd.cfg.Server.APIVersion = "v4"
	rec := httptest.NewRecorder()
	fd.helpHandler(rec, htmlRequest(http.MethodGet, "https://shortner.test/server/help", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Getting Started") {
		t.Errorf("expected Getting Started section, got: %s", rec.Body.String())
	}
	for _, required := range []string{"https://shortner.test/api/v4/links", "https://shortner.test/my-link/stats", `"expires_at":null`, `Authorization: Bearer $OWNER_TOKEN`} {
		if !strings.Contains(rec.Body.String(), required) {
			t.Errorf("help page is missing %q", required)
		}
	}
	if strings.Contains(rec.Body.String(), "Shortner/api/v1") || strings.Contains(rec.Body.String(), "own_...") {
		t.Error("help page contains a malformed URL or a placeholder owner token")
	}
}

func TestTermsHandler(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	rec := httptest.NewRecorder()
	fd.termsHandler(rec, htmlRequest(http.MethodGet, "/server/terms", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Acceptance of Terms") {
		t.Errorf("expected default terms content, got: %s", rec.Body.String())
	}
}

func TestPrivacyHandler(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	rec := httptest.NewRecorder()
	fd.privacyHandler(rec, htmlRequest(http.MethodGet, "/server/privacy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Cookie Policy") {
		t.Errorf("expected Cookie Policy section, got: %s", rec.Body.String())
	}
	for _, required := range []string{"Pages visited and features used", "API token identifiers (hashed", "Connections are encrypted with HTTPS/TLS", "Your data is used solely to", "Last updated:", `action="/server/consent" aria-labelledby="privacy-cookie-preferences-title"`, `name="choice" value="save"`, `name="consent_preferences" value="on"`, `name="consent_analytics" value="on"`, `href="/server/privacy#cookie-preferences"`} {
		if !strings.Contains(rec.Body.String(), required) {
			t.Errorf("privacy page missing %q", required)
		}
	}
}

func TestPreferencesPageShowsHonoredPrivacySignals(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Web.Headers.HonorDNT = true
	req := htmlRequest(http.MethodGet, "/server/preferences", nil)
	req.Header.Set("Sec-GPC", "1")
	req.Header.Set("DNT", "1")
	rec := httptest.NewRecorder()
	fd.preferencesHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, notice := range []string{"Global Privacy Control was received", "Do Not Track was received and honored"} {
		if !strings.Contains(rec.Body.String(), notice) {
			t.Errorf("preferences page missing privacy signal notice %q", notice)
		}
	}
}

func TestPrivacyHandlerDoesNotLinkClearnetPolicyFromOverlay(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Privacy.ThirdParty.Services = []config.PrivacyThirdPartyService{{
		Name: "Example Analytics", Purpose: "Usage analytics", DataSent: "Page views", PolicyURL: "https://analytics.example/privacy",
	}}
	req := htmlRequest(http.MethodGet, "/server/privacy", nil)
	req = req.WithContext(withOverlayNetwork(req.Context(), OverlayTor))
	rec := httptest.NewRecorder()
	fd.privacyHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `href="https://analytics.example/privacy"`) {
		t.Fatal("overlay privacy page contains a clearnet policy link")
	}
	if !strings.Contains(rec.Body.String(), "https://analytics.example/privacy") {
		t.Fatal("overlay privacy page should keep the policy URL readable as plain text")
	}
}

func TestPrivacyHandlerUsesLocalizedAnalyticsDescription(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Tracking.Type = "matomo"
	rec := httptest.NewRecorder()
	fd.privacyHandler(rec, htmlRequest(http.MethodGet, "/server/privacy", nil))
	for _, want := range []string{"Help us understand how visitors use the site. Analytics data is anonymized and never sold.", "We use", "Matomo"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("privacy page missing configured analytics text %q", want)
		}
	}
}

func TestPrivacyThirdPartyServicesAlwaysDiscloseEnabledProviders(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Tracking = config.Tracking{Type: "plausible", ID: "example.com"}
	fd.cfg.Server.Pages.Contact.Captcha = "hcaptcha"
	fd.cfg.Server.Pages.Contact.CaptchaSiteKey = "site-key"
	fd.cfg.Server.Pages.Contact.CaptchaSecretKey = "secret-key"
	fd.cfg.Server.Privacy.ThirdParty.Services = []config.PrivacyThirdPartyService{{
		Name: "Custom service", Purpose: "Configured purpose", DataSent: "Configured data", PolicyURL: "https://custom.example/privacy",
	}, {
		Name: "Plausible", Purpose: "", DataSent: "", PolicyURL: ""}, {
		Name: "hCaptcha", Purpose: "", DataSent: "", PolicyURL: "",
	}}

	services := privacyThirdPartyServices(fd.cfg, "en")
	got := make(map[string]config.PrivacyThirdPartyService, len(services))
	for _, service := range services {
		got[service.Name] = service
	}
	for _, name := range []string{"Custom service", "Plausible", "hCaptcha"} {
		if _, ok := got[name]; !ok {
			t.Errorf("privacy disclosures missing %q: %#v", name, services)
		}
	}
	if got["Plausible"].PolicyURL != "https://plausible.io/data-policy" || !strings.Contains(strings.ToLower(got["Plausible"].DataSent), "ip") || strings.Contains(got["Plausible"].DataSent, "{purpose}") {
		t.Errorf("analytics disclosure is incomplete: %#v", got["Plausible"])
	}
	if got["hCaptcha"].PolicyURL != "https://www.hcaptcha.com/privacy" || !strings.Contains(strings.ToLower(got["hCaptcha"].DataSent), "ip") || strings.Contains(got["hCaptcha"].DataSent, "{purpose}") {
		t.Errorf("CAPTCHA disclosure is incomplete: %#v", got["hCaptcha"])
	}
}

func TestContactHandler_GET(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	rec := httptest.NewRecorder()
	fd.contactHandler(rec, htmlRequest(http.MethodGet, "/server/contact", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "/server/contact?type=abuse") || strings.Contains(rec.Body.String(), `name="email"`) {
		t.Errorf("expected a field-free chooser, got: %s", rec.Body.String())
	}
	doc, err := html.Parse(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	main := findHTMLNode(doc, "main")
	if main == nil {
		t.Fatal("main element missing")
	}
	inputs, sections := 0, 0
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "input" || n.Data == "select" || n.Data == "textarea" {
				inputs++
			}
			if n.Data == "section" && strings.HasPrefix(attrValue(n, "aria-labelledby"), "contact-") {
				sections++
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(main)
	if inputs != 0 || sections != 2 {
		t.Fatalf("chooser content has %d controls and %d sections, want none and two", inputs, sections)
	}
}

func TestContactPageGoldenFieldsByType(t *testing.T) {
	want := map[string]map[string]bool{
		"abuse":   {"csrf_token": true, "form_token": true, "type": true, "website": true, "name": true, "email": true, "reported_url": true, "reason": true, "subject": true, "message": true, "captcha_id": true, "captcha_answer": true},
		"dmca":    {"csrf_token": true, "form_token": true, "type": true, "website": true, "name": true, "email": true, "reported_url": true, "copyrighted_work": true, "good_faith_statement": true, "accuracy_statement": true, "signature": true, "subject": true, "message": true, "captcha_id": true, "captcha_answer": true},
		"privacy": {"csrf_token": true, "form_token": true, "type": true, "website": true, "name": true, "email": true, "request_kind": true, "subject": true, "message": true, "captcha_id": true, "captcha_answer": true},
	}
	required := map[string][]string{
		"abuse":   {"name", "email", "reported_url", "reason", "subject", "message", "captcha_answer"},
		"dmca":    {"name", "email", "reported_url", "copyrighted_work", "good_faith_statement", "accuracy_statement", "signature", "subject", "message", "captcha_answer"},
		"privacy": {"name", "email", "request_kind", "subject", "message", "captcha_answer"},
	}
	for kind, expected := range want {
		t.Run(kind, func(t *testing.T) {
			fd, _ := testFrontendDeps(t)
			rec := httptest.NewRecorder()
			fd.contactHandler(rec, httptest.NewRequest(http.MethodGet, "/server/contact?type="+kind, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			doc, err := html.Parse(strings.NewReader(rec.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			main := findHTMLNode(doc, "main")
			if main == nil {
				t.Fatal("main element missing")
			}
			got, requiredGot := map[string]bool{}, map[string]bool{}
			var hiddenRequired []string
			var walk func(*html.Node)
			walk = func(n *html.Node) {
				if n.Type == html.ElementNode && (n.Data == "input" || n.Data == "select" || n.Data == "textarea") {
					name, inputType, hasRequired := "", "", false
					for _, attr := range n.Attr {
						if attr.Key == "name" {
							name = attr.Val
						}
						if attr.Key == "type" {
							inputType = attr.Val
						}
						if attr.Key == "required" {
							hasRequired = true
						}
					}
					if name != "" {
						got[name] = true
						if hasRequired {
							requiredGot[name] = true
							if inputType == "hidden" {
								hiddenRequired = append(hiddenRequired, name)
							}
						}
					}
				}
				for child := n.FirstChild; child != nil; child = child.NextSibling {
					walk(child)
				}
			}
			walk(main)
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("fields=%v want %v", got, expected)
			}
			for _, name := range required[kind] {
				if !requiredGot[name] {
					t.Errorf("required field %q lacks required attribute", name)
				}
			}
			if len(hiddenRequired) != 0 {
				t.Errorf("hidden fields must not use constraint validation: %v", hiddenRequired)
			}
		})
	}
}

func findHTMLNode(n *html.Node, name string) *html.Node {
	if n.Type == html.ElementNode && n.Data == name {
		return n
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if found := findHTMLNode(child, name); found != nil {
			return found
		}
	}
	return nil
}

func TestContactHandler_POSTSuccess(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	form := contactTestForm(t, fd, "jane@example.com")
	form.Set("name", "Jane")
	form.Set("subject", "Hello")
	form.Set("message", "A message")
	rec := httptest.NewRecorder()
	req := htmlRequest(http.MethodPost, "/server/contact", form)
	if !fd.contactOriginValid(req) {
		proto, host, port := fd.resolver.GetURLVars(req)
		t.Fatalf("test origin rejected: origin=%q fetch=%q resolved=%s %s %s request_host=%q", req.Header.Get("Origin"), req.Header.Get("Sec-Fetch-Site"), proto, host, port, req.Host)
	}
	fd.contactHandler(rec, req)
	if rec.Code != http.StatusOK {
		body := rec.Body.String()
		start := strings.Index(body, `class="form-error"`)
		if start >= 0 {
			end := min(len(body), start+220)
			t.Fatalf("status = %d, form error: %s", rec.Code, body[start:end])
		}
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Review your report") {
		t.Errorf("expected review step, got: %s", rec.Body.String())
	}
}

func TestContactHandlerFinalSubmitUsesPostRedirectGet(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.installSecret = "contact-prg-" + t.Name()
	fd.cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	fd.setContactAntispam(fd.cfg.Server.Pages.Contact.Antispam)
	form := contactTestForm(t, fd, "prg@example.com")
	form.Set("name", "Jane")
	form.Set("subject", "Hello")
	form.Set("message", "A message")
	first := httptest.NewRecorder()
	fd.contactHandler(first, htmlRequest(http.MethodPost, "/server/contact", form))
	if first.Code != http.StatusOK {
		t.Fatalf("review status = %d, want 200: %s", first.Code, first.Body.String())
	}
	doc, err := html.Parse(strings.NewReader(first.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var reviewToken string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && attrValue(node, "name") == "review_token" {
			reviewToken = attrValue(node, "value")
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if reviewToken == "" {
		t.Fatal("contact review form did not render its token")
	}
	form.Set("step", "confirm")
	form.Set("review_token", reviewToken)
	form.Set("confirmed", "true")
	if _, valid := verifyContactReviewToken(fd.installSecret, reviewToken, form, time.Now(), 0, fd.contactAntispam().ReviewMaxSeconds); !valid {
		t.Fatal("review token did not validate against the submitted confirmation fields")
	}
	final := httptest.NewRecorder()
	fd.contactHandler(final, htmlRequest(http.MethodPost, "/server/contact", form))
	if final.Code != http.StatusSeeOther || final.Header().Get("Location") != "http://example.com/server/contact?submitted=1&type=abuse" {
		t.Fatalf("final contact submission = %d Location %q, want 303 to the no-PII success page", final.Code, final.Header().Get("Location"))
	}
}

func TestContactHandler_POSTBadCaptcha(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	form := contactTestForm(t, fd, "jane@example.com")
	form.Set("name", "Jane")
	form.Set("subject", "Hello")
	form.Set("message", "A message")
	form.Set("captcha_answer", "9")
	rec := httptest.NewRecorder()
	fd.contactHandler(rec, htmlRequest(http.MethodPost, "/server/contact", form))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
}

func contactTestForm(t *testing.T, fd *frontendDeps, email string) url.Values {
	t.Helper()
	now := time.Now()
	id := "test-captcha-id"
	if err := fd.store.IssueCaptchaChallenge(context.Background(), id, captchaAnswerHash(id, "7"), now, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("issue test challenge: %v", err)
	}
	return url.Values{
		"name": {"Jane"}, "email": {email},
		"subject": {"Hello"}, "message": {"A message"}, "captcha_id": {id},
		"type": {"abuse"}, "reported_url": {"https://example.com/server/about"}, "reason": {"terms_violation"},
		"captcha_answer": {"7"}, "website": {""},
		"form_token": {issueContactFormToken(fd.installSecret, now.Add(-4*time.Second))},
	}
}

func TestContactHandler_Disabled(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Pages.Contact.Enabled = false
	rec := httptest.NewRecorder()
	fd.contactHandler(rec, htmlRequest(http.MethodGet, "/server/contact", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestConsentHandler_Accept(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	fd.audit = audit
	fd.cfg.Server.Privacy.Consent.PolicyVersion = "2.1"
	form := url.Values{"choice": {"accept"}}
	rec := httptest.NewRecorder()
	request := htmlRequest(http.MethodPost, "/server/consent", form)
	request.RemoteAddr = "192.0.2.77:12345"
	fd.consentHandler(rec, request)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == consentCookieName {
			found = true
			decoded, err := url.PathUnescape(c.Value)
			if err != nil {
				t.Fatalf("cookie value not valid base64: %v", err)
			}
			if !strings.Contains(decoded, `"essential":true`) {
				t.Errorf("expected essential:true in decoded cookie, got %q", decoded)
			}
		}
	}
	if !found {
		t.Fatal("expected cookie_consent cookie to be set")
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Actor   applog.Actor   `json:"actor"`
		Details map[string]any `json:"details"`
		Event   string         `json:"event"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &event); err != nil {
		t.Fatal(err)
	}
	if event.Event != "compliance.consent_updated" || event.Actor.Type != "anonymous" || event.Actor.ID != "" || event.Actor.IP != "192.0.2.77" {
		t.Fatalf("consent audit identity/event = %#v/%q, want anonymous actor with real client IP", event.Actor, event.Event)
	}
	if event.Details["policy_version"] != "2.1" || event.Details["consent_type"] != "cookie" {
		t.Fatalf("consent audit details = %#v, want policy version and cookie consent type", event.Details)
	}
	newValue, ok := event.Details["new_value"].(map[string]any)
	if !ok || newValue["essential"] != true || newValue["preferences"] != true || newValue["analytics"] != true {
		t.Fatalf("consent audit new value = %#v, want all accepted categories", event.Details["new_value"])
	}
}

func TestConsentHandlerSaveSupportsPrivacyPageFallback(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	form := url.Values{
		"choice":              {"save"},
		"consent_preferences": {"on"},
		"return_to":           {"/server/privacy#cookie-preferences"},
	}
	rec := httptest.NewRecorder()
	fd.consentHandler(rec, htmlRequest(http.MethodPost, "/server/consent", form))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/privacy#cookie-preferences" {
		t.Fatalf("status/location = %d/%q, want 303 to privacy cookie preferences", rec.Code, rec.Header().Get("Location"))
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name != consentCookieName {
			continue
		}
		decoded, err := url.PathUnescape(cookie.Value)
		if err != nil {
			t.Fatalf("consent cookie decode error: %v", err)
		}
		var choice consentChoice
		if err := json.Unmarshal([]byte(decoded), &choice); err != nil {
			t.Fatalf("consent cookie JSON error: %v", err)
		}
		if !choice.Essential || !choice.Preferences || choice.Analytics {
			t.Fatalf("saved consent = %+v, want essential and preferences only", choice)
		}
		return
	}
	t.Fatal("consent cookie was not written")
}

func TestConsentHandlerGPCOverridesAcceptance(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	request := htmlRequest(http.MethodPost, "/server/consent", url.Values{"choice": {"accept"}})
	request = request.WithContext(context.WithValue(request.Context(), ctxKeyGPCOptOut, true))
	rec := httptest.NewRecorder()
	fd.consentHandler(rec, request)
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name != consentCookieName {
			continue
		}
		decoded, err := url.PathUnescape(cookie.Value)
		if err != nil {
			t.Fatalf("consent cookie decode error: %v", err)
		}
		var choice consentChoice
		if err := json.Unmarshal([]byte(decoded), &choice); err != nil {
			t.Fatalf("consent cookie JSON error: %v", err)
		}
		if choice.Preferences || choice.Analytics {
			t.Fatalf("GPC consent choice = %+v, want non-essential categories disabled", choice)
		}
		return
	}
	t.Fatal("consent cookie was not written")
}

func TestCookieConsentHidesPreferencesLinkWhenDisabled(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Privacy.Consent.ShowPreferences = false
	fd.cfg.Server.Privacy.Consent.PolicyURL = "https://policy.example.test/privacy"
	fd.cfg.Server.Privacy.Consent.PolicyText = "Privacy Policy"
	fd.cfg.Server.Privacy.Cookies.PreferencesEnabled = false
	fd.cfg.Server.Privacy.Cookies.AnalyticsEnabled = false
	rec := httptest.NewRecorder()
	request := htmlRequest(http.MethodGet, "/", nil)
	request.Host = "shortnerexample.onion"
	fd.resolver.SetOverlayHost(OverlayTor, request.Host)
	fd.homeHandler(rec, request)
	if rec.Code != http.StatusOK {
		t.Fatalf("home page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `class="btn-preferences"`) {
		t.Fatal("cookie consent banner rendered the preferences link while disabled")
	}
	if strings.Contains(body, `href="https://policy.example.test/privacy"`) {
		t.Fatal("overlay consent banner linked to the operator's external policy URL")
	}
	if !strings.Contains(body, "Privacy Policy") {
		t.Fatal("overlay consent banner omitted the plain-text policy label")
	}
	if strings.Contains(body, `name="preferences"`) || strings.Contains(body, `name="analytics"`) {
		t.Fatal("consent dialog offered a disabled cookie category")
	}
}

func TestConsentHandlerIgnoresDisabledCategories(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Privacy.Cookies.PreferencesEnabled = false
	fd.cfg.Server.Privacy.Cookies.AnalyticsEnabled = false
	form := url.Values{"choice": {"save"}, "preferences": {"1"}, "analytics": {"1"}}
	rec := httptest.NewRecorder()
	fd.consentHandler(rec, htmlRequest(http.MethodPost, "/server/consent", form))
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name != consentCookieName {
			continue
		}
		data, err := url.PathUnescape(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		var choice consentChoice
		if err := json.Unmarshal([]byte(data), &choice); err != nil {
			t.Fatal(err)
		}
		if choice.Preferences || choice.Analytics {
			t.Fatalf("disabled categories were granted: %+v", choice)
		}
		return
	}
	t.Fatal("consent cookie was not set")
}

func TestConsentHandler_RejectsOpenRedirect(t *testing.T) {
	tests := []struct {
		name       string
		returnTo   string
		wantHeader string
	}{
		{"protocol-relative", "//evil.example.com", "/"},
		{"backslash-disguised", "/\\evil.example.com", "/"},
		{"scheme-bearing", "https://evil.example.com/", "/"},
		{"safe local path", "/server/help", "/server/help"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fd, _ := testFrontendDeps(t)
			form := url.Values{"choice": {"accept"}, "return_to": {tt.returnTo}}
			rec := httptest.NewRecorder()
			fd.consentHandler(rec, htmlRequest(http.MethodPost, "/server/consent", form))
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d", rec.Code)
			}
			if got := rec.Header().Get("Location"); got != tt.wantHeader {
				t.Errorf("Location = %q, want %q", got, tt.wantHeader)
			}
		})
	}
}

func TestIsSafeLocalRedirect(t *testing.T) {
	tests := []struct {
		dest string
		want bool
	}{
		{"", false},
		{"/", true},
		{"/server/help", true},
		{"//evil.example.com", false},
		{"/\\evil.example.com", false},
		{"https://evil.example.com", false},
		{"/foo?bar=1", true},
	}
	for _, tt := range tests {
		if got := isSafeLocalRedirect(tt.dest); got != tt.want {
			t.Errorf("isSafeLocalRedirect(%q) = %v, want %v", tt.dest, got, tt.want)
		}
	}
}

func TestCCPAHandler_NotFoundWhenNotSold(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	rec := httptest.NewRecorder()
	fd.ccpaHandler(rec, htmlRequest(http.MethodGet, "/server/ccpa", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestCCPAHandler_RendersWhenSold(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.Privacy.Data.Sold = true
	rec := httptest.NewRecorder()
	fd.ccpaHandler(rec, htmlRequest(http.MethodGet, "/server/ccpa", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Do Not Sell") {
		t.Errorf("expected CCPA heading, got: %s", rec.Body.String())
	}
}

func TestHealthzHTMLHandler_RendersHTMLForBrowsers(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	hd := &healthDeps{sqlDB: ld.sqlDB, dataDir: t.TempDir(), startTime: time.Now(), stats: NewStats(), version: "test"}
	rec := httptest.NewRecorder()
	fd.healthzHTMLHandler(hd)(rec, htmlRequest(http.MethodGet, "/server/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Server Health") {
		t.Errorf("expected HTML health page, got: %s", rec.Body.String())
	}
	previous := -1
	for _, heading := range []string{"Version</h2>", "Runtime</h2>", "Features</h2>", "Component Status</h2>", "Server Statistics</h2>"} {
		index := strings.Index(rec.Body.String(), heading)
		if index <= previous {
			t.Errorf("health section %q missing or out of order in rendered page", heading)
		}
		previous = index
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
}

func TestFrontendWriteJSONUsesCanonicalIndentation(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"name": "Shortner"}})

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "\n  \"data\": {") || !strings.Contains(rec.Body.String(), "\n  \"ok\": true") || !strings.HasSuffix(rec.Body.String(), "\n") || strings.HasSuffix(rec.Body.String(), "\n\n") {
		t.Errorf("JSON body is not indented with one trailing newline: %q", rec.Body.String())
	}
}

func TestHealthzHTMLHandlerListsDegradedReasonLabels(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	hd := &healthDeps{sqlDB: ld.sqlDB, dataDir: t.TempDir(), startTime: time.Now(), stats: NewStats(), version: "test", degradedReasons: []string{"server_token_invalid"}}
	rec := httptest.NewRecorder()
	fd.healthzHTMLHandler(hd)(rec, htmlRequest(http.MethodGet, "/server/healthz", nil))
	if !strings.Contains(rec.Body.String(), "Operator token is invalid; operator authentication is unavailable.") {
		t.Fatalf("HTML health page does not show the degraded reason label: %s", rec.Body.String())
	}
}

func TestHealthzHTMLHandler_FallsBackToJSONForAPIClients(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	hd := &healthDeps{sqlDB: ld.sqlDB, dataDir: t.TempDir(), startTime: time.Now(), stats: NewStats(), version: "test"}
	req := htmlRequest(http.MethodGet, "/server/healthz", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	fd.healthzHTMLHandler(hd)(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestStatsHTMLHandler_RendersHTMLForBrowsers(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	link, err := db.CreateLinkAutoCode(context.Background(), ld.sqlDB, "https://example.com/stats-target", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode: %v", err)
	}
	req := htmlRequest(http.MethodGet, "/"+link.ShortCode+"/stats", nil)
	rctx := chi.RouteContext(req.Context())
	rctx.URLParams.Add("slug", link.ShortCode)
	rec := httptest.NewRecorder()
	fd.statsHTMLHandler(ld)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Click Statistics") || !strings.Contains(rec.Body.String(), "https://example.com/stats-target") {
		t.Errorf("expected HTML stats page, got: %s", rec.Body.String())
	}
}

func TestStatsHTMLHandler_FallsBackToJSONForAPIClients(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	link, err := db.CreateLinkAutoCode(context.Background(), ld.sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode: %v", err)
	}
	req := htmlRequest(http.MethodGet, "/"+link.ShortCode+"/stats", nil)
	req.Header.Set("Accept", "application/json")
	rctx := chi.RouteContext(req.Context())
	rctx.URLParams.Add("slug", link.ShortCode)
	rec := httptest.NewRecorder()
	fd.statsHTMLHandler(ld)(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestListHTMLHandler_RendersHTMLForBrowsers(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	for i := 0; i < 2; i++ {
		if _, err := db.CreateLinkAutoCode(context.Background(), ld.sqlDB, "https://example.com", nil); err != nil {
			t.Fatalf("CreateLinkAutoCode: %v", err)
		}
	}
	req := htmlRequest(http.MethodGet, "/list", nil)
	rec := httptest.NewRecorder()
	fd.listHTMLHandler(ld)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "All Links") {
		t.Errorf("expected HTML list page, got: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "example.com") {
		t.Errorf("expected list page to include created link, got: %s", rec.Body.String())
	}
}

func TestListHTMLHandlerSearchExpirySortAndPaginationWorkWithoutJavaScript(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	for i := 0; i < 26; i++ {
		destination := fmt.Sprintf("https://example.com/alpha-%02d", i)
		if _, err := db.CreateLinkAutoCode(context.Background(), ld.sqlDB, destination, nil); err != nil {
			t.Fatalf("CreateLinkAutoCode: %v", err)
		}
	}
	req := htmlRequest(http.MethodGet, "/list?q=alpha-&expiry=never&sort=oldest&limit=25", nil)
	rec := httptest.NewRecorder()
	fd.listHTMLHandler(ld)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<form class="search-form" role="search" method="get"`,
		`id="list-q" name="q" type="search" enterkeyhint="search" value="alpha-"`,
		`<option value="never" selected>`,
		`<option value="oldest" selected>`,
		`<option value="25" selected>`,
		"/list?expiry=never&amp;limit=25&amp;page=2&amp;q=alpha-&amp;sort=oldest",
		"https://example.com/alpha-00",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("filtered list response missing %q", want)
		}
	}
	if strings.Contains(body, "https://example.com/alpha-25") {
		t.Error("first page exceeded the selected page size")
	}

	emptyReq := htmlRequest(http.MethodGet, "/list?q=missing", nil)
	emptyRec := httptest.NewRecorder()
	fd.listHTMLHandler(ld)(emptyRec, emptyReq)
	if !strings.Contains(emptyRec.Body.String(), `No links found for “missing”.`) || !strings.Contains(emptyRec.Body.String(), `href="/list"`) {
		t.Errorf("empty search state does not repeat the query and provide reset: %s", emptyRec.Body.String())
	}
}

func TestListHTMLHandler_FallsBackToJSONForAPIClients(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	req := htmlRequest(http.MethodGet, "/list", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	fd.listHTMLHandler(ld)(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}
