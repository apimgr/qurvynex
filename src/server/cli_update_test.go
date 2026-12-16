package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/common/i18n"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/metrics"
)

func TestCLIAutodiscoverListsAvailableBinariesAndMinimum(t *testing.T) {
	dir := t.TempDir()
	data := []byte("cli binary contents")
	if err := os.WriteFile(filepath.Join(dir, "shortner-cli-linux-amd64"), data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.3.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	manifest := hex.EncodeToString(sum[:]) + "  shortner-cli-linux-amd64\n"
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default("")
	cfg.Server.Update.CLIMinVersion = "1.2.0"
	d := &cliUpdateDeps{cfg: cfg, version: "1.3.0", binaryDir: dir}
	rec := httptest.NewRecorder()
	d.autodiscoverHandler(rec, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		OK   bool                    `json:"ok"`
		Data cliAutodiscoverDocument `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK {
		t.Fatalf("response envelope not successful: %s", rec.Body.String())
	}
	doc := envelope.Data
	if doc.CLIMinVersion != "1.2.0" {
		t.Errorf("cli_min_version = %q", doc.CLIMinVersion)
	}
	if got := doc.CLIVersions["linux-amd64"]; got.Version != "1.3.0" || got.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("linux-amd64 = %+v", got)
	}
	if len(doc.CLIVersions) != 1 {
		t.Errorf("listed %d binaries, want only the available binary", len(doc.CLIVersions))
	}
}

func TestValidCLIMinVersionRequiresPublishedFormat(t *testing.T) {
	for _, tc := range []struct {
		minimum string
		current string
		want    string
		valid   bool
	}{
		{"1.2.0", "1.3.0", "1.2.0", true},
		{"20261201120000-beta", "20261202120000-beta", "20261201120000-beta", true},
		{"abcdef0", "abcdef0", "abcdef0", true},
		{"1.2.0", "20261202120000-beta", "", false},
		{"not-a-version", "1.3.0", "", false},
		{"1.2.0", "", "", false},
	} {
		got, valid := validCLIMinVersion(tc.minimum, tc.current)
		if valid != tc.valid || got != tc.want {
			t.Errorf("validCLIMinVersion(%q, %q) = %q, %v; want %q, %v", tc.minimum, tc.current, got, valid, tc.want, tc.valid)
		}
	}
}

func TestCLIAutodiscoverPublishesOnlyExplicitlyExposedOverlayAddresses(t *testing.T) {
	cfg := config.Default("")
	tor := &fakeTorReporter{enabled: true, running: true, healthy: true, address: "hidden.onion"}
	i2p := &fakeI2PReporter{enabled: true, running: true, healthy: true, address: "hidden.b32.i2p"}
	d := &cliUpdateDeps{cfg: cfg, version: "1.0.0", resolver: NewProxyResolver(nil), tor: tor, i2p: i2p}
	read := func() cliAutodiscoverDocument {
		rec := httptest.NewRecorder()
		d.autodiscoverHandler(rec, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
		var envelope struct {
			OK   bool                    `json:"ok"`
			Data cliAutodiscoverDocument `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if !envelope.OK {
			t.Fatalf("response not successful: %s", rec.Body.String())
		}
		return envelope.Data
	}
	if doc := read(); doc.Onion != "" || doc.I2P != "" {
		t.Fatalf("unexposed addresses published: %+v", doc)
	}
	cfg.Server.Tor.Expose, cfg.Server.I2P.Expose = true, true
	if doc := read(); doc.Onion != tor.address || doc.I2P != i2p.address {
		t.Fatalf("exposed addresses = %q/%q", doc.Onion, doc.I2P)
	}
}

func TestCLIBinaryHandlerServesOnlyAvailablePlatformAssets(t *testing.T) {
	dir := t.TempDir()
	windowsBinary := []byte("windows cli")
	if err := os.WriteFile(filepath.Join(dir, "shortner-cli-windows-amd64.exe"), windowsBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Handle("/api/{api_version}/cli/binaries/{filename}", http.HandlerFunc((&cliUpdateDeps{binaryDir: dir}).binaryHandler))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/shortner-cli-windows-amd64", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(windowsBinary) {
		t.Fatalf("status/body = %d/%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="shortner-cli-windows-amd64.exe"` {
		t.Errorf("Content-Disposition = %q", got)
	}

	for _, target := range []string{
		"/api/v1/cli/binaries/shortner-cli-linux-amd64",
		"/api/v1/cli/binaries/shortner-cli-linux-amd64.exe",
		"/api/v1/cli/binaries/../../server.yml",
	} {
		missing := httptest.NewRecorder()
		router.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, target, nil))
		if missing.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", target, missing.Code)
		}
	}
}

func TestCLIBinaryDownloadUsesVersionedRouteWithoutRootAlias(t *testing.T) {
	dir := t.TempDir()
	want := []byte("linux cli")
	if err := os.WriteFile(filepath.Join(dir, "shortner-cli-linux-amd64"), want, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default("unused")
	cfg.CLI.BinaryDownload.Dir = dir
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics), DataDir: dir})
	request := func(path string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		server.httpServer.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		return recorder
	}
	versioned := request("/api/v1/cli/binaries/shortner-cli-linux-amd64")
	if versioned.Code != http.StatusOK || versioned.Body.String() != string(want) {
		t.Fatalf("versioned route response = %d %q", versioned.Code, versioned.Body.String())
	}
	legacy := request("/cli/binaries/shortner-cli-linux-amd64")
	if legacy.Code != http.StatusNotFound {
		t.Fatalf("root alias status = %d, want 404", legacy.Code)
	}
}

func TestCLIBinaryHandlerRejectsNonGetMethods(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shortner-cli-linux-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Handle("/api/{api_version}/cli/binaries/{filename}", http.HandlerFunc((&cliUpdateDeps{binaryDir: dir}).binaryHandler))
	handler := headMethodMiddleware(router)

	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/cli/binaries/shortner-cli-linux-amd64", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD status/body = %d/%q, want 200 and empty", head.Code, head.Body.String())
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/api/v1/cli/binaries/shortner-cli-linux-amd64", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST status/Allow = %d/%q", post.Code, post.Header().Get("Allow"))
	}
}

func TestCLIBinaryHandlerAuditsRejectedCLIAuthWithoutLoggingToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := audit.Close(); err != nil {
			t.Errorf("closing audit logger: %v", err)
		}
	})
	cfg := config.Default("")
	cfg.CLI.BinaryDownload.RequireAuth = true
	cfg.Server.Token = "adm_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	router := chi.NewRouter()
	router.Handle("/api/{api_version}/cli/binaries/{filename}", http.HandlerFunc((&cliUpdateDeps{cfg: cfg, audit: audit}).binaryHandler))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/shortner-cli-linux-amd64", nil)
	request.Header.Set("Authorization", "Bearer adm_EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE")
	request.Header.Set("User-Agent", "shortner-cli/1.2.3")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, request)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != i18n.Translate("en", "errors.unauthorized")+"\n" {
		t.Fatalf("response = %d %q, want generic 401", rec.Code, rec.Body.String())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "adm_EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE") {
		t.Fatalf("audit log contains raw token: %s", data)
	}
	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatalf("decode audit entry: %v", err)
	}
	if entry["event"] != "cli.token_rejected" || entry["result"] != "failure" {
		t.Fatalf("audit entry = %v", entry)
	}
	details, ok := entry["details"].(map[string]any)
	if !ok || details["token_prefix"] != "adm_EEEE..." {
		t.Fatalf("audit details = %v, want masked token prefix", entry["details"])
	}
}

func TestCLIBinaryHandlerDoesNotAuditRejectedBrowserAuth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	cfg := config.Default("")
	cfg.CLI.BinaryDownload.RequireAuth = true
	cfg.Server.Token = "adm_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	d := &cliUpdateDeps{cfg: cfg, audit: audit}
	request := httptest.NewRequest(http.MethodGet, "/cli/binaries/shortner-cli-linux-amd64", nil)
	request.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()
	d.binaryHandler(rec, request)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		t.Fatalf("browser rejection unexpectedly audited: %s", data)
	}
}
