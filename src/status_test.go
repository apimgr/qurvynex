package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/common/pidfile"
	"github.com/apimgr/shortner/src/common/version"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/paths"
)

// statusPaths builds a Paths whose PID file and data dir live in a temp
// dir, so --status reads only test-owned state.
func statusPaths(t *testing.T, pidPath string) paths.Paths {
	t.Helper()
	dataDir := t.TempDir()
	return paths.Paths{
		Data:       dataDir,
		DB:         filepath.Join(dataDir, "db"),
		ConfigFile: filepath.Join(dataDir, "config", "server.yml"),
		PIDFile:    pidPath,
	}
}

func TestRunStatusNotRunning(t *testing.T) {
	if pidfile.IsContainer() {
		t.Skip("container status queries the health endpoint, not PID files")
	}
	dir := t.TempDir()
	p := statusPaths(t, filepath.Join(dir, "does-not-exist.pid"))

	out, _, code := captureOutput(t, func() int { return runStatus("shortner", p) })
	if code != 1 {
		t.Errorf("code = %d, want 1", code)
	}
	if !strings.Contains(out, "shortner is not running") {
		t.Errorf("output = %q, want not-running message", out)
	}
}

func TestRunStatusRunning(t *testing.T) {
	if pidfile.IsContainer() {
		t.Skip("WritePIDFile is a no-op inside a container; can't seed a real PID file")
	}
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "shortner.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// runStatus uses pidfile.CheckPIDFile, which verifies the PID both
	// exists (true, it's our own test process) and matches the "shortner"
	// binary name (false, since this is the test binary). This exercises
	// the "not running" (stale-file) branch deterministically rather than
	// the "running" branch, which needs the real compiled binary name —
	// documented as a coverage gap in the final report.
	out, _, code := captureOutput(t, func() int { return runStatus("shortner", statusPaths(t, pidPath)) })
	if code != 1 {
		t.Errorf("code = %d, want 1 (PID belongs to test binary, not shortner)", code)
	}
	if !strings.Contains(out, "is not running") {
		t.Errorf("output = %q, want not-running message", out)
	}
}

func TestRunStatusPropagatesCheckError(t *testing.T) {
	if pidfile.IsContainer() {
		t.Skip("container status queries the health endpoint, not PID files")
	}
	// A directory where a plain file is expected forces os.ReadFile to
	// fail with something other than IsNotExist.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}
	pidPath := filepath.Join(blocker, "shortner.pid")

	_, stderr, code := captureOutput(t, func() int { return runStatus("shortner", statusPaths(t, pidPath)) })
	if code != 1 {
		t.Errorf("code = %d, want 1", code)
	}
	if stderr == "" {
		t.Error("stderr = empty, want propagated CheckPIDFile error")
	}
}

func TestRunContainerStatusUsesHealthEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy","mode":"production","uptime":"2d 5h 30m"}`))
	}))
	defer server.Close()

	p := statusPaths(t, "")
	out, stderr, code := captureOutput(t, func() int {
		return runContainerStatusAt("shortner", p, server.URL)
	})
	if code != 0 {
		t.Fatalf("code = %d, want 0; stderr = %q", code, stderr)
	}
	if !strings.Contains(out, "Healthy") || !strings.Contains(out, "Server Status: Running") || !strings.Contains(out, "Mode: production") || !strings.Contains(out, "Uptime: 2d 5h 30m") || !strings.Contains(out, "Port:") {
		t.Errorf("stdout = %q, want health, listener and runtime status", out)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
}

func TestRunContainerStatusReportsDegradedHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer server.Close()

	p := statusPaths(t, "")
	out, stderr, code := captureOutput(t, func() int {
		return runContainerStatusAt("shortner", p, server.URL)
	})
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(out, "Degraded") || !strings.Contains(stderr, "Degraded") {
		t.Errorf("stdout = %q, stderr = %q; want degraded status and reason", out, stderr)
	}
}

func TestRunContainerStatusAcceptsRestartRequired(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"restart_required"}`))
	}))
	defer server.Close()

	p := statusPaths(t, "")
	out, stderr, code := captureOutput(t, func() int {
		return runContainerStatusAt("shortner", p, server.URL)
	})
	if code != 0 {
		t.Fatalf("code = %d, want 0; stderr = %q", code, stderr)
	}
	if !strings.Contains(out, "Restart required") || stderr != "" {
		t.Errorf("stdout = %q, stderr = %q; want restart status without an error", out, stderr)
	}
}

func TestQueryHealthStatusChecksHTTPCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"maintenance"}`))
	}))
	defer server.Close()

	if status, err := queryHealthStatus(t.Context(), server.URL); status != "maintenance" || err == nil {
		t.Errorf("queryHealthStatus() = (%q, %v), want maintenance and an HTTP-code mismatch", status, err)
	}
}

func TestQueryHealthReturnsOverlayLifecycleStates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy","features":{"tor":{"state":"running"},"i2p":{"state":"building","provider":"i2pd"}}}`))
	}))
	defer server.Close()

	health, err := queryHealth(t.Context(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if health.Features.Tor.State != "running" || health.Features.I2P.State != "building" || health.Features.I2P.Provider != "i2pd" {
		t.Errorf("overlay lifecycle report = %+v, want Tor running and I2P building via i2pd", health.Features)
	}
}

func TestStatusHealthEndpointUsesListenerSettingsAndOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 127.0.0.1\n  port: 8443\n  baseurl: /shortner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := paths.Paths{ConfigFile: configPath}

	endpoint, err := statusHealthEndpoint(p, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "http://127.0.0.1:8443/shortner/server/healthz" {
		t.Errorf("endpoint = %q, want config listener target", endpoint)
	}

	endpoint, err = statusHealthEndpoint(p, "0.0.0.0", "9443")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "http://127.0.0.1:9443/shortner/server/healthz" {
		t.Errorf("override endpoint = %q, want loopback target", endpoint)
	}
}

func TestStatusHealthEndpointRejectsNonLocalAddress(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 192.0.2.1\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if endpoint, err := statusHealthEndpoint(paths.Paths{ConfigFile: configPath}, "", ""); err == nil {
		t.Errorf("statusHealthEndpoint() = %q, want non-local address error", endpoint)
	}
}

func TestStatusHealthEndpointUsesHTTPSForSingleTLSPort(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 127.0.0.1\n  port: 8443\nssl:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	endpoint, err := statusHealthEndpoint(paths.Paths{ConfigFile: configPath}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(endpoint, "https://127.0.0.1:8443/") {
		t.Errorf("endpoint = %q, want HTTPS listener target", endpoint)
	}
}

func TestPrintPendingUpdate(t *testing.T) {
	p := statusPaths(t, filepath.Join(t.TempDir(), "shortner.pid"))
	p.DB = t.TempDir()
	p.ConfigFile = filepath.Join(p.DB, "server.yml")
	dbPath := filepath.Join(p.DB, "server.db")
	if err := config.Save(p.ConfigFile, config.Default(dbPath)); err != nil {
		t.Fatalf("save config: %v", err)
	}
	store, err := db.Open(dbPath, db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close test database: %v", err)
	}

	// No database check is reported as unknown without making a network call.
	out, _, _ := captureOutput(t, func() int { printPendingUpdate(p); return 0 })
	if !strings.Contains(out, "Update check: unknown") {
		t.Errorf("output = %q, want the unknown update state", out)
	}

	// A successful current-version check is surfaced without a pending notice.
	if err := db.SaveUpdateCheckState(context.Background(), storeForStatusTest(t, dbPath), db.UpdateCheckState{
		Channel: "stable", CurrentVersion: version.String(), LatestVersion: version.String(), CheckedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("save current update state: %v", err)
	}
	out, _, _ = captureOutput(t, func() int { printPendingUpdate(p); return 0 })
	if strings.Contains(out, "Update available:") {
		t.Errorf("output = %q, current version must not be pending", out)
	}

	if err := db.SaveUpdateCheckState(context.Background(), storeForStatusTest(t, dbPath), db.UpdateCheckState{
		Channel: "beta", CurrentVersion: version.String(), LatestVersion: "v99.0.0", Available: true, CheckedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("save pending update state: %v", err)
	}
	out, _, _ = captureOutput(t, func() int { printPendingUpdate(p); return 0 })
	if !strings.Contains(out, "Update available: ") || !strings.Contains(out, "v99.0.0") {
		t.Errorf("output = %q, want the pending-update notice", out)
	}
	if !strings.Contains(out, "channel beta") {
		t.Errorf("output = %q, want the channel name", out)
	}
}

func storeForStatusTest(t *testing.T, dbPath string) *db.Store {
	t.Helper()
	store, err := db.Open(dbPath, db.DefaultPool(), nil)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	return store
}
