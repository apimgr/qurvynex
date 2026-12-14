package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/blocklist"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/health"
	_ "modernc.org/sqlite"
)

func testHealthDeps(t *testing.T, sqlDB *sql.DB) *healthDeps {
	t.Helper()
	return &healthDeps{
		cfg:       config.Default(filepath.Join(t.TempDir(), "server.db")),
		sqlDB:     sqlDB,
		dataDir:   t.TempDir(),
		startTime: time.Now().Add(-90 * time.Minute),
		stats:     NewStats(),
		scheduler: testSchedulerReporter(true),
		version:   "1.2.3",
		commit:    "abc123",
		buildDate: "2026-01-01",
	}
}

func TestGeoIPDatasetStatusUsesPerDatabase21DayTimestamp(t *testing.T) {
	dir := t.TempDir()
	name := "city_ipv4"
	filename := "dbip-city-ipv4.mmdb"
	if err := os.WriteFile(filepath.Join(dir, filename), []byte("valid database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := geoipDatasetStatus(dir, name); got != "degraded" {
		t.Fatalf("missing timestamp status = %q, want degraded", got)
	}
	marker := filepath.Join(dir, name+".last_updated")
	if err := os.WriteFile(marker, []byte(time.Now().UTC().Add(-22*24*time.Hour).Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := geoipDatasetStatus(dir, name); got != "degraded" {
		t.Fatalf("stale timestamp status = %q", got)
	}
	if err := os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := geoipDatasetStatus(dir, name); got != "ok" {
		t.Fatalf("fresh timestamp status = %q", got)
	}
}

func TestCriticalDatasetErrorIsUnhealthy(t *testing.T) {
	if !hasCriticalDatasetError([]DatasetCheck{{Key: "data_required", Status: "error", Critical: true}}) {
		t.Fatal("critical dataset error was not classified as unhealthy")
	}
	if hasCriticalDatasetError([]DatasetCheck{{Key: "geoip_country", Status: "error"}}) {
		t.Fatal("noncritical dataset error was classified as unhealthy")
	}
}

func TestGeoIPCityChecksAreIndependent(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"dbip-city-ipv4.mmdb", "dbip-city-ipv6.mmdb"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("valid database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "city_ipv4.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "city_ipv6.last_updated"), []byte(time.Now().UTC().Add(-22*24*time.Hour).Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := health.NewRegistry()
	registry.Register("geoip_city_ipv4", false, func() string { return geoipDatasetStatus(dir, "city_ipv4") })
	registry.Register("geoip_city_ipv6", false, func() string { return geoipDatasetStatus(dir, "city_ipv6") })
	registry.Register("cve_nvd", false, func() string { return "error" })
	h := &healthDeps{
		sqlDB:           openTestDB(t),
		dataDir:         t.TempDir(),
		startTime:       time.Now(),
		stats:           NewStats(),
		version:         "test",
		scheduler:       testSchedulerReporter(true),
		cacheStatus:     func(context.Context) string { return "ok" },
		datasetRegistry: registry,
	}
	response := h.buildHealthResponse(context.Background())
	if response.Features.GeoIP != "active" {
		t.Errorf("features.geoip = %q, want active", response.Features.GeoIP)
	}
	want := map[string]string{"geoip_city_ipv4": "ok", "geoip_city_ipv6": "degraded", "cve_nvd": "error"}
	for _, check := range response.Checks.Datasets {
		if expected, exists := want[check.Key]; exists {
			if check.Status != expected {
				t.Errorf("check %s = %q, want %q", check.Key, check.Status, expected)
			}
			delete(want, check.Key)
		}
	}
	for key := range want {
		t.Errorf("health response omitted check %s", key)
	}
	if response.Status != "degraded" {
		t.Errorf("overall status = %q, want degraded for noncritical dataset errors", response.Status)
	}
}

func TestHealthResponsesReadScheduledProbeAndDatasetSnapshots(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	cacheChecks := 0
	datasetChecks := 0
	h.cacheStatus = func(context.Context) string {
		cacheChecks++
		return "ok"
	}
	h.datasetRegistry = health.NewRegistry()
	h.datasetRegistry.Register("data_probe", false, func() string {
		datasetChecks++
		return "ok"
	})

	h.refreshHealthChecks(context.Background(), true)
	if cacheChecks != 1 || datasetChecks != 1 {
		t.Fatalf("initial refresh ran cache=%d dataset=%d checks, want 1 each", cacheChecks, datasetChecks)
	}
	h.buildHealthResponse(context.Background())
	h.buildHealthResponse(context.Background())
	if cacheChecks != 1 || datasetChecks != 1 {
		t.Fatalf("health requests reran probes: cache=%d dataset=%d checks", cacheChecks, datasetChecks)
	}
	h.refreshHealthChecks(context.Background(), false)
	if cacheChecks != 2 || datasetChecks != 1 {
		t.Fatalf("scheduled refresh counts = cache:%d dataset:%d, want 2 and 1", cacheChecks, datasetChecks)
	}
	h.refreshHealthChecks(context.Background(), true)
	if cacheChecks != 3 || datasetChecks != 2 {
		t.Fatalf("forced dataset refresh counts = cache:%d dataset:%d, want 3 and 2", cacheChecks, datasetChecks)
	}
}

func TestRefreshHealthDatasetsDoesNotProbeCoreWithCanceledContext(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	coreProbes := 0
	datasetProbes := 0
	h.cacheStatus = func(context.Context) string {
		coreProbes++
		return "ok"
	}
	h.datasetRegistry = health.NewRegistry()
	h.datasetRegistry.Register("data_probe", false, func() string {
		datasetProbes++
		return "ok"
	})
	s := &Server{healthDeps: h}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.RefreshHealthDatasets(ctx); err != nil {
		t.Fatalf("RefreshHealthDatasets() error = %v", err)
	}
	if coreProbes != 0 || datasetProbes != 1 {
		t.Fatalf("refresh ran core=%d dataset=%d probes, want core=0 dataset=1", coreProbes, datasetProbes)
	}
}

type testSchedulerReporter bool

func (r testSchedulerReporter) Healthy() bool { return bool(r) }

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("sql.DB.Close() error = %v", err)
		}
	})
	return db
}

func TestCheckDatabaseOK(t *testing.T) {
	db := openTestDB(t)
	if got := checkDatabase(context.Background(), db); got != "ok" {
		t.Errorf("checkDatabase() = %q, want ok", got)
	}
}

func TestCheckDatabaseNil(t *testing.T) {
	if got := checkDatabase(context.Background(), nil); got != "error" {
		t.Errorf("checkDatabase(nil) = %q, want error", got)
	}
}

func TestCheckDatabaseClosed(t *testing.T) {
	db := openTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("sql.DB.Close() error = %v", err)
	}
	if got := checkDatabase(context.Background(), db); got != "error" {
		t.Errorf("checkDatabase(closed) = %q, want error", got)
	}
}

func TestCheckDiskOK(t *testing.T) {
	if got := checkDisk(t.TempDir()); got != "ok" {
		t.Errorf("checkDisk() = %q, want ok", got)
	}
}

func TestCheckDiskMissingDir(t *testing.T) {
	if got := checkDisk("/nonexistent/does/not/exist"); got != "error" {
		t.Errorf("checkDisk(missing) = %q, want error", got)
	}
}

func TestCheckDiskEmptyPath(t *testing.T) {
	if got := checkDisk(""); got != "error" {
		t.Errorf("checkDisk(\"\") = %q, want error", got)
	}
}

func TestFormatUptime(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"},
		{45 * time.Second, "45s"},
		{90 * time.Minute, "1h 30m"},
		{25 * time.Hour, "1d 1h"},
		{48*time.Hour + 5*time.Minute, "2d 5m"},
	}
	for _, tt := range tests {
		if got := formatUptime(tt.d); got != tt.want {
			t.Errorf("formatUptime(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestBuildHealthResponseHealthy(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	resp := h.buildHealthResponse(context.Background())

	if resp.Status != "healthy" {
		t.Errorf("Status = %q, want healthy", resp.Status)
	}
	if resp.Version != "1.2.3" {
		t.Errorf("Version = %q, want 1.2.3", resp.Version)
	}
	if resp.Checks.Database != "ok" {
		t.Errorf("Checks.Database = %q, want ok", resp.Checks.Database)
	}
	if resp.Checks.Disk != "ok" {
		t.Errorf("Checks.Disk = %q, want ok", resp.Checks.Disk)
	}
	if resp.Project.Name != "Shortner" {
		t.Errorf("Project.Name = %q, want Shortner", resp.Project.Name)
	}
	if resp.DBType != "sqlite" || resp.DBLocality != "local" {
		t.Errorf("database identity = %q/%q, want sqlite/local", resp.DBType, resp.DBLocality)
	}
	if resp.Features.Cache.Fallback {
		t.Error("local cache unexpectedly reports fallback")
	}
}

func TestHealthRestartAndShutdownPrecedence(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	h.setRestartSettings([]string{"server.port"})
	response := h.buildHealthResponse(context.Background())
	if response.Status != "restart_required" || !response.PendingRestart || len(response.RestartReason) != 1 || response.RestartReason[0] != "server.port" {
		t.Fatalf("restart response = status %q, pending %t, reasons %v", response.Status, response.PendingRestart, response.RestartReason)
	}
	h.setShuttingDown()
	response = h.buildHealthResponse(context.Background())
	if response.Status != "shutting_down" {
		t.Fatalf("shutdown status = %q, want shutting_down", response.Status)
	}
}

func TestHealthCacheFallbackIsVisibleAndDegraded(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	h.cfg.Server.Cache.Type = "redis"
	h.cacheFallback = true
	h.refreshHealthChecks(context.Background(), true)
	response := h.buildHealthResponse(context.Background())
	if response.Status != "degraded" || response.Checks.Cache != "error" || !response.Features.Cache.Fallback {
		t.Fatalf("cache fallback response = status %q, check %q, fallback %t", response.Status, response.Checks.Cache, response.Features.Cache.Fallback)
	}
}

func TestHealthJSONUsesCanonicalTopLevelOrderAndAlwaysPresentFields(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	encoded, err := json.Marshal(h.buildHealthResponse(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	want := []string{`"project"`, `"status"`, `"version"`, `"go_version"`, `"build"`, `"uptime"`, `"mode"`, `"db_type"`, `"db_locality"`, `"timestamp"`, `"features"`, `"checks"`, `"stats"`}
	position := 0
	for _, key := range want {
		index := strings.Index(body[position:], key)
		if index < 0 {
			t.Fatalf("JSON field %s missing or out of order: %s", key, body)
		}
		position += index + len(key)
	}
	for _, key := range []string{`"features":{"tor"`, `"cache":{"fallback":false}`, `"checks":{"database"`, `"stats":{"requests_total"`} {
		if !strings.Contains(body, key) {
			t.Errorf("JSON response missing always-present field %s: %s", key, body)
		}
	}
}

func TestHealthIncludesOrderedBlocklistChecks(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	manager, err := blocklist.Open(t.TempDir(), config.DefaultSecurity().Blocklists)
	if err != nil {
		t.Fatal(err)
	}
	h.datasetRegistry = health.NewRegistry()
	manager.RegisterHealth(h.datasetRegistry)
	resp := h.buildHealthResponse(context.Background())
	if resp.Status != "degraded" {
		t.Fatalf("Status = %q, want degraded for a never-loaded feed", resp.Status)
	}
	if len(resp.Checks.Datasets) != 1 || resp.Checks.Datasets[0].Key != "blocklist_firehol_level1" || resp.Checks.Datasets[0].Status != "degraded" {
		t.Fatalf("dataset checks = %+v", resp.Checks.Datasets)
	}
	encoded, err := json.Marshal(resp.Checks)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.Contains(text, `"scheduler":"ok","blocklist_firehol_level1":"degraded"`) {
		t.Fatalf("checks JSON did not preserve dataset order: %s", text)
	}
}

func TestBuildHealthResponseUnhealthyOnDBFailure(t *testing.T) {
	db := openTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("sql.DB.Close() error = %v", err)
	}
	h := testHealthDeps(t, db)
	resp := h.buildHealthResponse(context.Background())

	if resp.Status != "unhealthy" {
		t.Errorf("Status = %q, want unhealthy", resp.Status)
	}
}

type testI2PReporter struct {
	enabled  bool
	provider string
	err      string
}

func (r testI2PReporter) Enabled() bool        { return r.enabled }
func (testI2PReporter) Starting() bool         { return false }
func (testI2PReporter) Running() bool          { return false }
func (testI2PReporter) Healthy() bool          { return false }
func (testI2PReporter) EepsiteAddress() string { return "" }
func (r testI2PReporter) ProviderName() string { return r.provider }
func (r testI2PReporter) State() string {
	if r.provider == "none" && r.err != "" {
		return "no_provider"
	}
	if r.enabled {
		return "starting"
	}
	return "disabled"
}
func (r testI2PReporter) Err() string { return r.err }

func TestI2PNoProviderReportsDisabled(t *testing.T) {
	h := &healthDeps{i2p: testI2PReporter{enabled: true, provider: "none", err: "no provider available"}}
	info, check := h.i2pInfo()
	if info.Enabled || info.Running || info.State != "no_provider" || info.Status != "disabled" || info.Provider != "none" {
		t.Errorf("i2pInfo() = %#v, want disabled no-provider state", info)
	}
	if check != "" {
		t.Errorf("i2pInfo() check = %q, want omitted", check)
	}
}

func TestOverlayHealthHostnamesRequireExposureOptIn(t *testing.T) {
	h := &healthDeps{
		tor: &fakeTorReporter{enabled: true, running: true, healthy: true, address: "example.onion"},
		i2p: &fakeI2PReporter{enabled: true, running: true, healthy: true, provider: "i2pd", address: "example.b32.i2p"},
	}
	torInfo, _ := h.torInfo()
	i2pInfo, _ := h.i2pInfo()
	if torInfo.Hostname != "" || i2pInfo.Hostname != "" {
		t.Fatalf("unexposed overlay addresses leaked: tor=%q i2p=%q", torInfo.Hostname, i2pInfo.Hostname)
	}
	h.torExpose, h.i2pExpose = true, true
	torInfo, _ = h.torInfo()
	i2pInfo, _ = h.i2pInfo()
	if torInfo.Hostname != "example.onion" || i2pInfo.Hostname != "example.b32.i2p" {
		t.Fatalf("exposed overlay hostnames = tor %q, i2p %q", torInfo.Hostname, i2pInfo.Hostname)
	}
}

func TestI2PStartupReportsStartingBeforeProviderPublication(t *testing.T) {
	h := &healthDeps{i2p: testI2PReporter{enabled: true, provider: "none"}}
	info, check := h.i2pInfo()
	if !info.Enabled || info.Running || info.Status != "starting" || info.Provider != "none" {
		t.Errorf("i2pInfo() = %#v, want enabled starting state before provider publication", info)
	}
	if check != "ok" {
		t.Errorf("i2pInfo() check = %q, want ok", check)
	}
}

func TestSchedulerHealthCheck(t *testing.T) {
	for _, test := range []struct {
		name      string
		reporter  SchedulerReporter
		wantCheck string
	}{
		{name: "running", reporter: testSchedulerReporter(true), wantCheck: "ok"},
		{name: "stopped", reporter: testSchedulerReporter(false), wantCheck: "error"},
		{name: "missing", reporter: nil, wantCheck: "error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := &healthDeps{scheduler: test.reporter}
			if got := h.schedulerHealth(); got != test.wantCheck {
				t.Errorf("schedulerHealth() = %q, want %q", got, test.wantCheck)
			}
		})
	}
}

func TestHealthHandlerJSON(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()

	h.healthHandler()(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var resp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if resp.Status != "healthy" {
		t.Errorf("Status = %q, want healthy", resp.Status)
	}
}

func TestHealthHandlerText(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()

	h.healthHandler()(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/plain; charset=utf-8", ct)
	}
	if !strings.Contains(rec.Body.String(), "status: healthy") {
		t.Errorf("body = %q, want to contain \"status: healthy\"", rec.Body.String())
	}
}

func TestDegradedReasonsAppearInEveryHealthFormat(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	h.degradedReasons = []string{"server_token_invalid", "secrets_unreadable", "config_conflict"}

	response := h.buildHealthResponse(context.Background())
	if response.Status != "degraded" || strings.Join(response.DegradedReasons, ",") != "server_token_invalid,secrets_unreadable,config_conflict" {
		t.Fatalf("health status/reasons = %q/%v", response.Status, response.DegradedReasons)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if got, ok := decoded["degraded_reasons"].([]any); !ok || len(got) != 3 {
		t.Fatalf("JSON degraded_reasons = %#v", decoded["degraded_reasons"])
	}
	for name, body := range map[string]string{
		"plain text": formatHealthText(response),
		"HTML text":  formatHealthFrontendText(response),
	} {
		if !strings.Contains(body, "server_token_invalid") && name == "plain text" {
			t.Errorf("%s missing machine reason", name)
		}
		if !strings.Contains(body, "Operator token is invalid") && name == "HTML text" {
			t.Errorf("%s missing human reason", name)
		}
		if !strings.Contains(body, "Secrets file is unreadable") && name == "HTML text" {
			t.Errorf("%s missing secrets reason", name)
		}
		if !strings.Contains(body, "Legacy configuration aliases conflict") && name == "HTML text" {
			t.Errorf("%s missing configuration conflict reason", name)
		}
	}
}

// TestFormatHealthTextCanonicalOrder locks the flattened text output to the
// canonical field order of AI.md PART 13 "Plain Text (Accept: text/plain)".
func TestFormatHealthTextCanonicalOrder(t *testing.T) {
	h := testHealthDeps(t, openTestDB(t))
	body := formatHealthText(h.buildHealthResponse(context.Background()))

	want := []string{
		"project.name: ",
		"project.tagline: ",
		"project.description: ",
		"status: ",
		"version: ",
		"go_version: ",
		"build.commit: ",
		"build.date: ",
		"uptime: ",
		"mode: ",
		"db_type: ",
		"db_locality: ",
		"timestamp: ",
		"features.tor: ",
		"features.i2p: ",
		"features.geoip: ",
		"features.cache.fallback: ",
		"checks.database: ",
		"checks.cache: ",
		"checks.disk: ",
		"checks.scheduler: ",
		"stats.requests_total: ",
		"stats.requests_24h: ",
		"stats.active_connections: ",
	}

	pos := 0
	for _, key := range want {
		idx := strings.Index(body[pos:], key)
		if idx < 0 {
			t.Fatalf("body missing %q or out of order:\n%s", key, body)
		}
		pos += idx + len(key)
	}
	if !strings.Contains(body, "features.geoip: active\n") {
		t.Errorf("plain-text GeoIP feature = %q, want active", body)
	}
}

func TestHealthHandlerUnhealthyReturns503(t *testing.T) {
	db := openTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("sql.DB.Close() error = %v", err)
	}
	h := testHealthDeps(t, db)
	req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()

	h.healthHandler()(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}
