// The PART 13 health endpoints: /server/healthz, /api/{api_version}/
// server/healthz, /api/healthz, and the optional /healthz root alias. See
// AI.md PART 13 "Health Checks" -> "Field Order & Structure".
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/health"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/shirou/gopsutil/v3/disk"
)

// HealthResponse is the canonical /server/healthz shape, per AI.md PART 13
// "Field Order & Structure" -> "Backend Structure (Go)". Field order and
// JSON tags match the spec exactly.
type HealthResponse struct {
	Project ProjectInfo `json:"project"`

	Status          string           `json:"status"`
	PendingRestart  bool             `json:"pending_restart,omitempty"`
	RestartReason   []string         `json:"restart_reason,omitempty"`
	DegradedReasons []string         `json:"degraded_reasons,omitempty"`
	Maintenance     *MaintenanceInfo `json:"maintenance,omitempty"`

	Version   string    `json:"version"`
	GoVersion string    `json:"go_version"`
	Build     BuildInfo `json:"build"`

	Uptime     string    `json:"uptime"`
	Mode       string    `json:"mode"`
	DBType     string    `json:"db_type"`
	DBLocality string    `json:"db_locality"`
	Timestamp  time.Time `json:"timestamp"`

	Features FeaturesInfo `json:"features"`
	Checks   ChecksInfo   `json:"checks"`
	Stats    StatsInfo    `json:"stats"`
}

// MaintenanceInfo reports recoverable database outage state without exposing
// connection strings, credentials, or filesystem paths.
type MaintenanceInfo struct {
	Reason      string          `json:"reason"`
	Message     string          `json:"message"`
	Since       string          `json:"since"`
	SelfHealing SelfHealingInfo `json:"self_healing"`
}

// SelfHealingInfo describes the built-in database reconnect loop.
type SelfHealingInfo struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    uint64     `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

// ProjectInfo identifies the running application, per AI.md PART 13. These
// canonical project values are sourced from IDEA.md.
type ProjectInfo struct {
	Name                string `json:"name"`
	Tagline             string `json:"tagline"`
	Description         string `json:"description"`
	ResourceLabelPlural string `json:"-"`
}

// BuildInfo carries build-time version metadata, per AI.md PART 13.
type BuildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

// FeaturesInfo lists PUBLIC non-negotiable features, per AI.md PART 13.
type FeaturesInfo struct {
	Tor      TorInfo              `json:"tor"`
	I2P      I2PInfo              `json:"i2p"`
	GeoIP    string               `json:"geoip"`
	Cache    CacheInfo            `json:"cache"`
	Database *DatabaseFeatureInfo `json:"database,omitempty"`
}

// CacheInfo exposes only whether the external cache fallback is active.
type CacheInfo struct {
	Fallback bool `json:"fallback"`
}

type DatabaseFeatureInfo struct {
	Fallback bool `json:"fallback"`
}

// TorInfo describes the Tor hidden service, per AI.md PART 13 and
// PART 31.1. Every field is Tier 2 public-safe: the onion address is
// published to the world by design, so exposing it here leaks nothing.
type TorInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

// I2PInfo describes the I2P eepsite, per AI.md PART 13 and PART 31.2.
// I2P defaults off on bare hosts and on in containers; when disabled,
// fields stay zero-valued and provider reads "none".
type I2PInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

// ChecksInfo reports public-safe component health. Dataset checks follow
// core and overlay checks in registration order, per AI.md PART 13.
type ChecksInfo struct {
	Database  string         `json:"database"`
	Cache     string         `json:"cache"`
	Disk      string         `json:"disk"`
	Scheduler string         `json:"scheduler"`
	Tor       string         `json:"tor,omitempty"`
	I2P       string         `json:"i2p,omitempty"`
	Datasets  []DatasetCheck `json:"-"`
}

// DatasetCheck is one dynamically registered dataset health result.
type DatasetCheck struct {
	Key      string
	Status   string
	Critical bool
}

// MarshalJSON preserves core/overlay/dataset order required by PART 13.
func (c ChecksInfo) MarshalJSON() ([]byte, error) {
	fields := []struct{ key, value string }{{"database", c.Database}, {"cache", c.Cache}, {"disk", c.Disk}, {"scheduler", c.Scheduler}}
	if c.Tor != "" {
		fields = append(fields, struct{ key, value string }{"tor", c.Tor})
	}
	if c.I2P != "" {
		fields = append(fields, struct{ key, value string }{"i2p", c.I2P})
	}
	for _, dataset := range c.Datasets {
		fields = append(fields, struct{ key, value string }{dataset.Key, dataset.Status})
	}
	encoded := make([]byte, 0, 128)
	encoded = append(encoded, '{')
	for i, field := range fields {
		if i > 0 {
			encoded = append(encoded, ',')
		}
		key, err := json.Marshal(field.key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(field.value)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, key...)
		encoded = append(encoded, ':')
		encoded = append(encoded, value...)
	}
	encoded = append(encoded, '}')
	return encoded, nil
}

// StatsInfo carries public-safe aggregate request statistics, per AI.md
// PART 13.
type StatsInfo struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}

// projectInfo is static until AI.md PART 16 branding config exists, per
// IDEA.md "Project variables" (app_name) and "Project description".
var projectInfo = ProjectInfo{
	Name:                "Qurvynex",
	Tagline:             "Self-hosted URL shortening",
	Description:         "A self-hosted URL shortening service with an API and web interface.",
	ResourceLabelPlural: "items",
}

// TorReporter is the slice of *tor.Manager the health endpoint needs. It is
// an interface so server never imports the overlay packages and so the
// endpoint can be tested without a live Tor daemon.
type TorReporter interface {
	Enabled() bool
	Running() bool
	Starting() bool
	Healthy() bool
	State() string
	OnionAddress() string
	// Err returns the most recent start/restart failure's message, or "".
	Err() string
}

// I2PReporter is the slice of *i2p.Manager the health endpoint needs.
// ProviderName is the resolved provider ("i2pd", "sam", or "none").
type I2PReporter interface {
	Enabled() bool
	Starting() bool
	Running() bool
	Healthy() bool
	EepsiteAddress() string
	ProviderName() string
	State() string
	// Err returns the most recent start/restart failure's message, or "".
	Err() string
}

// SchedulerReporter reports whether the built-in scheduler is active.
type SchedulerReporter interface {
	Healthy() bool
}

// healthDeps bundles what the health handler needs to build a
// HealthResponse.
type healthDeps struct {
	cfg             *config.Config
	cacheFallback   bool
	sqlDB           db.Handle
	store           *db.Store
	cacheStatus     func(context.Context) string
	dataDir         string
	startTime       time.Time
	stats           *Stats
	version         string
	commit          string
	buildDate       string
	datasetRegistry *health.Registry
	// tor and i2p are nil when that overlay network is not configured at
	// all, which reads as disabled everywhere in the response.
	tor              TorReporter
	i2p              I2PReporter
	scheduler        SchedulerReporter
	branding         *brandingStateStore
	degradedReasons  []string
	torExpose        bool
	i2pExpose        bool
	healthMu         sync.RWMutex
	healthCore       healthCoreChecks
	healthDatasets   []DatasetCheck
	healthCoreAt     time.Time
	healthDatasetsAt time.Time
	pendingRestart   []string
	shuttingDown     bool
}

type healthCoreChecks struct {
	database  string
	cache     string
	disk      string
	scheduler string
}

const healthDatasetRefreshInterval = time.Minute

func (h *healthDeps) refreshHealthChecks(ctx context.Context, forceDatasets bool) {
	core := healthCoreChecks{
		database:  checkDatabase(ctx, h.sqlDB),
		cache:     h.cacheHealth(ctx),
		disk:      checkDisk(h.dataDir),
		scheduler: h.schedulerHealth(),
	}
	h.healthMu.Lock()
	h.healthCore = core
	h.healthCoreAt = time.Now()
	if forceDatasets || h.healthDatasetsAt.IsZero() || time.Since(h.healthDatasetsAt) >= healthDatasetRefreshInterval {
		h.healthDatasets = h.readDatasetChecks()
		h.healthDatasetsAt = time.Now()
	}
	h.healthMu.Unlock()
}

func (h *healthDeps) refreshDatasetChecks() {
	checks := h.readDatasetChecks()
	h.healthMu.Lock()
	h.healthDatasets = checks
	h.healthDatasetsAt = time.Now()
	h.healthMu.Unlock()
}

func (h *healthDeps) cachedHealthChecks(ctx context.Context) (healthCoreChecks, []DatasetCheck) {
	h.healthMu.RLock()
	ready := !h.healthCoreAt.IsZero() && !h.healthDatasetsAt.IsZero()
	h.healthMu.RUnlock()
	if !ready {
		h.refreshHealthChecks(ctx, true)
	}
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return h.healthCore, append([]DatasetCheck(nil), h.healthDatasets...)
}

func (h *healthDeps) readDatasetChecks() []DatasetCheck {
	registered := h.datasetRegistry.Checks()
	checks := make([]DatasetCheck, 0, len(registered))
	for _, check := range registered {
		checks = append(checks, DatasetCheck{Key: check.Key, Status: check.Status(), Critical: check.Critical})
	}
	return checks
}

func (h *healthDeps) setRestartSettings(settings []string) {
	h.healthMu.Lock()
	h.pendingRestart = append([]string(nil), settings...)
	h.healthMu.Unlock()
}

func (h *healthDeps) restartSettings() []string {
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return append([]string(nil), h.pendingRestart...)
}

func (h *healthDeps) setShuttingDown() {
	h.healthMu.Lock()
	h.shuttingDown = true
	h.healthMu.Unlock()
}

func (h *healthDeps) isShuttingDown() bool {
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return h.shuttingDown
}

func (h *healthDeps) cacheHealth(ctx context.Context) string {
	if h.cacheFallback {
		return "error"
	}
	if h.cacheStatus == nil {
		return "ok"
	}
	return healthCheckStatus(h.cacheStatus(ctx))
}

func healthDatabaseIdentity(cfg *config.Config) (string, string) {
	driver := "sqlite"
	if cfg != nil && strings.TrimSpace(cfg.Server.Database.Driver) != "" {
		driver = cfg.Server.Database.NormalizedDriver()
	} else if cfg != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Server.Database.URL)), "libsql://") {
		driver = "libsql"
	}
	if driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
		return "sqlite", "local"
	}
	return driver, "remote"
}

func (h *healthDeps) schedulerHealth() string {
	if h.scheduler == nil || !h.scheduler.Healthy() {
		return "error"
	}
	return "ok"
}

// torInfo renders features.tor from the live manager. AI.md PART 13's
// `features.tor.status` vocabulary is "disabled", "starting",
// "healthy" or "unavailable"; a disabled/absent manager omits checks.tor
// entirely rather than reporting an error.
func (h *healthDeps) torInfo() (TorInfo, string) {
	if h.tor == nil || !h.tor.Enabled() {
		return TorInfo{State: "no_provider", Status: "disabled"}, ""
	}
	info := TorInfo{Enabled: true, Running: h.tor.Running(), State: h.tor.State()}
	if info.State == "no_provider" {
		return TorInfo{State: "no_provider", Status: "disabled"}, ""
	}
	if info.State == "" {
		info.State = "starting"
	}
	if info.Running && h.tor.Healthy() {
		if h.torExpose {
			info.Hostname = h.tor.OnionAddress()
		}
		info.State, info.Status = "running", "healthy"
		return info, "ok"
	}
	if info.State == "starting" {
		info.Status = "starting"
		return info, "ok"
	}
	info.State = "error"
	info.Status = "unavailable"
	return info, "degraded"
}

// i2pInfo renders features.i2p from the live manager. A nil or disabled
// manager reports provider "none" and checks.i2p is omitted. AI.md PART
// 13's fixed vocabulary never exposes error text.
func (h *healthDeps) i2pInfo() (I2PInfo, string) {
	if h.i2p == nil || !h.i2p.Enabled() {
		state := "disabled"
		if h.i2p != nil && h.i2p.State() == "no_provider" {
			state = "no_provider"
		}
		return I2PInfo{State: state, Status: "disabled", Provider: "none"}, ""
	}
	if h.i2p.State() == "no_provider" {
		return I2PInfo{State: "no_provider", Status: "disabled", Provider: "none"}, ""
	}
	provider := h.i2p.ProviderName()
	info := I2PInfo{
		Enabled:  true,
		Running:  h.i2p.Running(),
		State:    h.i2p.State(),
		Hostname: "",
		Provider: provider,
	}
	if info.State == "" {
		info.State = "starting"
	}
	if h.i2pExpose {
		info.Hostname = h.i2p.EepsiteAddress()
	}
	if info.Running && h.i2p.Healthy() {
		info.State, info.Status = "running", "healthy"
		return info, "ok"
	}
	if info.State == "starting" || info.State == "building" {
		info.Status = "starting"
		return info, "ok"
	}
	info.State, info.Status = "error", "unavailable"
	return info, "degraded"
}

// buildHealthResponse assembles the canonical health response.
// checks.tor/checks.i2p are present only while that overlay network is
// active (AI.md PART 31); checks.scheduler reflects the always-running
// scheduler loop (PART 18).
//
// An unhealthy overlay never makes the whole service unhealthy: the
// clearnet site is fully functional without it, and the manager restarts
// the provider on its own within 30 seconds.
func (h *healthDeps) buildHealthResponse(ctx context.Context) HealthResponse {
	coreChecks, datasetChecks := h.cachedHealthChecks(ctx)
	dbStatus := coreChecks.database
	diskStatus := coreChecks.disk
	torInfo, torCheck := h.torInfo()
	i2pInfo, i2pCheck := h.i2pInfo()

	status := "healthy"
	var maintenance *MaintenanceInfo
	if h.store.MirrorFallback() {
		dbStatus = "degraded"
	}
	if db.SchemaMigrationDegraded() {
		status = "maintenance"
		maintenance = &MaintenanceInfo{
			Reason:  "database_schema_migration",
			Message: "A database schema migration could not be completed; operator action is required.",
			Since:   time.Now().UTC().Format(time.RFC3339),
		}
	}
	if recovery := h.store.RecoveryStatus(); recovery.Offline {
		if recovery.CacheUsable {
			status = "degraded"
		} else {
			status = "maintenance"
		}
		if !recovery.CacheUsable {
			since := recovery.Since
			if since.IsZero() {
				since = time.Now().UTC()
			}
			var lastAttempt, nextAttempt *time.Time
			if recovery.Attempts == 0 && !recovery.Since.IsZero() {
				next := recovery.Since.Add(recovery.RetryInterval)
				nextAttempt = &next
			} else if !recovery.LastAttempt.IsZero() {
				last := recovery.LastAttempt
				next := last.Add(recovery.RetryInterval)
				lastAttempt, nextAttempt = &last, &next
			}
			maintenance = &MaintenanceInfo{
				Reason:  "database_connection",
				Message: "Database connection is unavailable; the server is retrying.",
				Since:   since.Format(time.RFC3339),
				SelfHealing: SelfHealingInfo{
					Enabled: recovery.Enabled, Exhausted: recovery.Exhausted, Attempts: recovery.Attempts,
					LastAttempt: lastAttempt, NextAttempt: nextAttempt,
				},
			}
			if recovery.Exhausted {
				maintenance.SelfHealing.NextAttempt = nil
			}
		}
	}
	if (dbStatus != "ok" && dbStatus != "degraded") || diskStatus != "ok" {
		if status != "maintenance" {
			status = "unhealthy"
		}
	} else if status != "maintenance" && (torCheck == "degraded" || i2pCheck == "degraded" || coreChecks.scheduler != "ok" || coreChecks.cache != "ok" || hasDegradedDataset(datasetChecks) || config.DNSMigrationDegraded()) {
		status = "degraded"
	}
	if hasCriticalDatasetError(datasetChecks) && status != "maintenance" {
		status = "unhealthy"
	}
	degradedReasons := h.degradedReasonSnapshot()
	if len(degradedReasons) > 0 && status == "healthy" {
		status = "degraded"
	}
	restartReasons := h.restartSettings()
	if status == "healthy" && len(restartReasons) > 0 {
		status = "restart_required"
	}
	if status != "degraded" {
		degradedReasons = nil
	}
	if h.isShuttingDown() {
		status = "shutting_down"
	}

	total, last24h, active := h.stats.Snapshot()

	project := projectInfo
	if branding := h.branding.load(nil); branding != nil {
		if branding.Branding.Title != "" {
			project.Name = branding.Branding.Title
		}
		if branding.Branding.Tagline != "" {
			project.Tagline = branding.Branding.Tagline
		}
		if branding.Branding.Description != "" {
			project.Description = branding.Branding.Description
		}
	}
	features := FeaturesInfo{Tor: torInfo, I2P: i2pInfo, GeoIP: "active"}
	if h.cfg != nil && (strings.EqualFold(h.cfg.Server.Cache.Type, "valkey") || strings.EqualFold(h.cfg.Server.Cache.Type, "redis")) {
		features.Cache.Fallback = h.cacheFallback || coreChecks.cache != "ok"
	}
	if h.store.HasLocalMirror() {
		features.Database = &DatabaseFeatureInfo{Fallback: h.store.MirrorFallback()}
	}
	dbType, dbLocality := healthDatabaseIdentity(h.cfg)
	return HealthResponse{
		Project:         project,
		Status:          status,
		PendingRestart:  len(restartReasons) > 0,
		RestartReason:   restartReasons,
		DegradedReasons: degradedReasons,
		Version:         h.version,
		GoVersion:       runtime.Version(),
		Build: BuildInfo{
			Commit: h.commit,
			Date:   h.buildDate,
		},
		Uptime:     formatUptime(time.Since(h.startTime)),
		Mode:       mode.GetAppModeString(),
		DBType:     dbType,
		DBLocality: dbLocality,
		Timestamp:  time.Now().UTC().Truncate(time.Second),
		Features:   features,
		Checks: ChecksInfo{
			Database:  dbStatus,
			Cache:     coreChecks.cache,
			Disk:      diskStatus,
			Scheduler: coreChecks.scheduler,
			Tor:       torCheck,
			I2P:       i2pCheck,
			Datasets:  datasetChecks,
		},
		Stats: StatsInfo{
			RequestsTotal: total,
			Requests24h:   last24h,
			ActiveConns:   active,
		},
		Maintenance: maintenance,
	}
}

func (h *healthDeps) degradedReasonSnapshot() []string {
	h.healthMu.RLock()
	defer h.healthMu.RUnlock()
	return append([]string(nil), h.degradedReasons...)
}

func (h *healthDeps) setDegradedReason(reason string, enabled bool) {
	h.healthMu.Lock()
	defer h.healthMu.Unlock()
	filtered := h.degradedReasons[:0]
	for _, existing := range h.degradedReasons {
		if existing != reason {
			filtered = append(filtered, existing)
		}
	}
	h.degradedReasons = filtered
	if enabled {
		h.degradedReasons = append(h.degradedReasons, reason)
		sort.Slice(h.degradedReasons, func(i, j int) bool {
			return degradedReasonOrder(h.degradedReasons[i]) < degradedReasonOrder(h.degradedReasons[j])
		})
	}
}

func degradedReasonOrder(reason string) int {
	switch reason {
	case "server_token_invalid":
		return 0
	case "secrets_unreadable":
		return 1
	default:
		return 2
	}
}

func geoipDatasetStatus(dir, name string) string {
	files := map[string]string{
		"asn":       "origin-asn.mmdb",
		"country":   "user-country.mmdb",
		"city_ipv4": "dbip-city-ipv4.mmdb",
		"city_ipv6": "dbip-city-ipv6.mmdb",
	}
	filename, ok := files[name]
	if !ok {
		return "error"
	}
	if _, err := os.Stat(filepath.Join(dir, ".update_failed_"+filename)); err == nil || !errors.Is(err, os.ErrNotExist) {
		return "degraded"
	}
	info, err := os.Stat(filepath.Join(dir, filename))
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "degraded"
	}
	data, err := os.ReadFile(filepath.Join(dir, name+".last_updated"))
	updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if errors.Is(err, os.ErrNotExist) {
		return "degraded"
	}
	if err != nil || parseErr != nil || updated.After(time.Now().Add(time.Minute)) {
		return "degraded"
	}
	if time.Since(updated) > 21*24*time.Hour {
		return "degraded"
	}
	return "ok"
}

func hasDegradedDataset(checks []DatasetCheck) bool {
	for _, check := range checks {
		if check.Status != "ok" {
			return true
		}
	}
	return false
}

func hasCriticalDatasetError(checks []DatasetCheck) bool {
	for _, check := range checks {
		if check.Critical && check.Status == "error" {
			return true
		}
	}
	return false
}

func healthCheckStatus(status string) string {
	if status == "error" {
		return "degraded"
	}
	if status == "degraded" {
		return "degraded"
	}
	return "ok"
}

// checkDatabase pings sqlDB with a short timeout, per AI.md PART 13
// "checks.database".
func checkDatabase(ctx context.Context, sqlDB db.Handle) string {
	if sqlDB == nil {
		return "error"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if probe, ok := sqlDB.(interface{ Probe(context.Context) error }); ok {
		if err := probe.Probe(ctx); err != nil {
			return "error"
		}
		return "ok"
	}
	var result int
	if err := sqlDB.QueryRowContext(ctx, `SELECT 1`).Scan(&result); err != nil || result != 1 {
		return "error"
	}
	return "ok"
}

// checkDisk verifies dataDir is writable by creating and removing a temp
// file, per AI.md PART 13 "checks.disk".
func checkDisk(dataDir string) string {
	if dataDir == "" {
		return "error"
	}
	f, err := os.CreateTemp(dataDir, ".healthz-check-*")
	if err != nil {
		return "error"
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	usage, err := disk.Usage(dataDir)
	if err != nil || usage.Free < 64<<20 {
		return "error"
	}
	return "ok"
}

// formatUptime renders d as "{days}d {hours}h {minutes}m", per AI.md
// PART 13 "uptime": "human readable '2d 5h 30m'".
func formatUptime(d time.Duration) string {
	if d < time.Minute {
		seconds := int(d / time.Second)
		return fmt.Sprintf("%ds", seconds)
	}
	d = d.Truncate(time.Minute)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	minutes := d / time.Minute
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	return strings.Join(parts, " ")
}

// healthHandler serves the machine-readable health response with JSON
// default and text for .txt, Accept:text/plain, or non-interactive clients.
// Browser requests are rendered by the frontend health page.
func (h *healthDeps) healthHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := h.buildHealthResponse(r.Context())

		status := http.StatusOK
		if resp.Status == "unhealthy" || resp.Status == "maintenance" || resp.Status == "shutting_down" {
			status = http.StatusServiceUnavailable
		}

		if wantsText(r) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(status)
			body := formatHealthText(resp)
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				body = formatHealthFrontendText(resp, r)
			}
			_, _ = w.Write([]byte(body))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		apperr.WriteJSON(w, resp)
	}
}

// formatHealthText renders resp as flattened "key: value" lines in the
// canonical field order of AI.md PART 13 "Plain Text (Accept: text/plain)".
func formatHealthText(resp HealthResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "project.name: %s\n", resp.Project.Name)
	fmt.Fprintf(&b, "project.tagline: %s\n", resp.Project.Tagline)
	fmt.Fprintf(&b, "project.description: %s\n", resp.Project.Description)
	fmt.Fprintf(&b, "status: %s\n", resp.Status)
	if resp.Status == "degraded" && len(resp.DegradedReasons) > 0 {
		fmt.Fprintf(&b, "degraded_reasons: %s\n", strings.Join(resp.DegradedReasons, ", "))
	}
	if resp.PendingRestart {
		fmt.Fprintf(&b, "pending_restart: %s\n", strconv.FormatBool(resp.PendingRestart))
		fmt.Fprintf(&b, "restart_reason: %s\n", strings.Join(resp.RestartReason, ", "))
	}
	if resp.Maintenance != nil {
		fmt.Fprintf(&b, "maintenance.reason: %s\n", resp.Maintenance.Reason)
		fmt.Fprintf(&b, "maintenance.message: %s\n", resp.Maintenance.Message)
		fmt.Fprintf(&b, "maintenance.since: %s\n", resp.Maintenance.Since)
		fmt.Fprintf(&b, "maintenance.self_healing.enabled: %s\n", strconv.FormatBool(resp.Maintenance.SelfHealing.Enabled))
		fmt.Fprintf(&b, "maintenance.self_healing.exhausted: %s\n", strconv.FormatBool(resp.Maintenance.SelfHealing.Exhausted))
		fmt.Fprintf(&b, "maintenance.self_healing.attempts: %d\n", resp.Maintenance.SelfHealing.Attempts)
		if resp.Maintenance.SelfHealing.LastAttempt != nil {
			fmt.Fprintf(&b, "maintenance.self_healing.last_attempt: %s\n", resp.Maintenance.SelfHealing.LastAttempt.Format(time.RFC3339))
		}
		if resp.Maintenance.SelfHealing.NextAttempt != nil {
			fmt.Fprintf(&b, "maintenance.self_healing.next_attempt: %s\n", resp.Maintenance.SelfHealing.NextAttempt.Format(time.RFC3339))
		}
	}
	fmt.Fprintf(&b, "version: %s\n", resp.Version)
	fmt.Fprintf(&b, "go_version: %s\n", resp.GoVersion)
	fmt.Fprintf(&b, "build.commit: %s\n", resp.Build.Commit)
	fmt.Fprintf(&b, "build.date: %s\n", resp.Build.Date)
	fmt.Fprintf(&b, "uptime: %s\n", resp.Uptime)
	fmt.Fprintf(&b, "mode: %s\n", resp.Mode)
	fmt.Fprintf(&b, "db_type: %s\n", resp.DBType)
	fmt.Fprintf(&b, "db_locality: %s\n", resp.DBLocality)
	fmt.Fprintf(&b, "timestamp: %s\n", resp.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(&b, "features.tor: %s", resp.Features.Tor.Status)
	if resp.Features.Tor.Hostname != "" {
		fmt.Fprintf(&b, " %s", resp.Features.Tor.Hostname)
	}
	fmt.Fprintf(&b, " state=%s", resp.Features.Tor.State)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "features.i2p: %s", resp.Features.I2P.Status)
	if resp.Features.I2P.Hostname != "" {
		fmt.Fprintf(&b, " %s", resp.Features.I2P.Hostname)
	} else if resp.Features.I2P.Provider != "" {
		fmt.Fprintf(&b, " provider=%s", resp.Features.I2P.Provider)
	}
	fmt.Fprintf(&b, " state=%s", resp.Features.I2P.State)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "features.geoip: %s\n", resp.Features.GeoIP)
	fmt.Fprintf(&b, "features.cache.fallback: %t\n", resp.Features.Cache.Fallback)
	if resp.Features.Database != nil {
		fmt.Fprintf(&b, "features.database.fallback: %t\n", resp.Features.Database.Fallback)
	}
	fmt.Fprintf(&b, "checks.database: %s\n", resp.Checks.Database)
	fmt.Fprintf(&b, "checks.cache: %s\n", resp.Checks.Cache)
	fmt.Fprintf(&b, "checks.disk: %s\n", resp.Checks.Disk)
	fmt.Fprintf(&b, "checks.scheduler: %s\n", resp.Checks.Scheduler)
	if resp.Checks.Tor != "" {
		fmt.Fprintf(&b, "checks.tor: %s\n", resp.Checks.Tor)
	}
	if resp.Checks.I2P != "" {
		fmt.Fprintf(&b, "checks.i2p: %s\n", resp.Checks.I2P)
	}
	for _, dataset := range resp.Checks.Datasets {
		fmt.Fprintf(&b, "checks.%s: %s\n", dataset.Key, dataset.Status)
	}
	fmt.Fprintf(&b, "stats.requests_total: %d\n", resp.Stats.RequestsTotal)
	fmt.Fprintf(&b, "stats.requests_24h: %d\n", resp.Stats.Requests24h)
	fmt.Fprintf(&b, "stats.active_connections: %d\n", resp.Stats.ActiveConns)
	return b.String()
}

func formatHealthFrontendText(resp HealthResponse, requests ...*http.Request) string {
	lang := "en"
	var request *http.Request
	if len(requests) > 0 {
		request = requests[0]
		lang = langFromContext(request)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s - %s\n\n", resp.Project.Name, resp.Project.Tagline)
	fmt.Fprintf(&b, "%s:    %s\n", i18n.Translate(lang, "health.status"), healthValueLabel(lang, resp.Status))
	if resp.Status == "degraded" {
		for _, reason := range resp.DegradedReasons {
			fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.degraded_reasons_title"), i18n.Translate(lang, "health.degraded_reasons."+reason))
		}
	}
	fmt.Fprintf(&b, "%s:   %s\n", i18n.Translate(lang, "health.version"), resp.Version)
	fmt.Fprintf(&b, "%s:     %s (%s)\n", i18n.Translate(lang, "health.build"), resp.Build.Commit, formatRequestHealthTimestamp(request, resp.Build.Date, lang))
	fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.go_version"), resp.GoVersion)
	fmt.Fprintf(&b, "%s:    %s\n", i18n.Translate(lang, "health.uptime"), formatHumanUptime(parseCompactUptime(resp.Uptime)))
	fmt.Fprintf(&b, "%s:      %s\n", i18n.Translate(lang, "health.mode"), i18n.Translate(lang, "health."+resp.Mode))
	fmt.Fprintf(&b, "%s:  %s (%s)\n", i18n.Translate(lang, "health.database"), resp.DBType, resp.DBLocality)
	fmt.Fprintf(&b, "%s:   %s\n\n", strings.TrimSuffix(i18n.Translate(lang, "health.last_checked"), ":"), i18n.FormatTime(request, resp.Timestamp, lang))
	if resp.Maintenance != nil {
		fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "status_values.maintenance"), i18n.Translate(lang, "health.maintenance_message"))
		fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.reason"), i18n.Translate(lang, "health.database"))
		fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.since"), formatRequestHealthTimestamp(request, resp.Maintenance.Since, lang))
		fmt.Fprintf(&b, "%s: %s, %s %d", i18n.Translate(lang, "health.recovery"), healthBoolLabel(lang, resp.Maintenance.SelfHealing.Enabled), i18n.Translate(lang, "health.retry_attempts"), resp.Maintenance.SelfHealing.Attempts)
		if resp.Maintenance.SelfHealing.Exhausted {
			fmt.Fprintf(&b, ", %s", i18n.Translate(lang, "health.exhausted"))
		}
		b.WriteByte('\n')
		if resp.Maintenance.SelfHealing.LastAttempt != nil {
			fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.last_attempt"), i18n.FormatTime(request, *resp.Maintenance.SelfHealing.LastAttempt, lang))
		}
		if resp.Maintenance.SelfHealing.NextAttempt != nil {
			fmt.Fprintf(&b, "%s: %s\n", i18n.Translate(lang, "health.next_retry"), i18n.FormatTime(request, *resp.Maintenance.SelfHealing.NextAttempt, lang))
		}
	}
	if resp.PendingRestart {
		fmt.Fprintf(&b, "%s\n", i18n.Translate(lang, "health.restart_required"))
		for _, setting := range resp.RestartReason {
			fmt.Fprintf(&b, "  %s: %s\n", i18n.Translate(lang, "health.restart_setting"), setting)
		}
	}
	fmt.Fprintf(&b, "%s\n", i18n.Translate(lang, "health.features"))
	fmt.Fprintf(&b, "  %s:     %s", i18n.Translate(lang, "health.tor"), healthValueLabel(lang, resp.Features.Tor.Status))
	if resp.Features.Tor.Hostname != "" {
		fmt.Fprintf(&b, " - %s", resp.Features.Tor.Hostname)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "  %s:     %s", i18n.Translate(lang, "health.i2p"), healthValueLabel(lang, resp.Features.I2P.Status))
	if resp.Features.I2P.Hostname != "" {
		fmt.Fprintf(&b, " - %s", resp.Features.I2P.Hostname)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "  %s:   %s\n", i18n.Translate(lang, "health.geoip"), i18n.Translate(lang, "health.geoip_active"))
	fmt.Fprintf(&b, "  %s fallback: %s\n", i18n.Translate(lang, "health.cache_component"), healthBoolLabel(lang, resp.Features.Cache.Fallback))
	if resp.Features.Database != nil {
		fmt.Fprintf(&b, "  %s fallback: %s\n", i18n.Translate(lang, "health.database"), healthBoolLabel(lang, resp.Features.Database.Fallback))
	}
	fmt.Fprintf(&b, "\n%s\n", i18n.Translate(lang, "health.component_status"))
	fmt.Fprintf(&b, "  %s:  %s\n  %s:     %s\n  %s:       %s\n  %s: %s\n", i18n.Translate(lang, "health.database"), healthValueLabel(lang, resp.Checks.Database), i18n.Translate(lang, "health.cache_component"), healthValueLabel(lang, resp.Checks.Cache), i18n.Translate(lang, "health.disk"), healthValueLabel(lang, resp.Checks.Disk), i18n.Translate(lang, "health.scheduler"), healthValueLabel(lang, resp.Checks.Scheduler))
	if resp.Checks.Tor != "" {
		fmt.Fprintf(&b, "  %s:       %s\n", i18n.Translate(lang, "health.tor"), healthValueLabel(lang, resp.Checks.Tor))
	}
	if resp.Checks.I2P != "" {
		fmt.Fprintf(&b, "  %s:       %s\n", i18n.Translate(lang, "health.i2p"), healthValueLabel(lang, resp.Checks.I2P))
	}
	for _, dataset := range resp.Checks.Datasets {
		fmt.Fprintf(&b, "  %s: %s\n", i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": dataset.Key}), healthValueLabel(lang, dataset.Status))
	}
	fmt.Fprintf(&b, "\n%s\n  %s:      %s\n  %s: %s\n  %s:  %s\n", i18n.Translate(lang, "health.server_statistics"), i18n.Translate(lang, "health.total_requests"), groupHealthCount(resp.Stats.RequestsTotal, lang), i18n.Translate(lang, "health.requests_24h"), groupHealthCount(resp.Stats.Requests24h, lang), i18n.Translate(lang, "health.active_connections"), groupHealthCount(int64(resp.Stats.ActiveConns), lang))
	return b.String()
}

func healthValueLabel(lang, value string) string {
	if value == "" {
		return value
	}
	if value == "maintenance" {
		return i18n.Translate(lang, "status_values.maintenance")
	}
	if value == "disabled" {
		return i18n.Translate(lang, "common.disabled")
	}
	key := "health." + value
	if i18n.Has(lang, key) {
		return i18n.Translate(lang, key)
	}
	return value
}

func healthBoolLabel(lang string, value bool) string {
	if value {
		return i18n.Translate(lang, "common.enabled")
	}
	return i18n.Translate(lang, "common.disabled")
}

func formatHumanUptime(value time.Duration) string {
	if value < time.Minute {
		return fmt.Sprintf("%d seconds", int(value.Seconds()))
	}
	value = value.Truncate(time.Minute)
	days := int(value / (24 * time.Hour))
	value -= time.Duration(days) * 24 * time.Hour
	hours := int(value / time.Hour)
	value -= time.Duration(hours) * time.Hour
	minutes := int(value / time.Minute)
	parts := make([]string, 0, 3)
	if days > 0 {
		unit := "days"
		if days == 1 {
			unit = "day"
		}
		parts = append(parts, fmt.Sprintf("%d %s", days, unit))
	}
	if hours > 0 {
		unit := "hours"
		if hours == 1 {
			unit = "hour"
		}
		parts = append(parts, fmt.Sprintf("%d %s", hours, unit))
	}
	if minutes > 0 && len(parts) < 2 {
		unit := "minutes"
		if minutes == 1 {
			unit = "minute"
		}
		parts = append(parts, fmt.Sprintf("%d %s", minutes, unit))
	}
	return strings.Join(parts, " ")
}

func parseCompactUptime(value string) time.Duration {
	var total time.Duration
	for _, part := range strings.Fields(value) {
		if len(part) < 2 {
			continue
		}
		amount, err := strconv.Atoi(part[:len(part)-1])
		if err != nil {
			continue
		}
		switch part[len(part)-1] {
		case 'd':
			total += time.Duration(amount) * 24 * time.Hour
		case 'h':
			total += time.Duration(amount) * time.Hour
		case 'm':
			total += time.Duration(amount) * time.Minute
		case 's':
			total += time.Duration(amount) * time.Second
		}
	}
	return total
}

func groupHealthCount(value int64, lang string) string {
	if value < 0 {
		value = 0
	}
	return i18n.FormatInt(value, lang)
}
