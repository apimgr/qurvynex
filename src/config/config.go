// Package config loads and saves the merged server.yml, server.d, and secrets.yml
// operator configuration. See AI.md PART 5 for the authoritative schema.
package config

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/security"
)

// Config is the root of the merged configuration.
type Config struct {
	Server                Server       `yaml:"server"`
	Web                   Web          `yaml:"web"`
	Data                  Data         `yaml:"data"`
	CLI                   CLI          `yaml:"cli"`
	Output                OutputConfig `yaml:"output"`
	databaseURLEnv        bool
	cacheURLEnv           bool
	databaseURLConfigured bool
	cacheURLConfigured    bool
	databaseURLSeeded     bool
	databaseDriverSeeded  bool
	cacheURLSeeded        bool
	cacheFieldsSeeded     bool
	firstRun              bool
	secretsUnreadable     bool
	serverTokenInvalid    bool
	outputEmojiInvalid    bool
	warningLocations      map[string]SettingLocation
	saveSnapshot          []byte
	saveLocations         map[string]SettingLocation
	saveSkipPaths         map[string]bool
}

// OutputConfig controls output preferences for this binary's terminal.
type OutputConfig struct {
	Color string `yaml:"color"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

// FirstRun reports whether the base configuration file was absent when this
// configuration was loaded. Init-only environment values are honored then.
func (c *Config) FirstRun() bool { return c != nil && c.firstRun }

// SkipPersist marks an effective runtime override that must not be written
// back when another generated setting is saved.
func (c *Config) SkipPersist(path string) {
	if c != nil {
		if c.saveSkipPaths == nil {
			c.saveSkipPaths = make(map[string]bool)
		}
		c.saveSkipPaths[path] = true
	}
}

// CLI configures server-published client binaries in server.d/maintenance.yml.
type CLI struct {
	BinaryDownload CLIBinaryDownload `yaml:"binary_download"`
}
type CLIBinaryDownload struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// Data holds external security database source settings under the top-level
// `data:` area, per AI.md PART 9 and PART 11.
type Data struct {
	CVE   CVEData   `yaml:"cve"`
	Trivy TrivyData `yaml:"trivy"`
}

// CVEData configures the NVD 2.0 feed.
type CVEData struct {
	Source      string `yaml:"source"`
	FilterByCPE bool   `yaml:"filter_by_cpe"`
	APIKey      string `yaml:"api_key"`
}

// TrivyData configures the optional Trivy OCI database.
type TrivyData struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// Server holds the top-level `server:` block of server.yml.
type Server struct {
	// Mode is the persisted operational mode, overridden by MODE and --mode.
	Mode string `yaml:"mode"`
	// Token is the global operator token (adm_ prefix). Auto-generated on
	// first run if empty. See AI.md PART 11 "API Token Model".
	Token     string `yaml:"token"`
	Listen    string `yaml:"address"`
	Port      string `yaml:"port"`
	Daemonize bool   `yaml:"daemonize"`
	PIDFile   bool   `yaml:"pid"`
	BaseURL   string `yaml:"baseurl"`
	// APIVersion is the version segment of /api/{api_version}/ routes. The
	// router itself accepts any segment (AI.md PART 14 route naming); this
	// value is what the server writes into generated URLs — the Reporting
	// API headers, the CSP report-uri, security.txt, and llms.txt.
	APIVersion     string         `yaml:"api_version"`
	Database       Database       `yaml:"database"`
	Maintenance    Maintenance    `yaml:"maintenance"`
	Limits         Limits         `yaml:"limits"`
	Compression    Compression    `yaml:"compression"`
	TrustedProxies TrustedProxies `yaml:"trusted_proxies"`
	URLDetection   URLDetection   `yaml:"url_detection"`
	RateLimit      RateLimit      `yaml:"rate_limit"`
	Logs           Logs           `yaml:"logs"`
	Cache          CacheConfig    `yaml:"cache"`
	Healthz        Healthz        `yaml:"healthz"`
	TLS            TLS            `yaml:"ssl"`
	Branding       Branding       `yaml:"branding"`
	SEO            SEO            `yaml:"seo"`
	Contact        Contact        `yaml:"contact"`
	Privacy        Privacy        `yaml:"privacy"`
	Tracking       Tracking       `yaml:"tracking"`
	Scheduler      Scheduler      `yaml:"scheduler"`
	GeoIP          GeoIP          `yaml:"geoip"`
	Metrics        Metrics        `yaml:"metrics"`
	Backup         Backup         `yaml:"backup"`
	Restore        RestoreLimits  `yaml:"restore"`
	Compliance     Compliance     `yaml:"compliance"`
	Update         Update         `yaml:"update"`
	Security       Security       `yaml:"security"`
	Notifications  Notifications  `yaml:"notifications"`
	I18N           I18N           `yaml:"i18n"`
	Tor            Tor            `yaml:"tor"`
	I2P            I2P            `yaml:"i2p"`
	Tokens         Tokens         `yaml:"tokens"`
	Pages          Pages          `yaml:"pages"`
}

type URLDetection struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

type Maintenance struct {
	SelfHealing SelfHealingConfig  `yaml:"self_healing"`
	Cleanup     MaintenanceCleanup `yaml:"cleanup"`
	Notify      MaintenanceNotify  `yaml:"notify"`
}

type SelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

type MaintenanceCleanup struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

type MaintenanceNotify struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

type Tokens struct {
	MaxLinked     int    `yaml:"max_linked"`
	CookieMaxAge  string `yaml:"cookie_max_age"`
	IdlePurgeDays int    `yaml:"idle_purge_days"`
}

func (c Tokens) CookieMaxAgeSeconds() int {
	v := strings.TrimSpace(c.CookieMaxAge)
	if v == "" {
		return 365 * 24 * 60 * 60
	}
	if strings.HasSuffix(v, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err == nil && days > 0 {
			return days * 24 * 60 * 60
		}
	}
	if strings.HasSuffix(v, "y") {
		years, err := strconv.Atoi(strings.TrimSuffix(v, "y"))
		if err == nil && years > 0 {
			return years * 365 * 24 * 60 * 60
		}
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return int(d.Seconds())
	}
	return 365 * 24 * 60 * 60
}

func (c Tokens) cookieMaxAgeValid() bool {
	v := strings.TrimSpace(c.CookieMaxAge)
	if strings.HasSuffix(v, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		return err == nil && days > 0
	}
	if strings.HasSuffix(v, "y") {
		years, err := strconv.Atoi(strings.TrimSuffix(v, "y"))
		return err == nil && years > 0
	}
	d, err := time.ParseDuration(v)
	return err == nil && d > 0
}

// Update holds `server.update`, per AI.md PART 22 "Update Configuration".
//
// Branch is also what `--update branch {name}` writes: the config file is
// the single source of truth for the channel, and there is no separate
// CLI-side state.
type Update struct {
	// CLIMinVersion is the minimum accepted CLI version returned by autodiscover.
	CLIMinVersion string `yaml:"cli_min_version"`
	// Branch is the release channel: stable | beta | devel.
	Branch string `yaml:"branch"`
	// AutoInstall lets the update_check task run the full `--update yes`
	// flow. Default off — installing is always an explicit operator
	// decision, so the task otherwise only notifies.
	AutoInstall bool `yaml:"auto_install"`
	// DeferDays (0-365) is the age a release must reach before the
	// update_check task considers it. It gates the scheduled task only;
	// a manual --update check/yes always sees the true latest release.
	DeferDays int `yaml:"defer_days"`
}

// Backup holds `server.backup`, per AI.md PART 21 "Backup Encryption" and
// "Backup Retention".
//
// EncryptionPassword is the one spec-sanctioned home for the backup
// password ("Set during initial config: `backup.encryption_password` in
// `server.yml`"). PART 21 also says the password is "NEVER stored" — the
// two statements are reconciled the way the spec's own CLI section
// describes: the app never generates, derives, or persists this value on
// its own (the CLI always prompts interactively instead, and never accepts
// a password flag), and it is never written to a backup, the database, a
// log line, or any API response. It exists only so unattended scheduled
// backups can be encrypted at all; leaving it empty is the more secure
// choice for interactive-only operators.
type Backup struct {
	Encryption         BackupEncryption `yaml:"encryption"`
	EncryptionPassword string           `yaml:"encryption_password"`
	Retention          BackupRetention  `yaml:"retention"`
}

type RestoreLimits struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

// BackupEncryption holds `server.backup.encryption`, per AI.md PART 21
// "Encryption Configuration".
type BackupEncryption struct {
	Enabled bool `yaml:"enabled"`
}

// BackupRetention holds `server.backup.retention`, per AI.md PART 21
// "Backup Retention" -> "Configuration".
type BackupRetention struct {
	MaxBackups  int `yaml:"max_backups"`
	KeepWeekly  int `yaml:"keep_weekly"`
	KeepMonthly int `yaml:"keep_monthly"`
	KeepYearly  int `yaml:"keep_yearly"`
	// MaxTotalSize is a percent of the backup volume ("10%") or an absolute
	// size ("50G"); any falsey value disables the cap.
	MaxTotalSize string `yaml:"max_total_size"`
}

// Compliance holds the individually configured standards under
// `server.compliance`. Compliance mode is derived from whether any standard
// is enabled, per AI.md PART 21 "Compliance Mode Enforcement".
type Compliance struct {
	GDPR     bool `yaml:"gdpr"`
	CCPA     bool `yaml:"ccpa"`
	HIPAA    bool `yaml:"hipaa"`
	SOC2     bool `yaml:"soc2"`
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// EnabledStandards returns the enabled standard names in the AI.md PART 11
// "Available Standards" table order, for the compliance report and the
// compliance audit events.
func (c Compliance) EnabledStandards() []string {
	pairs := []struct {
		name string
		on   bool
	}{
		{"gdpr", c.GDPR}, {"ccpa", c.CCPA}, {"hipaa", c.HIPAA},
		{"soc2", c.SOC2}, {"pci_dss", c.PCIDSS}, {"iso27001", c.ISO27001},
		{"fedramp", c.FedRAMP}, {"lgpd", c.LGPD}, {"pipeda", c.PIPEDA},
		{"appi", c.APPI}, {"pdpa", c.PDPA},
	}
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		if p.on {
			out = append(out, p.name)
		}
	}
	return out
}

// AuditRetentionYears returns the longest audit-log retention any enabled
// standard requires, per AI.md PART 11 "Compliance Requirements Matrix"
// and "Overlap Resolution" ("Retention period: use longest"). 0 means no
// standard imposes one.
func (c Compliance) AuditRetentionYears() int {
	years := 0
	bump := func(on bool, n int) {
		if on && n > years {
			years = n
		}
	}
	bump(c.GDPR, 1)
	bump(c.CCPA, 1)
	bump(c.HIPAA, 6)
	bump(c.SOC2, 1)
	bump(c.PCIDSS, 1)
	bump(c.ISO27001, 3)
	return years
}

// RequiresConsentBanner reports whether any enabled standard requires the
// cookie-consent banner before tracking, per AI.md PART 11
// "Compliance-Specific Behaviors" (GDPR/CCPA/LGPD/PIPEDA/APPI/PDPA).
func (c Compliance) RequiresConsentBanner() bool {
	return c.GDPR || c.CCPA || c.LGPD || c.PIPEDA || c.APPI || c.PDPA
}

// RequiresDPOContact reports whether the GDPR Data Protection Officer
// contact page (/server/dpo) must be served, per AI.md PART 11
// "Compliance Routes" and "GDPR (gdpr: true)" -> "DPO contact".
func (c Compliance) RequiresDPOContact() bool {
	return c.GDPR || c.LGPD
}

// Metrics holds `server.metrics`, per AI.md PART 20 "Metrics". Metrics are
// internal-only: never advertised on healthz, gated behind mandatory
// per-service bearer tokens unless Auth.AllowUnauthenticated is set for a
// firewalled deployment.
type Metrics struct {
	Enabled bool        `yaml:"enabled"`
	Root    MetricsRoot `yaml:"root"`
	Auth    MetricsAuth `yaml:"auth"`
	// IncludeSystem toggles the gopsutil-backed system_* metrics (CPU,
	// memory, disk).
	IncludeSystem bool `yaml:"include_system"`
	// IncludeRuntime toggles the go_* Go-runtime metrics.
	IncludeRuntime  bool      `yaml:"include_runtime"`
	DurationBuckets []float64 `yaml:"duration_buckets"`
	SizeBuckets     []float64 `yaml:"size_buckets"`
}

// MetricsRoot holds `server.metrics.root`, the `/metrics[/{service}]`
// unversioned root-alias gate (default true — Prometheus scrapers expect
// `/metrics`).
type MetricsRoot struct {
	Enabled bool `yaml:"enabled"`
}

// MetricsAuth holds `server.metrics.auth`, per AI.md PART 20
// "Authentication". Each service (prometheus/grafana/loki) requires its own
// bearer token; an empty token disables that service (403).
// AllowUnauthenticated is a firewalled-only escape hatch that skips ALL
// service token checks.
type MetricsAuth struct {
	AllowUnauthenticated bool              `yaml:"allow_unauthenticated"`
	Tokens               MetricsAuthTokens `yaml:"tokens"`
}

// MetricsAuthTokens holds `server.metrics.auth.tokens`.
type MetricsAuthTokens struct {
	Prometheus string `yaml:"prometheus"`
	Grafana    string `yaml:"grafana"`
	Loki       string `yaml:"loki"`
}

// GeoIP holds the operator policy under `server.geoip`, per AI.md PART 19.
type GeoIP struct {
	DenyCountries       []string            `yaml:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	Presets             map[string][]string `yaml:"presets"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
}

// GeoIPDatabases selects MMDB categories for the internal database manager.
// It is not an operator configuration type; production always selects all.
type GeoIPDatabases struct {
	ASN     bool `yaml:"asn"`
	Country bool `yaml:"country"`
	City    bool `yaml:"city"`
}

// Scheduler holds `scheduler`, per AI.md PART 18 "Task
// Configuration". The scheduler itself is always running — there is no
// top-level enable/disable, only per-task overrides.
type Scheduler struct {
	Timezone      string                       `yaml:"timezone"`
	CatchUpWindow string                       `yaml:"catch_up_window"`
	Tasks         map[string]SchedulerTaskYAML `yaml:"-"`
}

// SchedulerTaskYAML is one entry under `scheduler.{id}`.
type SchedulerTaskYAML struct {
	Schedule    string `yaml:"schedule"`
	Enabled     bool   `yaml:"enabled"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

// UnmarshalYAML reads scheduler task IDs directly beside the scheduler-wide
// settings, matching AI.md PART 5 and PART 18.
func (s *Scheduler) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("scheduler must be a mapping")
	}
	if s.Tasks == nil {
		s.Tasks = make(map[string]SchedulerTaskYAML)
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		switch key {
		case "timezone":
			if err := value.Decode(&s.Timezone); err != nil {
				return fmt.Errorf("scheduler.timezone: %w", err)
			}
		case "catch_up_window":
			if err := value.Decode(&s.CatchUpWindow); err != nil {
				return fmt.Errorf("scheduler.catch_up_window: %w", err)
			}
		default:
			if _, ok := Default("").Server.Scheduler.Tasks[key]; !ok {
				continue
			}
			var task SchedulerTaskYAML
			if err := value.Decode(&task); err != nil {
				return fmt.Errorf("scheduler.%s: %w", key, err)
			}
			s.Tasks[key] = task
		}
	}
	return nil
}

// MarshalYAML writes the direct task paths used by the configuration schema.
func (s Scheduler) MarshalYAML() (any, error) {
	values := make(map[string]any, len(s.Tasks)+2)
	if s.Timezone != "" {
		values["timezone"] = s.Timezone
	}
	if s.CatchUpWindow != "" {
		values["catch_up_window"] = s.CatchUpWindow
	}
	for id, task := range s.Tasks {
		fields := map[string]any{
			"schedule": task.Schedule,
			"enabled":  task.Enabled,
		}
		if task.RetryOnFail {
			fields["retry_on_fail"] = true
		}
		if task.RetryDelay != "" {
			fields["retry_delay"] = task.RetryDelay
		}
		if task.Timeout != "" {
			fields["timeout"] = task.Timeout
		}
		values[id] = fields
	}
	return values, nil
}

// CORS holds `web.cors`, per AI.md PART 16 "CORS" -> "Configuration".
type CORS struct {
	Policy         string   `yaml:"-"`
	HasPolicy      bool     `yaml:"-"`
	AllowedOrigins []string `yaml:"-"`
}

// UnmarshalYAML accepts the policy string defined by AI.md PART 16.
func (c *CORS) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("web.cors must be a string")
	}
	c.Policy = strings.TrimSpace(node.Value)
	c.HasPolicy = true
	c.AllowedOrigins = nil
	if c.Policy == "" || c.Policy == "*" {
		return nil
	}
	for _, item := range strings.Split(c.Policy, ",") {
		origin := strings.TrimSpace(item)
		if origin == "" {
			return fmt.Errorf("web.cors contains an empty entry")
		}
		if origin == "fqdn" || origin == "remote" {
			continue
		}
		parsed, err := url.Parse(origin)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("web.cors contains invalid origin %q", origin)
		}
		c.AllowedOrigins = append(c.AllowedOrigins, origin)
	}
	return nil
}

func (c CORS) MarshalYAML() (any, error) {
	if !c.HasPolicy && c.Policy == "" {
		return "*", nil
	}
	return c.Policy, nil
}

// CSRF holds `web.csrf`, per AI.md PART 16 "CSRF Protection" ->
// "Configuration".
type CSRF struct {
	Enabled bool `yaml:"enabled"`
	// Secure is "auto" (Secure when the request is HTTPS), "true", or
	// "false".
	Secure      string   `yaml:"secure"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

// Branding holds `server.branding`, per AI.md PART 16 "Branding File".
type Branding struct {
	Title       string          `yaml:"title"`
	Tagline     string          `yaml:"tagline"`
	Description string          `yaml:"description"`
	Favicon     string          `yaml:"favicon"`
	Logo        string          `yaml:"logo"`
	Content     BrandingContent `yaml:"content"`
}

type BrandingContent struct {
	Header  OperatorPageContent `yaml:"header"`
	About   OperatorPageContent `yaml:"about"`
	Privacy OperatorPageContent `yaml:"privacy"`
	Footer  OperatorPageContent `yaml:"footer"`
	Terms   OperatorPageContent `yaml:"terms"`
}

type OperatorPageContent struct {
	Format string            `yaml:"format"`
	Body   LocalizedPageBody `yaml:"body"`
}

type LocalizedPageBody struct {
	Plain  string
	Values map[string]string
	Order  []string
	Has    bool
}

func (body *LocalizedPageBody) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		body.Plain = node.Value
		body.Values = nil
		body.Order = nil
		body.Has = true
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("page body must be a string or language map")
	}
	values := make(map[string]string, len(node.Content)/2)
	order := make([]string, 0, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return fmt.Errorf("page body language %q must be a string", key.Value)
		}
		values[key.Value] = value.Value
		order = append(order, key.Value)
	}
	body.Values = values
	body.Order = order
	body.Has = true
	return nil
}

func (body LocalizedPageBody) MarshalYAML() (any, error) {
	if !body.Has {
		return "", nil
	}
	if body.Values == nil {
		return body.Plain, nil
	}
	keys := append([]string(nil), body.Order...)
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		seen[key] = true
	}
	remaining := make([]string, 0, len(body.Values)-len(keys))
	for key := range body.Values {
		if !seen[key] {
			remaining = append(remaining, key)
		}
	}
	sort.Strings(remaining)
	keys = append(keys, remaining...)
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, key := range keys {
		value, ok := body.Values[key]
		if !ok {
			continue
		}
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
		)
	}
	return node, nil
}

func (body LocalizedPageBody) Resolve(language string) (string, bool) {
	if !body.Has {
		return "", false
	}
	if body.Values == nil {
		return body.Plain, true
	}
	if value, ok := body.Values[language]; ok {
		return value, true
	}
	value, ok := body.Values["default"]
	if ok {
		return value, true
	}
	if len(body.Order) > 0 {
		value, ok = body.Values[body.Order[0]]
		return value, ok
	}
	for _, value := range body.Values {
		return value, true
	}
	return "", false
}

// SEO holds `server.seo`, per AI.md PART 16.
type SEO struct {
	Keywords       []string          `yaml:"keywords"`
	Author         string            `yaml:"author"`
	OGImage        string            `yaml:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical"`
	NoIndex        bool              `yaml:"noindex"`
	OpenGraph      SEOOpenGraph      `yaml:"opengraph"`
	Twitter        SEOTwitter        `yaml:"twitter"`
	Verification   SEOVerification   `yaml:"verification"`
	Sitemap        Sitemap           `yaml:"sitemap"`
	Feed           Feed              `yaml:"feed"`
}

type SEOOpenGraph struct {
	Enabled  bool   `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}

type SEOTwitter struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

type SEOVerification struct {
	Google    string             `yaml:"google"`
	Bing      string             `yaml:"bing"`
	Yandex    string             `yaml:"yandex"`
	Baidu     string             `yaml:"baidu"`
	Pinterest string             `yaml:"pinterest"`
	Facebook  string             `yaml:"facebook"`
	Custom    []SEOCustomMetaTag `yaml:"custom"`
}

type SEOCustomMetaTag struct {
	Name     string `yaml:"name"`
	Property string `yaml:"property"`
	Content  string `yaml:"content"`
}

// Sitemap controls the public sitemap endpoint, per AI.md PART 16.
type Sitemap struct {
	MaxURLs       int  `yaml:"max_urls"`
	IncludeImages bool `yaml:"include_images"`
}

type Feed struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

// Contact holds `server.contact`, per AI.md PART 16 "/server/contact" ->
// "Configuration". Admin.Email is never rendered publicly. General.Email
// is a private-recipient fallback and appears only on approved report pages.
type Contact struct {
	General ContactRecipient `yaml:"general"`
	Admin   ContactRecipient `yaml:"admin"`
	Abuse   ContactRecipient `yaml:"abuse"`
	// Security is the RFC 2142 security@ role mailbox — the CC channel for
	// vulnerability reports, surfaced in security.txt's mailto Contact
	// line and in the PGP keypair's UID.
	Security ContactRecipient `yaml:"security"`
	// DPO backs the GDPR Data Protection Officer page (AI.md PART 11
	// "Compliance Routes"). The page 404s unless a standard requiring a
	// DPO is enabled, so these stay empty for most deployments.
	DPO ContactDPO `yaml:"dpo"`
}

// ContactAntispam controls the server-side layers protecting anonymous
// report and security-report submissions, per AI.md PART 16.
type ContactAntispam struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

// ContactRecipient is one named contact-form recipient.
type ContactRecipient struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

// ContactDPO is the Data Protection Officer's published contact details.
type ContactDPO struct {
	Name    string `yaml:"name"`
	Email   string `yaml:"email"`
	Address string `yaml:"address"`
}

// Privacy holds `server.privacy`, per AI.md PART 16 "/server/privacy" ->
// "Privacy Configuration (config file)".
type Privacy struct {
	Data       PrivacyData       `yaml:"data"`
	Consent    PrivacyConsent    `yaml:"consent"`
	Cookies    PrivacyCookies    `yaml:"cookies"`
	Retention  PrivacyRetention  `yaml:"retention"`
	ThirdParty PrivacyThirdParty `yaml:"third_party"`
}

// Tracking configures one supported browser analytics provider.
type Tracking struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
	URL  string `yaml:"url"`
}

// GetAnalyticsDescription returns the translated analytics description and
// the suffix matching the current sold-status setting.
func (p Privacy) GetAnalyticsDescription(lang string) string {
	description := i18n.Translate(lang, "privacy.cookies.analytics")
	suffix := i18n.Translate(lang, "privacy.cookies.analytics_suffix_not_sold")
	if p.Data.Sold {
		suffix = i18n.Translate(lang, "privacy.cookies.analytics_suffix_sold")
	}
	return description + " " + suffix
}

// PrivacyData holds `server.privacy.data`.
type PrivacyData struct {
	Sold           bool               `yaml:"sold"`
	StoredOnServer bool               `yaml:"stored_on_server"`
	Sharing        []PrivacyDataShare `yaml:"sharing"`
}

// PrivacyDataShare is one `server.privacy.data.sharing[]` entry.
type PrivacyDataShare struct {
	Condition string `yaml:"condition"`
	When      string `yaml:"when"`
	Data      string `yaml:"data"`
}

// PrivacyConsent holds `server.privacy.consent`, the cookie-consent banner
// text, per AI.md PART 16 "Cookie Consent Banner" -> "Implementation".
type PrivacyConsent struct {
	Message               string `yaml:"message"`
	MessageIfSold         string `yaml:"message_if_sold"`
	ShowUntilAcknowledged bool   `yaml:"show_until_acknowledged"`
	PolicyText            string `yaml:"policy_text"`
	PolicyURL             string `yaml:"policy_url"`
	PolicyVersion         string `yaml:"policy_version"`
	ButtonsDecline        string `yaml:"buttons_decline"`
	ButtonsAccept         string `yaml:"buttons_accept"`
	ShowPreferences       bool   `yaml:"show_preferences"`
	PreferencesText       string `yaml:"preferences_text"`
}

// GetConsentMessage returns MessageIfSold when Data.Sold is true, else
// Message, per AI.md PART 16 "Dynamic Message Selection".
func (p Privacy) GetConsentMessage() string {
	if p.Data.Sold {
		return p.Consent.MessageIfSold
	}
	return p.Consent.Message
}

// PrivacyCookies controls which optional cookie categories are offered.
type PrivacyCookies struct {
	PreferencesEnabled bool `yaml:"preferences_enabled"`
	AnalyticsEnabled   bool `yaml:"analytics_enabled"`
}

// PrivacyRetention holds `server.privacy.retention`.
type PrivacyRetention struct {
	Period            PrivacyPeriod `yaml:"period"`
	ExportAvailable   bool          `yaml:"export_available"`
	DeletionAvailable bool          `yaml:"deletion_available"`
}

// PrivacyPeriod accepts a string or a language map with a default value.
type PrivacyPeriod struct {
	LocalizedPageBody
}

func (p *PrivacyPeriod) UnmarshalYAML(node *yaml.Node) error {
	var body LocalizedPageBody
	if err := body.UnmarshalYAML(node); err != nil {
		return err
	}
	p.LocalizedPageBody = body
	return nil
}

func (p PrivacyPeriod) MarshalYAML() (any, error) {
	return p.LocalizedPageBody.MarshalYAML()
}

// Resolve selects the requested language, then the configured default.
func (p PrivacyPeriod) Resolve(language string) string {
	if p.Values == nil {
		return p.Plain
	}
	if value, ok := p.Values[language]; ok {
		return value
	}
	return p.Values["default"]
}

// PrivacyThirdParty holds `server.privacy.third_party`.
type PrivacyThirdParty struct {
	Services []PrivacyThirdPartyService `yaml:"services"`
}

// PrivacyThirdPartyService is one third-party service disclosure entry.
type PrivacyThirdPartyService struct {
	Name      string `yaml:"name"`
	Purpose   string `yaml:"purpose"`
	DataSent  string `yaml:"data_sent"`
	PolicyURL string `yaml:"policy_url"`
}

// Web holds the top-level `web:` block of server.yml, per AI.md PART 16
// "Footer Customization" and "Announcements".
type Web struct {
	CORS          CORS             `yaml:"cors"`
	CSRF          CSRF             `yaml:"csrf"`
	Announcements WebAnnouncements `yaml:"announcements"`
	UI            WebUI            `yaml:"ui"`

	// The PART 11 header/well-known blocks. See src/config/security.go for
	// each type's spec reference.
	HSTS     HSTS        `yaml:"hsts"`
	Headers  Headers     `yaml:"headers"`
	CSP      CSP         `yaml:"csp"`
	Reports  Reports     `yaml:"reports"`
	Robots   Robots      `yaml:"robots"`
	Security WebSecurity `yaml:"security"`
	LLMs     LLMs        `yaml:"llms"`
}

type WebUI struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

// WebAnnouncements holds `web.announcements`, per AI.md PART 16
// "Announcements".
type WebAnnouncements struct {
	Enabled  bool           `yaml:"enabled"`
	Messages []Announcement `yaml:"messages"`
}

// Announcement is one operator-configured announcement banner entry.
type Announcement struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Message     string `yaml:"message"`
	Start       string `yaml:"start"`
	End         string `yaml:"end"`
	Dismissible bool   `yaml:"dismissible"`
}

// Pages holds `server.pages`, per AI.md
// PART 16 "Pages Configuration (config file)".
type Pages struct {
	Contact ContactPage `yaml:"contact"`
	Help    PageContent `yaml:"help"`
}

// PageContent is the Markdown source for server-rendered help content.
type PageContent struct {
	Content LocalizedPageBody `yaml:"content"`
	MCP     string            `yaml:"mcp"`
}

// ContactPage holds `server.pages.contact`.
type ContactPage struct {
	Enabled          bool            `yaml:"enabled"`
	Captcha          string          `yaml:"captcha"`
	CaptchaSiteKey   string          `yaml:"captcha_site_key"`
	CaptchaSecretKey string          `yaml:"captcha_secret_key"`
	SuccessMessage   string          `yaml:"success_message"`
	Antispam         ContactAntispam `yaml:"antispam"`
}

// TLS holds `server.ssl`, per AI.md PART 15 "Built-in Let's Encrypt Support".
type TLS struct {
	// Enabled turns on HTTPS/ACME certificate handling for the resolved
	// FQDN. When false (default), the server is HTTP-only.
	Enabled     bool           `yaml:"enabled"`
	Cert        string         `yaml:"cert"`
	Key         string         `yaml:"key"`
	MinVersion  string         `yaml:"min_version"`
	LetsEncrypt LetsEncryptTLS `yaml:"letsencrypt"`
}

// LetsEncryptTLS holds ACME DNS-01 provider configuration.
type LetsEncryptTLS struct {
	Enabled   bool     `yaml:"enabled"`
	Email     string   `yaml:"email"`
	Challenge string   `yaml:"challenge"`
	Staging   bool     `yaml:"staging"`
	Domains   []string `yaml:"domains"`
	// DNSProvider is a lego provider name, such as cloudflare or route53.
	DNSProvider string `yaml:"dns_provider"`
	// DNSCredentials maps lego environment variable names to encrypted values.
	DNSCredentials map[string]string `yaml:"dns_credentials,omitempty"`
}

// Database holds the `server.database` block.
type Database struct {
	Driver    string        `yaml:"driver"`
	URL       string        `yaml:"url"`
	Token     string        `yaml:"token"`
	Host      string        `yaml:"host"`
	Port      string        `yaml:"port"`
	Name      string        `yaml:"name"`
	Username  string        `yaml:"username"`
	Password  string        `yaml:"password"`
	SSLMode   string        `yaml:"sslmode"`
	SSLCA     string        `yaml:"ssl_ca"`
	SSLCert   string        `yaml:"ssl_cert"`
	SSLKey    string        `yaml:"ssl_key"`
	Cache     DatabaseCache `yaml:"cache"`
	configDir string
}

// DatabaseCache configures the always-on local mirror for remote databases.
type DatabaseCache struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

// Limits holds `server.limits`, per AI.md PART 12 "Request Limits".
// Durations and sizes are stored as their raw YAML strings ("30s",
// "10MB") and parsed on demand via ParseDuration/ParseSize so an invalid
// value can be replaced with a default (Validate) instead of failing
// startup.
type Limits struct {
	MaxBodySize       string `yaml:"max_body_size"`
	MaxActiveRequests int    `yaml:"max_active_requests"`
	ReadTimeout       string `yaml:"read_timeout"`
	WriteTimeout      string `yaml:"write_timeout"`
	IdleTimeout       string `yaml:"idle_timeout"`
}

// Compression holds `server.compression`, per AI.md PART 12 "Response
// Compression".
type Compression struct {
	Enabled bool     `yaml:"enabled"`
	Level   int      `yaml:"level"`
	Types   []string `yaml:"types"`
}

// TrustedProxies holds `server.trusted_proxies`, per AI.md PART 12
// "Trusted Proxies". Private ranges are always trusted regardless of this
// list; Additional extends the trust gate with public IPs/CIDRs/hostnames
// of upstream proxies.
type TrustedProxies struct {
	Additional []string `yaml:"additional"`
}

// RateLimit holds `server.rate_limit`, per AI.md PART 12 "Rate Limiting".
type RateLimit struct {
	Read         RateLimitClass `yaml:"read"`
	Write        RateLimitClass `yaml:"write"`
	Health       RateLimitClass `yaml:"health"`
	Strict       RateLimitClass `yaml:"strict"`
	AuthFailures RateLimitClass `yaml:"auth_failures"`
	GlobalBurst  int            `yaml:"global_burst"`
}

// RateLimitClass is one configured weighted-window endpoint tier.
type RateLimitClass struct {
	Requests int `yaml:"requests"`
	Window   int `yaml:"window"`
}

// Logs describes the named log streams and their shared defaults.
type Logs struct {
	Level    string      `yaml:"level"`
	Defaults LogDefaults `yaml:"defaults"`
	Remote   RemoteLogs  `yaml:"remote"`
	Access   LogKind     `yaml:"access"`
	Server   LogKind     `yaml:"server"`
	Error    LogKind     `yaml:"error"`
	Audit    LogKind     `yaml:"audit"`
	Security LogKind     `yaml:"security"`
	Debug    LogKind     `yaml:"debug"`
}

// RemoteLogs configures optional asynchronous remote log delivery.
type RemoteLogs struct {
	Loki   RemoteLoki   `yaml:"loki"`
	Syslog RemoteSyslog `yaml:"syslog"`
}

type RemoteLoki struct {
	Enabled       bool            `yaml:"enabled"`
	ForwardDebug  bool            `yaml:"forward_debug"`
	PushURL       string          `yaml:"push_url"`
	TenantID      string          `yaml:"tenant_id"`
	Auth          RemoteLokiAuth  `yaml:"auth"`
	Labels        RemoteLogLabels `yaml:"labels"`
	BatchSize     int             `yaml:"batch_size"`
	FlushInterval string          `yaml:"flush_interval"`
	QueueCapacity int             `yaml:"queue_capacity"`
}

type RemoteLokiAuth struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"bearer_token"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
}

type RemoteLogLabels struct {
	Service     string `yaml:"service"`
	Environment string `yaml:"environment"`
}

type RemoteSyslog struct {
	Enabled      bool            `yaml:"enabled"`
	ForwardDebug bool            `yaml:"forward_debug"`
	Address      string          `yaml:"address"`
	Transport    string          `yaml:"transport"`
	AppName      string          `yaml:"app_name"`
	Facility     string          `yaml:"facility"`
	TLS          RemoteSyslogTLS `yaml:"tls"`
}

type RemoteSyslogTLS struct {
	VerifyPeer     *bool  `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type LogDefaults struct {
	Custom string `yaml:"custom"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type LogKind struct {
	Enabled  *bool  `yaml:"enabled,omitempty"`
	Group    string `yaml:"group,omitempty"`
	Filename string `yaml:"filename,omitempty"`
	Format   string `yaml:"format,omitempty"`
	Custom   string `yaml:"custom,omitempty"`
	Rotate   string `yaml:"rotate,omitempty"`
	Keep     string `yaml:"keep,omitempty"`
	Compress bool   `yaml:"compress,omitempty"`
}

// EffectiveLogKind overlays per-kind values on the shared defaults.
func (l Logs) EffectiveLogKind(kind string) (LogKind, bool) {
	var value LogKind
	switch kind {
	case "access":
		value = l.Access
	case "server":
		value = l.Server
	case "error":
		value = l.Error
	case "audit":
		value = l.Audit
	case "security":
		value = l.Security
	case "debug":
		value = l.Debug
	default:
		return LogKind{}, false
	}
	if value.Custom == "" {
		value.Custom = l.Defaults.Custom
	}
	if value.Rotate == "" {
		value.Rotate = l.Defaults.Rotate
	}
	if value.Keep == "" {
		value.Keep = l.Defaults.Keep
	}
	return value, true
}

func boolPtr(value bool) *bool {
	return &value
}

// CacheConfig holds `server.cache`, per AI.md PART 12 "Cache
// Configuration".
type CacheConfig struct {
	Type             string `yaml:"type"`
	URL              string `yaml:"url"`
	Host             string `yaml:"host"`
	Port             int    `yaml:"port"`
	Username         string `yaml:"username"`
	Password         string `yaml:"password"`
	DB               int    `yaml:"db"`
	TLS              bool   `yaml:"tls"`
	TLSSkipVerify    bool   `yaml:"tls_skip_verify"`
	TLSCA            string `yaml:"tls_ca"`
	TLSCert          string `yaml:"tls_cert"`
	TLSKey           string `yaml:"tls_key"`
	tlsSkipVerifySet bool
	PoolSize         int    `yaml:"pool_size"`
	MinIdle          int    `yaml:"min_idle"`
	Timeout          string `yaml:"timeout"`
	Prefix           string `yaml:"prefix"`
	TTL              string `yaml:"ttl"`
}

// Healthz holds `server.healthz`, per AI.md PART 13 "Health Checks".
type Healthz struct {
	Root HealthzRoot `yaml:"root"`
}

// HealthzRoot controls the optional `/healthz` root alias.
type HealthzRoot struct {
	Enabled bool `yaml:"enabled"`
}

// Default returns a Config populated with the framework defaults, using
// dbPath as the SQLite database location for the current OS/privilege
// level (see src/paths).
func Default(dbPath string) *Config {
	return &Config{
		Output: OutputConfig{Color: "auto"},
		Server: Server{
			Branding:   Branding{Title: "Qurvynex"},
			Mode:       "production",
			Listen:     "[::]",
			Port:       "8090",
			Daemonize:  false,
			PIDFile:    true,
			BaseURL:    "/",
			APIVersion: "v1",
			URLDetection: URLDetection{
				Learning: true, MinSamples: 3, SampleWindow: "5m",
				LogChanges: true, LiveReload: true,
			},
			Database: Database{
				Driver:   "sqlite",
				URL:      dbPath,
				Host:     "localhost",
				Name:     "qurvynex",
				Username: "qurvynex",
				Cache:    DatabaseCache{SyncInterval: "30s", MaxAge: "1h"},
			},
			Maintenance: Maintenance{
				SelfHealing: SelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
				Cleanup:     MaintenanceCleanup{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotify{OnEnter: true, OnExit: true},
			},
			Limits: Limits{
				MaxBodySize:       "10MB",
				MaxActiveRequests: defaultMaxActiveRequests(),
				ReadTimeout:       "30s",
				WriteTimeout:      "30s",
				IdleTimeout:       "120s",
			},
			Compression: Compression{
				Enabled: true,
				Level:   5,
				Types: []string{
					"text/html",
					"text/css",
					"text/javascript",
					"application/json",
					"application/xml",
				},
			},
			RateLimit: RateLimit{
				Read:         RateLimitClass{Requests: 120, Window: 60},
				Write:        RateLimitClass{Requests: 10, Window: 60},
				Health:       RateLimitClass{Requests: 120, Window: 60},
				Strict:       RateLimitClass{Requests: 10, Window: 900},
				AuthFailures: RateLimitClass{Requests: 5, Window: 900},
				GlobalBurst:  240,
			},
			Logs: Logs{
				Level:    "",
				Defaults: LogDefaults{Rotate: "weekly,50MB", Keep: "none"},
				Remote: RemoteLogs{
					Loki:   RemoteLoki{Auth: RemoteLokiAuth{Type: "none"}, Labels: RemoteLogLabels{Service: paths.InternalName}, BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000},
					Syslog: RemoteSyslog{Transport: "udp", AppName: paths.InternalName, Facility: "user", TLS: RemoteSyslogTLS{VerifyPeer: boolPtr(true)}},
				},
				Access:   LogKind{Format: "apache", Rotate: "monthly"},
				Server:   LogKind{Format: "text"},
				Error:    LogKind{Format: "text"},
				Audit:    LogKind{Enabled: boolPtr(true), Format: "json", Rotate: "daily"},
				Security: LogKind{Format: "fail2ban"},
				Debug:    LogKind{Enabled: boolPtr(false), Format: "text"},
			},
			Cache: CacheConfig{
				Type:     "memory",
				Host:     "localhost",
				Port:     6379,
				PoolSize: 10,
				MinIdle:  2,
				Timeout:  "5s",
				Prefix:   "qurvynex:",
				TTL:      "1h",
			},
			TLS: TLS{
				Enabled:    false,
				MinVersion: "TLS1.2",
				LetsEncrypt: LetsEncryptTLS{
					Challenge: "http-01",
				},
			},
			SEO: SEO{
				TitleSeparator: " - ",
				OpenGraph:      SEOOpenGraph{Enabled: true, Type: "website"},
				Twitter:        SEOTwitter{Enabled: true, Card: "summary_large_image"},
				Sitemap:        Sitemap{MaxURLs: 50000},
				Feed:           Feed{MaxItems: 50},
			},
			GeoIP: GeoIP{
				DenyCountries:       []string{},
				AllowCountries:      []string{},
				UnknownBehavior:     "allow",
				TorBehavior:         "allow",
				Presets:             map[string][]string{},
				ContentRestrictions: map[string][]string{},
			},
			Scheduler: Scheduler{
				Timezone:      "America/New_York",
				CatchUpWindow: "1h",
				Tasks: map[string]SchedulerTaskYAML{
					"ip_block_cleanup":    {Schedule: "* * * * *", Enabled: true},
					"health_probe":        {Schedule: "@every 30s", Enabled: true},
					"cookie_key_rotation": {Schedule: "20 3 * * *", Enabled: true},
					"ssl_renewal":         {Schedule: "0 3 * * *", Enabled: true},
					"geoip_update":        {Schedule: "0 3 * * 0", Enabled: true},
					"public_ip_refresh":   {Schedule: "@every 12h", Enabled: true},
					"blocklist_update":    {Schedule: "0 4 * * *", Enabled: true, RetryOnFail: true, RetryDelay: "1h"},
					"database_check":      {Schedule: "@every 1m", Enabled: true},
					"keyserver_retry":     {Schedule: "@every 15m", Enabled: true},
					"cve_update":          {Schedule: "0 5 * * *", Enabled: true},
					"update_check":        {Schedule: "0 6 * * *", Enabled: true},
					"token_cleanup":       {Schedule: "@every 15m", Enabled: true},
					"security_cleanup":    {Schedule: "30 3 * * *", Enabled: true},
					"log_rotation":        {Schedule: "0 0 * * *", Enabled: true},
					"backup_daily":        {Schedule: "0 2 * * *", Enabled: true},
					"backup_hourly":       {Schedule: "@hourly", Enabled: false},
					"healthcheck_self":    {Schedule: "@every 5m", Enabled: true},
					"tor_health":          {Schedule: "@every 10m", Enabled: true},
					"i2p_health":          {Schedule: "@every 10m", Enabled: true},
				},
			},
			Metrics: Metrics{
				Enabled: true,
				Root:    MetricsRoot{Enabled: true},
				Auth: MetricsAuth{
					AllowUnauthenticated: false,
					Tokens: MetricsAuthTokens{
						Prometheus: "",
						Grafana:    "",
						Loki:       "",
					},
				},
				IncludeSystem:   true,
				IncludeRuntime:  true,
				DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
				SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
			},
			Backup: Backup{
				Encryption: BackupEncryption{Enabled: false},
				Retention: BackupRetention{
					MaxBackups:   1,
					KeepWeekly:   0,
					KeepMonthly:  0,
					KeepYearly:   0,
					MaxTotalSize: "10%",
				},
			},
			Restore: RestoreLimits{MaxArchiveSize: "20GB", MaxExpandedSize: "50GB", MaxFiles: 1000000, MaxPathLength: 4096},
			// AI.md PART 22 "Update Configuration": stable channel,
			// notify-only, no defer window.
			Update: Update{
				Branch:      "stable",
				AutoInstall: false,
				DeferDays:   0,
			},
			Security:      DefaultSecurity(),
			Notifications: DefaultNotifications(),
			I18N:          DefaultI18N(),
			Tor:           DefaultTor(),
			I2P:           DefaultI2P(),
			Tokens:        Tokens{MaxLinked: 25, CookieMaxAge: "1y", IdlePurgeDays: 0},
			Privacy: Privacy{
				Data: PrivacyData{
					StoredOnServer: true,
					Sharing: []PrivacyDataShare{
						{Condition: "analytics", When: "Tracking configured (tracking.type set) AND user consents", Data: "Page views, browser type, country; the provider also receives the visitor's IP address, because the visitor's browser contacts it"},
						{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
						{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
					},
				},
				Consent: PrivacyConsent{
					ShowUntilAcknowledged: true,
					Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
					MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
					PolicyURL:             "/server/privacy",
					PolicyText:            "Privacy Policy",
					PolicyVersion:         "1",
					ButtonsDecline:        "Decline",
					ButtonsAccept:         "I Agree",
					ShowPreferences:       true,
					PreferencesText:       "Manage Preferences",
				},
				Cookies: PrivacyCookies{
					PreferencesEnabled: true,
					AnalyticsEnabled:   true,
				},
				Retention: PrivacyRetention{
					ExportAvailable:   true,
					DeletionAvailable: true,
				},
			},
			Pages: Pages{
				Help: PageContent{MCP: ""},
				Contact: ContactPage{
					Enabled:          true,
					Captcha:          "simple",
					CaptchaSiteKey:   "",
					CaptchaSecretKey: "",
					SuccessMessage:   "Thank you for your message. We'll respond soon.",
					Antispam: ContactAntispam{
						Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, ReviewMinSeconds: 2, ReviewMaxSeconds: 900,
						PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10,
						RejectMarkup: true, Strikes: 3, BanHours: 24, DuplicateWindowHours: 24,
					},
				},
			},
		},
		Web: Web{
			CORS: CORS{Policy: "*"},
			CSRF: CSRF{Enabled: true, Secure: "auto"},
			// Dark is the required default per AI.md PART 16's "Three
			// Required Themes" table (Dark: Default = YES, Auto: No).
			UI:       WebUI{Theme: "dark"},
			HSTS:     DefaultHSTS(),
			Headers:  DefaultHeaders(),
			CSP:      DefaultCSP(),
			Reports:  DefaultReports(),
			Robots:   DefaultRobots(),
			Security: DefaultWebSecurity(),
			LLMs:     DefaultLLMs(),
		},
		Data: Data{
			CVE:   CVEData{Source: "https://services.nvd.nist.gov/rest/json/cves/2.0", FilterByCPE: false},
			Trivy: TrivyData{Enabled: false, Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
	}
}

// Load reads server.yml from path. If the file does not exist, it returns
// Default(dbPath) without writing anything — callers decide when to persist
// a first-run config via Save.
func Load(path, dbPath string) (*Config, error) {
	data, warningLocations, err := readMergedConfigWithLocations(path)
	if err != nil {
		return nil, err
	}
	baseData, baseErr := os.ReadFile(path)
	if baseErr != nil && !os.IsNotExist(baseErr) {
		log.Printf("config: ignoring unreadable server.yml %s: %v", path, baseErr)
		baseData, baseErr = nil, os.ErrNotExist
	}
	cfg := Default(dbPath)
	cfg.firstRun = os.IsNotExist(baseErr)
	var legacy Config
	if baseErr == nil {
		if err := yaml.Unmarshal(baseData, &legacy); err != nil {
			log.Printf("config: ignoring invalid server.yml %s: %v", path, err)
			legacy = Config{}
		}
	}
	legacyToken, legacyKey := legacy.Server.Token, legacy.Server.Security.EncryptionKey
	if err := yaml.Unmarshal(data, cfg); err != nil {
		logConfigDecodeError(path, err, warningLocations)
	}
	var addressProbe struct {
		Server struct {
			Address *string `yaml:"address"`
			Listen  *string `yaml:"listen"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &addressProbe); err != nil {
		addressProbe = struct {
			Server struct {
				Address *string `yaml:"address"`
				Listen  *string `yaml:"listen"`
			} `yaml:"server"`
		}{}
	}
	if addressProbe.Server.Address == nil && addressProbe.Server.Listen != nil {
		cfg.Server.Listen = *addressProbe.Server.Listen
	}
	cfg.Web.CSP.ModeExplicit = cspModeIsExplicit(data)
	secretsPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	secretData, secretErr := os.ReadFile(secretsPath)
	if secretErr != nil && !os.IsNotExist(secretErr) {
		log.Printf("ERROR: config: secrets file %s line 1 is unavailable: %v", secretsPath, secretErr)
		cfg.secretsUnreadable = true
	}
	secretToken, secretKey, secretCVEAPIKey := "", "", ""
	if secretErr == nil {
		secretData, secretLocations := validateConfigLayer(data, secretData, secretsPath)
		var secretValues Config
		if err := yaml.Unmarshal(secretData, &secretValues); err != nil {
			log.Printf("ERROR: config: secrets file %s is invalid: %v", secretsPath, err)
			cfg.secretsUnreadable = true
		} else {
			secretToken = secretValues.Server.Token
			secretKey = secretValues.Server.Security.EncryptionKey
			secretCVEAPIKey = secretValues.Data.CVE.APIKey
			merged, mergeErr := mergeYAML(data, secretData)
			if mergeErr != nil {
				log.Printf("ERROR: config: secrets file %s line 1 cannot be merged: %v", secretsPath, mergeErr)
				cfg.secretsUnreadable = true
			} else {
				cfg = Default(dbPath)
				if err := yaml.Unmarshal(merged, cfg); err != nil {
					log.Printf("ERROR: config: secrets file %s is invalid: %v", secretsPath, err)
					cfg = Default(dbPath)
					cfg.secretsUnreadable = true
				} else {
					mergeSettingLocations(warningLocations, secretLocations)
					cfg.Web.CSP.ModeExplicit = cspModeIsExplicit(data)
				}
			}
		}
	}
	if cfg.secretsUnreadable {
		clearConfigSecrets(cfg)
	}
	if strings.HasPrefix(cfg.Server.Backup.EncryptionPassword, dnsCredentialPrefix) {
		key, keyErr := DecodeEncryptionKey(cfg)
		if keyErr != nil {
			return nil, fmt.Errorf("config: backup password requires a valid encryption key")
		}
		plain, decryptErr := decryptDNSCredential(key, cfg.Server.Backup.EncryptionPassword)
		if decryptErr != nil {
			return nil, fmt.Errorf("config: encrypted scheduled-backup password is invalid")
		}
		cfg.Server.Backup.EncryptionPassword = plain
	}
	needsMigration := false
	if secretToken == "" && legacyToken != "" {
		cfg.Server.Token = legacyToken
		needsMigration = true
	}
	if secretKey == "" && legacyKey != "" {
		cfg.Server.Security.EncryptionKey = legacyKey
		needsMigration = true
	}
	if legacy.Data.CVE.APIKey != "" {
		if secretCVEAPIKey == "" {
			cfg.Data.CVE.APIKey = legacy.Data.CVE.APIKey
		}
		needsMigration = true
	}
	if needsMigration && !cfg.secretsUnreadable {
		migration := &Config{}
		if secretToken == "" {
			migration.Server.Token = legacyToken
		}
		if secretKey == "" {
			migration.Server.Security.EncryptionKey = legacyKey
		}
		if secretCVEAPIKey != "" {
			migration.Data.CVE.APIKey = secretCVEAPIKey
		} else if legacy.Data.CVE.APIKey != "" {
			migration.Data.CVE.APIKey = legacy.Data.CVE.APIKey
		}
		if err := SaveSecrets(path, migration); err != nil {
			return nil, fmt.Errorf("config: migrate secrets: %w", err)
		}
		if err := removeMigratedSecrets(path, migration); err != nil {
			return nil, fmt.Errorf("config: remove migrated secrets: %w", err)
		}
	}
	cfg.serverTokenInvalid = cfg.Server.Token != "" && !validGeneratedToken(cfg.Server.Token, "adm")
	if cfg.Web.UI.Theme == "" {
		cfg.Web.UI.Theme = "dark"
	}
	if document, parseErr := parseConfigDocument(data); parseErr == nil {
		cfg.Server.Cache.tlsSkipVerifySet = yamlPathValue(document.Content[0], "server.cache.tls_skip_verify") != nil
		cfg.Server.I2P.EnabledExplicit = yamlPathValue(document.Content[0], "i2p.enabled") != nil || yamlPathValue(document.Content[0], "server.i2p.enabled") != nil
		cfg.databaseURLConfigured = yamlPathValue(document.Content[0], "server.database.url") != nil
		cfg.cacheURLConfigured = yamlPathValue(document.Content[0], "server.cache.url") != nil
	}
	if secretErr == nil {
		if document, parseErr := parseConfigDocument(secretData); parseErr == nil {
			cfg.databaseURLConfigured = cfg.databaseURLConfigured || yamlPathValue(document.Content[0], "server.database.url") != nil
			cfg.cacheURLConfigured = cfg.cacheURLConfigured || yamlPathValue(document.Content[0], "server.cache.url") != nil
		}
	}
	ApplyConnectionEnvironment(cfg)
	cfg.Server.Database.configDir = filepath.Dir(path)
	cfg.warningLocations = warningLocations
	cfg.saveLocations = make(map[string]SettingLocation, len(warningLocations))
	for key, location := range warningLocations {
		cfg.saveLocations[key] = location
	}
	cfg.saveSnapshot, err = yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot loaded settings: %w", err)
	}
	return cfg, nil
}

func logConfigDecodeError(fallbackFile string, decodeErr error, locations map[string]SettingLocation) {
	var typeErr *yaml.TypeError
	if !errors.As(decodeErr, &typeErr) {
		log.Printf("config: invalid configuration in %s: %v; using defaults", fallbackFile, decodeErr)
		return
	}
	for _, message := range typeErr.Errors {
		line := configDecodeErrorLine(message)
		key, location := "", SettingLocation{}
		for candidate, candidateLocation := range locations {
			if candidateLocation.Line == line && len(candidate) > len(key) {
				key, location = candidate, candidateLocation
			}
		}
		if location.File == "" {
			location = SettingLocation{File: fallbackFile, Line: line}
		}
		if key == "" {
			log.Printf("config: invalid value in %s line %d: %s; using its default", location.File, line, message)
			continue
		}
		log.Printf("config: invalid value in %s line %d key %s; using its default", location.File, location.Line, key)
	}
}

func configDecodeErrorLine(message string) int {
	lineMarker := strings.Index(message, "line ")
	if lineMarker < 0 {
		return 0
	}
	start := lineMarker + len("line ")
	end := strings.IndexByte(message[start:], ':')
	if end < 0 {
		return 0
	}
	line, _ := strconv.Atoi(message[start : start+end])
	return line
}

// readMergedConfig reads server.yml, ordered server.d drop-ins, then secrets.yml.
// ReadMergedYAML returns the effective YAML from server.yml, server.d drop-ins,
// and secrets.yml without applying environment overrides or migrations.
func ReadMergedYAML(path string) ([]byte, error) {
	data, _, err := readMergedConfigWithLocations(path)
	if err != nil {
		return nil, err
	}
	secretData, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		return data, nil
	}
	secretPath := filepath.Join(filepath.Dir(path), "secrets.yml")
	secretData, _ = validateConfigLayer(data, secretData, secretPath)
	var secrets any
	if yaml.Unmarshal(secretData, &secrets) != nil {
		return data, nil
	}
	merged, err := mergeYAML(data, secretData)
	if err != nil {
		return data, nil
	}
	return merged, nil
}

func readMergedConfigWithLocations(path string) ([]byte, map[string]SettingLocation, error) {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		log.Printf("config: ignoring unreadable server.yml %s: %v", path, err)
		data = []byte("{}\n")
	}
	if err != nil {
		data = []byte("{}\n")
	}
	if _, err := parseConfigDocument(data); err != nil {
		log.Printf("config: ignoring invalid server.yml %s: %v", path, err)
		data = []byte("{}\n")
	}
	data, locations := validateConfigLayer([]byte("{}\n"), data, path)
	data = migrateConfigLayerInMemory(data)
	warnUnknownConfigLayer(data, path)
	configDir := filepath.Dir(path)
	dropDir := filepath.Join(configDir, "server.d")
	if _, err := os.Stat(dropDir); os.IsNotExist(err) {
		legacyDir := filepath.Join(configDir, "yaml.d")
		if _, legacyErr := os.Stat(legacyDir); legacyErr == nil {
			dropDir = legacyDir
			if !legacyAreaMigrationWriteFailed.Load() {
				log.Printf("config: using legacy yaml.d as server.d because the configuration directory is read-only: %s", legacyDir)
			}
		}
	} else if _, legacyErr := os.Stat(filepath.Join(configDir, "yaml.d")); legacyErr == nil {
		if !legacyAreaMigrationWriteFailed.Load() {
			log.Printf("config: ignoring legacy yaml.d because server.d exists: %s", configDir)
		}
	}
	entries, err := os.ReadDir(dropDir)
	if err != nil && !os.IsNotExist(err) {
		log.Printf("config: ignoring unreadable drop-in directory %s: %v", dropDir, err)
	}
	merged := data
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		candidate := filepath.Join(dropDir, name)
		info, statErr := os.Stat(candidate)
		if statErr != nil {
			log.Printf("config: ignoring unreadable drop-in %s: %v", candidate, statErr)
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		real, realErr := filepath.EvalSymlinks(candidate)
		if realErr != nil {
			log.Printf("config: ignoring unresolvable drop-in %s: %v", candidate, realErr)
			continue
		}
		realDir, dirErr := filepath.EvalSymlinks(dropDir)
		if dirErr != nil {
			log.Printf("config: ignoring drop-in %s: %v", candidate, dirErr)
			continue
		}
		rel, relErr := filepath.Rel(realDir, real)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		part, readErr := os.ReadFile(candidate)
		if readErr != nil {
			log.Printf("config: ignoring unreadable drop-in %s: %v", candidate, readErr)
			continue
		}
		if _, parseErr := parseConfigDocument(part); parseErr != nil {
			log.Printf("config: ignoring invalid drop-in %s: %v", candidate, parseErr)
			continue
		}
		part, partLocations := validateConfigLayer(merged, part, candidate)
		part = migrateConfigLayerInMemory(part)
		warnUnknownConfigLayer(part, candidate)
		merged, err = mergeYAML(merged, part)
		if err != nil {
			log.Printf("config: ignoring unmergeable drop-in %s: %v", candidate, err)
			continue
		}
		mergeSettingLocations(locations, partLocations)
	}
	if legacyAreaMigrationWriteFailed.Load() && legacyAreaFallbackWarningLogged.CompareAndSwap(false, true) {
		log.Printf("config: legacy settings could not be rewritten; canonical values are being used in memory for this start")
	}
	return merged, locations, nil
}

var unknownConfigWarnings sync.Map

func warnUnknownConfigLayer(data []byte, file string) {
	document, err := parseConfigDocument(data)
	if err != nil {
		return
	}
	root := cloneYAMLNode(document.Content[0])
	moveCanonicalSectionsToServer(root)
	var inspect func(reflect.Type, *yaml.Node, string)
	inspect = func(kind reflect.Type, node *yaml.Node, prefix string) {
		for kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		switch kind.Kind() {
		case reflect.Struct:
			if node.Kind != yaml.MappingNode {
				return
			}
			if kind == reflect.TypeOf(Scheduler{}) {
				pathPrefix := prefix
				if pathPrefix == "server.scheduler" {
					pathPrefix = "scheduler"
				}
				for index := 0; index+1 < len(node.Content); index += 2 {
					key, value := node.Content[index].Value, node.Content[index+1]
					fullPath := key
					if pathPrefix != "" {
						fullPath = pathPrefix + "." + key
					}
					switch key {
					case "timezone", "catch_up_window":
						inspect(reflect.TypeOf(""), value, fullPath)
					default:
						if _, known := Default("").Server.Scheduler.Tasks[key]; !known {
							warnUnknownConfigKey(fullPath, file)
							continue
						}
						inspect(reflect.TypeOf(SchedulerTaskYAML{}), value, fullPath)
					}
				}
				return
			}
			if implementsConfigYAMLDecoder(kind) {
				return
			}
			fields := make(map[string]reflect.Type, kind.NumField())
			for index := 0; index < kind.NumField(); index++ {
				field := kind.Field(index)
				if field.PkgPath != "" {
					continue
				}
				tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if tag == "-" {
					continue
				}
				if tag == "" {
					tag = strings.ToLower(field.Name)
				}
				fields[tag] = field.Type
			}
			for index := 0; index+1 < len(node.Content); index += 2 {
				key, value := node.Content[index].Value, node.Content[index+1]
				fieldType, ok := fields[key]
				fullPath := key
				if prefix != "" {
					fullPath = prefix + "." + key
				}
				if !ok {
					warnUnknownConfigKey(fullPath, file)
					continue
				}
				inspect(fieldType, value, fullPath)
			}
		case reflect.Map:
			for index := 0; index+1 < len(node.Content); index += 2 {
				key := node.Content[index].Value
				fullPath := key
				if prefix != "" {
					fullPath = prefix + "." + key
				}
				inspect(kind.Elem(), node.Content[index+1], fullPath)
			}
		case reflect.Slice, reflect.Array:
			if node.Kind != yaml.SequenceNode {
				return
			}
			for index, value := range node.Content {
				inspect(kind.Elem(), value, prefix+"["+strconv.Itoa(index)+"]")
			}
		}
	}
	inspect(reflect.TypeOf(configAlias{}), root, "")
}

type configYAMLDecoder interface {
	UnmarshalYAML(*yaml.Node) error
}

var configYAMLDecoderType = reflect.TypeOf((*configYAMLDecoder)(nil)).Elem()

func implementsConfigYAMLDecoder(kind reflect.Type) bool {
	return reflect.PointerTo(kind).Implements(configYAMLDecoderType) || kind.Implements(configYAMLDecoderType)
}

func warnUnknownConfigKey(key, file string) {
	if _, loaded := unknownConfigWarnings.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	log.Printf("config: ignoring unknown setting %s in %s", key, filepath.Base(file))
}

func migrateConfigLayerInMemory(data []byte) []byte {
	document, err := parseConfigDocument(data)
	if err != nil || !migrateLegacyConfig(document.Content[0]) {
		return data
	}
	canonical, err := encodeYAML(document)
	if err != nil {
		return data
	}
	return canonical
}

func parseConfigDocument(data []byte) (*yaml.Node, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}, nil
	}
	if document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("configuration root must be a mapping")
	}
	if err := validateConfigNode(document.Content[0]); err != nil {
		return nil, err
	}
	return &document, nil
}

func removeMigratedSecrets(path string, migrated *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	document, err := parseConfigDocument(data)
	if err != nil {
		return err
	}
	root := document.Content[0]
	server := yamlMapValue(root, "server")
	if server != nil && migrated.Server.Token != "" {
		yamlRemoveMapKey(server, "token")
	}
	if migrated.Server.Security.EncryptionKey != "" {
		removeYAMLPath(root, "security.encryption_key")
		removeYAMLPath(root, "server.security.encryption_key")
	}
	if connectionHasCredentials(migrated.Server.Database.URL) {
		removeYAMLPath(root, "db.url")
		removeYAMLPath(root, "server.database.url")
	}
	if migrated.Server.Database.Token != "" {
		removeYAMLPath(root, "db.token")
		removeYAMLPath(root, "server.database.token")
	}
	if connectionHasCredentials(migrated.Server.Cache.URL) {
		removeYAMLPath(root, "cache.url")
		removeYAMLPath(root, "server.cache.url")
	}
	if migrated.Data.CVE.APIKey != "" {
		if data := yamlMapValue(root, "data"); data != nil {
			if cve := yamlMapValue(data, "cve"); cve != nil {
				yamlRemoveMapKey(cve, "api_key")
				if len(cve.Content) == 0 {
					yamlRemoveMapKey(data, "cve")
				}
			}
			if len(data.Content) == 0 {
				yamlRemoveMapKey(root, "data")
			}
		}
	}
	var output strings.Builder
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return writeAtomic(path, []byte(strings.TrimRight(output.String(), "\n")+"\n"), 0o600)
}

func yamlMapValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key && mapping.Content[i+1].Kind == yaml.MappingNode {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func yamlRemoveMapKey(mapping *yaml.Node, key string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			return
		}
	}
}

func validateConfigNode(node *yaml.Node) error {
	if node.Tag == "!!null" {
		return errors.New("explicit null values are not allowed")
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if _, exists := seen[key.Value]; exists {
				return fmt.Errorf("duplicate key %q", key.Value)
			}
			seen[key.Value] = struct{}{}
			if err := validateConfigNode(node.Content[i+1]); err != nil {
				return fmt.Errorf("key %q: %w", key.Value, err)
			}
		}
	} else {
		for _, child := range node.Content {
			if err := validateConfigNode(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func mergeYAML(base, overlay []byte) ([]byte, error) {
	left, err := parseConfigDocument(base)
	if err != nil {
		return nil, err
	}
	right, err := parseConfigDocument(overlay)
	if err != nil {
		return nil, err
	}
	migrateLegacySectionsToCanonical(left.Content[0])
	migrateLegacySectionsToCanonical(right.Content[0])
	mergeYAMLNode(left.Content[0], right.Content[0])
	var output strings.Builder
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(left); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return []byte(output.String()), nil
}

func mergeYAMLNode(base, overlay *yaml.Node) {
	for i := 0; i+1 < len(overlay.Content); i += 2 {
		key, value := overlay.Content[i], overlay.Content[i+1]
		found := -1
		for j := 0; j+1 < len(base.Content); j += 2 {
			if base.Content[j].Value == key.Value {
				found = j + 1
				break
			}
		}
		if found >= 0 && base.Content[found].Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeYAMLNode(base.Content[found], value)
			continue
		}
		copyKey, copyValue := *key, *value
		if found >= 0 {
			base.Content[found] = &copyValue
		} else {
			base.Content = append(base.Content, &copyKey, &copyValue)
		}
	}
}

// EnforcePrivatePaths creates the private config and data trees and applies
// their platform-specific permissions before any configuration is read.
func EnforcePrivatePaths(configDir string, dataDirs ...string) error {
	configDir = filepath.Clean(configDir)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("config: create private directory %s: %w", configDir, err)
	}
	if err := enforcePrivateMode(configDir, 0o700); err != nil {
		return fmt.Errorf("config: secure private directory %s: %w", configDir, err)
	}
	privateRoots := make([]string, 0, 8)
	for _, name := range []string{"html", "ssl", "tor", "i2p"} {
		root := filepath.Join(configDir, name)
		if err := os.MkdirAll(root, 0o700); err != nil {
			return fmt.Errorf("config: create private directory %s: %w", root, err)
		}
		privateRoots = append(privateRoots, root)
	}
	for _, name := range []string{"server.d", "yaml.d"} {
		root := filepath.Join(configDir, name)
		if _, err := os.Lstat(root); err == nil {
			if err := enforcePrivateMode(root, 0o700); err != nil {
				return fmt.Errorf("config: secure private directory %s: %w", root, err)
			}
			privateRoots = append(privateRoots, root)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("config: inspect private directory %s: %w", root, err)
		}
	}
	for _, dataDir := range dataDirs {
		if dataDir == "" {
			continue
		}
		for _, name := range []string{"security", "tor", "assets"} {
			root := filepath.Join(dataDir, name)
			if err := os.MkdirAll(root, 0o700); err != nil {
				return fmt.Errorf("config: create private directory %s: %w", root, err)
			}
			privateRoots = append(privateRoots, root)
		}
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		path := filepath.Join(configDir, name)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("config: inspect private file %s: %w", path, err)
		}
		if err := enforcePrivateMode(path, 0o600); err != nil {
			return fmt.Errorf("config: secure private file %s: %w", path, err)
		}
	}
	for _, root := range privateRoots {
		if err := enforcePrivateTree(root); err != nil {
			return fmt.Errorf("config: secure private directory %s: %w", root, err)
		}
	}
	for _, root := range append([]string{configDir}, privateRoots...) {
		if err := paths.EnforcePrivateACL(root); err != nil {
			return fmt.Errorf("config: secure private ACL %s: %w", root, err)
		}
	}
	return nil
}

func enforcePrivateTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, target)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return fmt.Errorf("symlink escapes private directory: %s", path)
			}
			info, err = os.Stat(path)
			if err != nil {
				return err
			}
		}
		perm := os.FileMode(0o600)
		if info.IsDir() {
			perm = 0o700
		}
		return enforcePrivateMode(path, perm)
	})
}

// PeekServerSettings reads the startup listener settings before the full
// configuration is loaded.
func PeekServerSettings(path string) (address, port string, err error) {
	address, port, _, err = PeekServerStartupSettings(path)
	return address, port, err
}

// PeekServerBaseURL reads the configured external path prefix without loading
// secrets or applying migrations.
func PeekServerBaseURL(path string) string {
	data, _, err := readMergedConfigWithLocations(path)
	if err != nil {
		return ""
	}
	var probe struct {
		Server struct {
			BaseURL string `yaml:"baseurl"`
		} `yaml:"server"`
	}
	if yaml.Unmarshal(data, &probe) != nil {
		return ""
	}
	return strings.TrimSpace(probe.Server.BaseURL)
}

// PeekServerTLSEnabled loads the merged configuration to read the TLS listener
// toggle, which the startup-only listener peek is not allowed to inspect.
func PeekServerTLSEnabled(path string) bool {
	cfg, err := Load(path, "")
	if err != nil {
		return false
	}
	return cfg.Server.TLS.Enabled
}

// PeekServerStartupSettings reads only the startup-only listener and
// daemonize values from server.yml and ordered server.d drop-ins.
func PeekServerStartupSettings(path string) (address, port string, daemonize bool, err error) {
	probe := peekServerStartupProbe(path)
	if probe.Server.Address != nil {
		address = *probe.Server.Address
	} else if probe.Server.Listen != nil {
		address = *probe.Server.Listen
	}
	if probe.Server.Port != nil {
		port = *probe.Server.Port
	}
	if probe.Server.Daemonize != nil {
		daemonize = *probe.Server.Daemonize
	}
	return strings.TrimSpace(address), strings.TrimSpace(port), daemonize, nil
}

// PeekDirectorySettings reads only the four startup directory overrides
// needed before the staged-update check.
func PeekDirectorySettings(path string) (dataDir, logDir, cacheDir, backupDir string) {
	probe := peekServerStartupProbe(path)
	if probe.Data.Dir != nil {
		dataDir = strings.TrimSpace(*probe.Data.Dir)
	}
	if probe.Log.Dir != nil {
		logDir = strings.TrimSpace(*probe.Log.Dir)
	}
	if probe.Cache.Dir != nil {
		cacheDir = strings.TrimSpace(*probe.Cache.Dir)
	}
	if probe.Backup.Dir != nil {
		backupDir = strings.TrimSpace(*probe.Backup.Dir)
	}
	return
}

// PeekServerDefaultLanguage reads only the configured CLI output language.
// It does not load or migrate secrets, so immediate operator commands can
// honor the language setting without changing configuration files.
func PeekServerDefaultLanguage(path string) string {
	probe := peekServerStartupProbe(path)
	if probe.Server.I18N.DefaultLanguage == nil {
		return ""
	}
	return strings.TrimSpace(*probe.Server.I18N.DefaultLanguage)
}

type startupProbe struct {
	SSL struct {
		LetsEncrypt struct {
			DNSCredentials map[string]string `yaml:"dns_credentials"`
		} `yaml:"letsencrypt"`
	} `yaml:"ssl"`
	Data struct {
		Dir *string `yaml:"dir"`
	} `yaml:"data"`
	Log struct {
		Dir *string `yaml:"dir"`
	} `yaml:"log"`
	Cache struct {
		Dir *string `yaml:"dir"`
	} `yaml:"cache"`
	Backup struct {
		Dir *string `yaml:"dir"`
	} `yaml:"backup"`
	Server struct {
		SSL struct {
			LetsEncrypt struct {
				DNSCredentials map[string]string `yaml:"dns_credentials"`
			} `yaml:"letsencrypt"`
		} `yaml:"ssl"`
		Address       *string `yaml:"address"`
		Listen        *string `yaml:"listen"`
		Port          *string `yaml:"port"`
		Daemonize     *bool   `yaml:"daemonize"`
		PIDFile       *bool   `yaml:"pid"`
		LegacyPIDFile *bool   `yaml:"pidfile"`
		I18N          struct {
			DefaultLanguage *string `yaml:"default_language"`
		} `yaml:"i18n"`
		Logs struct {
			Audit struct {
				Group    *string `yaml:"group"`
				Filename *string `yaml:"filename"`
			} `yaml:"audit"`
		} `yaml:"logs"`
	} `yaml:"server"`
}

func peekServerStartupProbe(path string) startupProbe {
	files := []string{path}
	dropDir := configDropInDirectory(filepath.Dir(path))
	entries, readErr := os.ReadDir(dropDir)
	if readErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") && (filepath.Ext(entry.Name()) == ".yml" || filepath.Ext(entry.Name()) == ".yaml") {
				files = append(files, filepath.Join(dropDir, entry.Name()))
			}
		}
	}
	probe := startupProbe{}
	for _, file := range files {
		data, fileErr := os.ReadFile(file)
		if fileErr != nil {
			continue
		}
		var overlay startupProbe
		if yaml.Unmarshal(data, &overlay) != nil {
			continue
		}
		if overlay.Server.SSL.LetsEncrypt.DNSCredentials != nil {
			if probe.Server.SSL.LetsEncrypt.DNSCredentials == nil {
				probe.Server.SSL.LetsEncrypt.DNSCredentials = make(map[string]string)
			}
			for name, value := range overlay.Server.SSL.LetsEncrypt.DNSCredentials {
				if strings.TrimSpace(value) != "" {
					probe.Server.SSL.LetsEncrypt.DNSCredentials[name] = value
				}
			}
		}
		if overlay.SSL.LetsEncrypt.DNSCredentials != nil {
			if probe.Server.SSL.LetsEncrypt.DNSCredentials == nil {
				probe.Server.SSL.LetsEncrypt.DNSCredentials = make(map[string]string)
			}
			for name, value := range overlay.SSL.LetsEncrypt.DNSCredentials {
				if strings.TrimSpace(value) != "" {
					probe.Server.SSL.LetsEncrypt.DNSCredentials[name] = value
				}
			}
		}
		if overlay.Server.Address != nil {
			probe.Server.Address = overlay.Server.Address
			probe.Server.Listen = nil
		} else if overlay.Server.Listen != nil {
			probe.Server.Listen = overlay.Server.Listen
			probe.Server.Address = nil
		}
		if overlay.Data.Dir != nil {
			probe.Data.Dir = overlay.Data.Dir
		}
		if overlay.Log.Dir != nil {
			probe.Log.Dir = overlay.Log.Dir
		}
		if overlay.Cache.Dir != nil {
			probe.Cache.Dir = overlay.Cache.Dir
		}
		if overlay.Backup.Dir != nil {
			probe.Backup.Dir = overlay.Backup.Dir
		}
		if overlay.Server.Port != nil {
			probe.Server.Port = overlay.Server.Port
		}
		if overlay.Server.Daemonize != nil {
			probe.Server.Daemonize = overlay.Server.Daemonize
		}
		if overlay.Server.PIDFile != nil {
			probe.Server.PIDFile = overlay.Server.PIDFile
		} else if overlay.Server.LegacyPIDFile != nil {
			probe.Server.PIDFile = overlay.Server.LegacyPIDFile
		}
		if overlay.Server.I18N.DefaultLanguage != nil {
			probe.Server.I18N.DefaultLanguage = overlay.Server.I18N.DefaultLanguage
		}
		if overlay.Server.Logs.Audit.Group != nil {
			probe.Server.Logs.Audit.Group = overlay.Server.Logs.Audit.Group
		}
		if overlay.Server.Logs.Audit.Filename != nil {
			probe.Server.Logs.Audit.Filename = overlay.Server.Logs.Audit.Filename
		}
	}
	return probe
}

// PeekServerPIDFile reads only the early startup PID-file setting from the
// merged server.yml and server.d view. The default is enabled.
func PeekServerPIDFile(path string) bool {
	probe := peekServerStartupProbe(path)
	if probe.Server.PIDFile == nil {
		return true
	}
	return *probe.Server.PIDFile
}

// PeekServerPort remains a narrow convenience for callers that need only
// the port; startup uses PeekServerStartupSettings for all early settings.
func PeekServerPort(path string) (string, error) {
	_, port, err := PeekServerSettings(path)
	return port, err
}

// cspModeExplicitProbe re-decodes just `web.csp.mode` as a pointer so a
// key the operator actually wrote can be told apart from the default
// Default() supplies.
type cspModeExplicitProbe struct {
	Web struct {
		CSP struct {
			Mode *string `yaml:"mode"`
		} `yaml:"csp"`
	} `yaml:"web"`
}

// cspModeIsExplicit reports whether the config file itself sets
// `web.csp.mode`. AI.md PART 11 "Report-Only Mode" auto-applies
// report-only in development "unless `mode: enforce` set explicitly", so
// the enforcing default alone must not defeat the downgrade.
func cspModeIsExplicit(data []byte) bool {
	var probe cspModeExplicitProbe
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return false
	}
	return probe.Web.CSP.Mode != nil
}

// Save writes cfg to path as server.yml, creating parent directories as
// needed.
//
// The write is atomic: the new content goes to a temporary file in the
// same directory and is renamed over path only once it is completely
// written and fsync'd. A crash or full disk part-way through an in-place
// truncate-and-write would leave the server with invalid configuration.
func Save(path string, cfg *Config) (resultErr error) {
	if err := validatePrivacyForSave(cfg.Server.Privacy); err != nil {
		return err
	}
	if err := ValidateTracking(cfg.Server.Tracking); err != nil {
		return fmt.Errorf("config: invalid server.tracking configuration: %w", err)
	}
	if len(cfg.saveSnapshot) > 0 {
		_, statErr := os.Stat(path)
		if !cfg.firstRun || statErr == nil {
			return saveChangedConfig(path, cfg)
		}
		if !os.IsNotExist(statErr) {
			return fmt.Errorf("config: inspect first-run settings source %s: %w", path, statErr)
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("config: create dir for %s: %w", path, err)
	}
	if cfg.Server.Token != "" || cfg.Server.Security.EncryptionKey != "" || cfg.Server.Database.Token != "" || cfg.Server.Database.Password != "" || cfg.Server.Cache.Password != "" || cfg.Server.Notifications.Email.SMTP.Password != "" || cfg.Server.Backup.EncryptionPassword != "" || cfg.Server.Metrics.Auth.Tokens.Prometheus != "" || cfg.Server.Metrics.Auth.Tokens.Grafana != "" || cfg.Server.Metrics.Auth.Tokens.Loki != "" || cfg.Server.Logs.Remote.Loki.Auth.BearerToken != "" || cfg.Server.Logs.Remote.Loki.Auth.Username != "" || cfg.Server.Logs.Remote.Loki.Auth.Password != "" || cfg.Data.CVE.APIKey != "" || len(cfg.Server.TLS.LetsEncrypt.DNSCredentials) > 0 || hasWebhookCredentials(cfg) || hasPersistedWebhookCredentials(path) || hasPersistedRemoteLokiCredentials(path) || ((!cfg.databaseURLEnv || cfg.databaseURLSeeded) && connectionHasCredentials(cfg.Server.Database.URL)) || ((!cfg.cacheURLEnv || cfg.cacheURLSeeded) && connectionHasCredentials(cfg.Server.Cache.URL)) {
		if err := SaveSecrets(path, cfg); err != nil {
			return err
		}
	}
	var indented strings.Builder
	enc := yaml.NewEncoder(&indented)
	enc.SetIndent(2)
	fileConfig := *cfg
	fileConfig.Server.Token = ""
	fileConfig.Server.Security.EncryptionKey = ""
	fileConfig.Server.Backup.EncryptionPassword = ""
	fileConfig.Server.Database.Token = ""
	fileConfig.Server.Database.Password = ""
	fileConfig.Server.Cache.Password = ""
	fileConfig.Server.Notifications.Email.SMTP.Password = ""
	fileConfig.Server.Metrics.Auth.Tokens.Prometheus = ""
	fileConfig.Server.Metrics.Auth.Tokens.Grafana = ""
	fileConfig.Server.Metrics.Auth.Tokens.Loki = ""
	fileConfig.Server.Logs.Remote.Loki.Auth.BearerToken = ""
	fileConfig.Server.Logs.Remote.Loki.Auth.Username = ""
	fileConfig.Server.Logs.Remote.Loki.Auth.Password = ""
	fileConfig.Server.TLS.LetsEncrypt.DNSCredentials = map[string]string{}
	for name, value := range cfg.Server.TLS.LetsEncrypt.DNSCredentials {
		if IsDNSKeyFileCredential(name) {
			fileConfig.Server.TLS.LetsEncrypt.DNSCredentials[name] = value
		}
	}
	if len(fileConfig.Server.TLS.LetsEncrypt.DNSCredentials) == 0 {
		fileConfig.Server.TLS.LetsEncrypt.DNSCredentials = nil
	}
	fileConfig.Data.CVE.APIKey = ""
	fileConfig.Server.Contact.Admin = configFileContactRecipient(fileConfig.Server.Contact.Admin)
	fileConfig.Server.Contact.General = configFileContactRecipient(fileConfig.Server.Contact.General)
	fileConfig.Server.Contact.Security = configFileContactRecipient(fileConfig.Server.Contact.Security)
	fileConfig.Server.Contact.Abuse = configFileContactRecipient(fileConfig.Server.Contact.Abuse)
	if cfg.databaseURLEnv && !cfg.databaseURLSeeded || connectionHasCredentials(cfg.Server.Database.URL) {
		fileConfig.Server.Database.URL = ""
	}
	if cfg.cacheURLEnv && !cfg.cacheURLSeeded || connectionHasCredentials(cfg.Server.Cache.URL) {
		fileConfig.Server.Cache.URL = ""
	}
	if err := enc.Encode(&fileConfig); err != nil {
		return fmt.Errorf("config: marshal: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("config: marshal: %w", err)
	}
	document, err := parseConfigDocument([]byte(indented.String()))
	if err != nil {
		return fmt.Errorf("config: parse generated settings: %w", err)
	}
	moveServerSectionsToCanonical(document.Content[0])
	data, err := encodeYAML(document)
	if err != nil {
		return fmt.Errorf("config: encode canonical settings: %w", err)
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		data = append([]byte(serverConfigHeader), data...)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("config: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err := os.Remove(tmpName); err != nil && !os.IsNotExist(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("config: remove temporary file %s: %w", tmpName, err))
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("config: sync %s: %w", tmpName, errors.Join(err, tmp.Close()))
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("config: replace %s: %w", path, err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		return err
	}
	return MigrateAreaFiles(path)
}

// SaveSecrets atomically writes the server-generated credentials to the
// private secrets.yml file beside server.yml.
func SaveSecrets(configPath string, cfg *Config) error {
	return saveSecretsFile(configPath, filepath.Join(filepath.Dir(configPath), "secrets.yml"), cfg)
}

// StageSecrets atomically writes the candidate credentials to secrets.yml.new
// while leaving secrets.yml active until the caller commits its database row.
func StageSecrets(configPath string, cfg *Config) error {
	return saveSecretsFile(configPath, filepath.Join(filepath.Dir(configPath), "secrets.yml.new"), cfg)
}

func saveSecretsFile(configPath, targetPath string, cfg *Config) error {
	if cfg.secretsUnreadable {
		return nil
	}
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: create secrets dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("config: secure secrets dir %s: %w", dir, err)
	}
	secrets := map[string]any{}
	if existing, err := os.ReadFile(filepath.Join(dir, "secrets.yml")); err == nil {
		document, parseErr := parseConfigDocument(existing)
		if parseErr != nil {
			return fmt.Errorf("config: parse secrets.yml: %w", parseErr)
		}
		moveCanonicalSectionsToServer(document.Content[0])
		internal, encodeErr := encodeYAML(document)
		if encodeErr != nil {
			return fmt.Errorf("config: normalize secrets.yml: %w", encodeErr)
		}
		if err := yaml.Unmarshal(internal, &secrets); err != nil {
			return fmt.Errorf("config: parse secrets.yml: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("config: read secrets.yml: %w", err)
	}
	server, _ := secrets["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
	}
	if cfg.Server.Token != "" {
		server["token"] = cfg.Server.Token
	}
	if password := cfg.Server.Notifications.Email.SMTP.Password; password != "" {
		notifications, _ := server["notifications"].(map[string]any)
		if notifications == nil {
			notifications = map[string]any{}
		}
		email, _ := notifications["email"].(map[string]any)
		if email == nil {
			email = map[string]any{}
		}
		smtp, _ := email["smtp"].(map[string]any)
		if smtp == nil {
			smtp = map[string]any{}
		}
		smtp["password"] = password
		email["smtp"] = smtp
		notifications["email"] = email
		server["notifications"] = notifications
	}
	security, _ := server["security"].(map[string]any)
	if security == nil {
		security = map[string]any{}
	}
	if cfg.Server.Security.EncryptionKey != "" {
		security["encryption_key"] = cfg.Server.Security.EncryptionKey
	}
	if password := cfg.Server.Backup.EncryptionPassword; password != "" {
		key, err := DecodeEncryptionKey(cfg)
		if err != nil {
			return fmt.Errorf("config: scheduled-backup password requires a valid encryption key")
		}
		sealed := password
		if !strings.HasPrefix(password, dnsCredentialPrefix) {
			sealed, err = encryptDNSCredential(key, password)
			if err != nil {
				return fmt.Errorf("config: encrypt scheduled-backup password")
			}
		}
		backup, _ := server["backup"].(map[string]any)
		if backup == nil {
			backup = map[string]any{}
		}
		backup["encryption_password"] = sealed
		server["backup"] = backup
	}
	if (!cfg.databaseURLEnv || cfg.databaseURLSeeded) && connectionHasCredentials(cfg.Server.Database.URL) {
		database, _ := server["database"].(map[string]any)
		if database == nil {
			database = map[string]any{}
		}
		database["url"] = cfg.Server.Database.URL
		server["database"] = database
	}
	if cfg.Server.Database.Token != "" {
		database, _ := server["database"].(map[string]any)
		if database == nil {
			database = map[string]any{}
		}
		database["token"] = cfg.Server.Database.Token
		server["database"] = database
	}
	if cfg.Server.Database.Password != "" {
		database, _ := server["database"].(map[string]any)
		if database == nil {
			database = map[string]any{}
		}
		database["password"] = cfg.Server.Database.Password
		server["database"] = database
	}
	cacheSecrets, _ := server["cache"].(map[string]any)
	if cacheSecrets == nil {
		cacheSecrets = map[string]any{}
	}
	delete(cacheSecrets, "password")
	if cfg.Server.Cache.Password != "" {
		cacheSecrets["password"] = cfg.Server.Cache.Password
	}
	if len(cacheSecrets) > 0 {
		server["cache"] = cacheSecrets
	}
	if (!cfg.cacheURLEnv || cfg.cacheURLSeeded) && connectionHasCredentials(cfg.Server.Cache.URL) {
		cache, _ := server["cache"].(map[string]any)
		if cache == nil {
			cache = map[string]any{}
		}
		cache["url"] = cfg.Server.Cache.URL
		server["cache"] = cache
	}
	if cfg.Server.Security.EncryptionKeyVersion > 0 {
		security["encryption_key_version"] = cfg.Server.Security.EncryptionKeyVersion
	}
	if len(security) > 0 {
		server["security"] = security
	}
	contact, _ := server["contact"].(map[string]any)
	if contact == nil {
		contact = map[string]any{}
	}
	for role, recipient := range map[string]ContactRecipient{
		"admin": cfg.Server.Contact.Admin, "general": cfg.Server.Contact.General,
		"security": cfg.Server.Contact.Security, "abuse": cfg.Server.Contact.Abuse,
	} {
		webhookCredentials := map[string]any{}
		for key, value := range recipient.Webhooks {
			if value != "" {
				webhookCredentials[key] = value
			}
		}
		roleMap, _ := contact[role].(map[string]any)
		if roleMap == nil {
			roleMap = map[string]any{}
		}
		if len(webhookCredentials) == 0 {
			delete(roleMap, "webhooks")
		} else {
			roleMap["webhooks"] = webhookCredentials
		}
		if len(roleMap) == 0 {
			delete(contact, role)
		} else {
			contact[role] = roleMap
		}
	}
	if len(contact) > 0 {
		server["contact"] = contact
	} else {
		delete(server, "contact")
	}
	if credentials := cfg.Server.TLS.LetsEncrypt.DNSCredentials; len(credentials) > 0 {
		ssl, _ := server["ssl"].(map[string]any)
		if ssl == nil {
			ssl = map[string]any{}
		}
		letsencrypt, _ := ssl["letsencrypt"].(map[string]any)
		if letsencrypt == nil {
			letsencrypt = map[string]any{}
		}
		stored, _ := letsencrypt["dns_credentials"].(map[string]any)
		if stored == nil {
			stored = map[string]any{}
		}
		delete(stored, dnsUpdateTSIGFile)
		delete(stored, rfc2136TSIGFile)
		for name, value := range credentials {
			if IsDNSKeyFileCredential(name) {
				continue
			}
			stored[name] = value
		}
		if len(stored) == 0 {
			delete(letsencrypt, "dns_credentials")
		} else {
			letsencrypt["dns_credentials"] = stored
		}
		ssl["letsencrypt"] = letsencrypt
		server["ssl"] = ssl
	}
	metrics, _ := server["metrics"].(map[string]any)
	if metrics == nil {
		metrics = map[string]any{}
	}
	auth, _ := metrics["auth"].(map[string]any)
	if auth == nil {
		auth = map[string]any{}
	}
	tokens, _ := auth["tokens"].(map[string]any)
	if tokens == nil {
		tokens = map[string]any{}
	}
	for key, value := range map[string]string{"prometheus": cfg.Server.Metrics.Auth.Tokens.Prometheus, "grafana": cfg.Server.Metrics.Auth.Tokens.Grafana, "loki": cfg.Server.Metrics.Auth.Tokens.Loki} {
		delete(tokens, key)
		if value != "" {
			tokens[key] = value
		}
	}
	if len(tokens) > 0 {
		auth["tokens"] = tokens
		metrics["auth"] = auth
		server["metrics"] = metrics
	}
	remoteAuth := cfg.Server.Logs.Remote.Loki.Auth
	serverLogs, _ := server["logs"].(map[string]any)
	if serverLogs == nil {
		serverLogs = map[string]any{}
	}
	remote, _ := serverLogs["remote"].(map[string]any)
	if remote == nil {
		remote = map[string]any{}
	}
	loki, _ := remote["loki"].(map[string]any)
	if loki == nil {
		loki = map[string]any{}
	}
	lokiAuth, _ := loki["auth"].(map[string]any)
	if lokiAuth == nil {
		lokiAuth = map[string]any{}
	}
	for _, key := range []string{"bearer_token", "username", "password"} {
		delete(lokiAuth, key)
	}
	for key, value := range map[string]string{"bearer_token": remoteAuth.BearerToken, "username": remoteAuth.Username, "password": remoteAuth.Password} {
		if value != "" {
			lokiAuth[key] = value
		}
	}
	if len(lokiAuth) > 0 {
		loki["auth"] = lokiAuth
	} else {
		delete(loki, "auth")
	}
	if len(loki) > 0 {
		remote["loki"] = loki
	} else {
		delete(remote, "loki")
	}
	if len(remote) > 0 {
		serverLogs["remote"] = remote
	} else {
		delete(serverLogs, "remote")
	}
	if len(serverLogs) > 0 {
		server["logs"] = serverLogs
	} else {
		delete(server, "logs")
	}
	secrets["server"] = server
	if cfg.Data.CVE.APIKey != "" {
		data, _ := secrets["data"].(map[string]any)
		if data == nil {
			data = map[string]any{}
		}
		cve, _ := data["cve"].(map[string]any)
		if cve == nil {
			cve = map[string]any{}
		}
		cve["api_key"] = cfg.Data.CVE.APIKey
		data["cve"] = cve
		secrets["data"] = data
	}
	secretData, err := yaml.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("config: encode secrets: %w", err)
	}
	secretDocument, err := parseConfigDocument(secretData)
	if err != nil {
		return fmt.Errorf("config: parse encoded secrets: %w", err)
	}
	moveServerSectionsToCanonical(secretDocument.Content[0])
	removeRemovedWebhookSecrets(secretDocument.Content[0], cfg)
	secretData, err = encodeYAML(secretDocument)
	if err != nil {
		return fmt.Errorf("config: encode canonical secrets: %w", err)
	}
	return writeAtomic(targetPath, secretData, 0o600)
}

// StagedEncryptionKey returns the encryption key from secrets.yml.new, if a
// staged rotation exists. It never reads or modifies the active secrets file.
func StagedEncryptionKey(configPath string) (string, bool, error) {
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml.new")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("config: read staged secrets: %w", err)
	}
	document, err := parseConfigDocument(data)
	if err != nil {
		return "", false, fmt.Errorf("config: parse staged secrets: %w", err)
	}
	moveCanonicalSectionsToServer(document.Content[0])
	var staged configAlias
	if err := document.Content[0].Decode(&staged); err != nil {
		return "", false, fmt.Errorf("config: decode staged secrets: %w", err)
	}
	if staged.Server.Security.EncryptionKey == "" {
		return "", false, errors.New("config: staged secrets lack server.security.encryption_key")
	}
	return staged.Server.Security.EncryptionKey, true, nil
}

// ActivateStagedSecrets atomically promotes secrets.yml.new to secrets.yml.
func ActivateStagedSecrets(configPath string) error {
	dir := filepath.Dir(configPath)
	if err := os.Rename(filepath.Join(dir, "secrets.yml.new"), filepath.Join(dir, "secrets.yml")); err != nil {
		return fmt.Errorf("config: activate staged secrets: %w", err)
	}
	return nil
}

func removeRemovedWebhookSecrets(root *yaml.Node, cfg *Config) {
	contact := yamlMapEntry(root, "contact")
	if contact == nil {
		return
	}
	for role, recipient := range map[string]ContactRecipient{
		"admin": cfg.Server.Contact.Admin, "general": cfg.Server.Contact.General,
		"security": cfg.Server.Contact.Security, "abuse": cfg.Server.Contact.Abuse,
	} {
		roleNode := yamlMapEntry(contact, role)
		if roleNode == nil {
			continue
		}
		for index := 0; index+1 < len(roleNode.Content); {
			key := roleNode.Content[index].Value
			if !strings.HasPrefix(key, "webhooks_") {
				index += 2
				continue
			}
			if _, exists := recipient.Webhooks[strings.TrimPrefix(key, "webhooks_")]; exists {
				index += 2
				continue
			}
			roleNode.Content = append(roleNode.Content[:index], roleNode.Content[index+2:]...)
		}
		webhooks := yamlMapEntry(roleNode, "webhooks")
		if webhooks == nil {
			continue
		}
		for index := 0; index+1 < len(webhooks.Content); index += 2 {
			if _, exists := recipient.Webhooks[webhooks.Content[index].Value]; !exists {
				webhooks.Content = append(webhooks.Content[:index], webhooks.Content[index+2:]...)
				index -= 2
			}
		}
		if len(webhooks.Content) == 0 {
			removeYAMLPathValue(roleNode, "webhooks")
		}
		if len(roleNode.Content) == 0 {
			removeYAMLPathValue(contact, role)
		}
	}
	if len(contact.Content) == 0 {
		removeYAMLPathValue(root, "contact")
	}
}

func clearConfigSecrets(cfg *Config) {
	cfg.Server.Token = ""
	cfg.Server.Security.EncryptionKey = ""
	cfg.Server.Database.Token = ""
	cfg.Server.Database.Password = ""
	if connectionHasCredentials(cfg.Server.Database.URL) {
		cfg.Server.Database.URL = ""
	}
	if connectionHasCredentials(cfg.Server.Cache.URL) {
		cfg.Server.Cache.URL = ""
	}
	cfg.Server.Cache.Password = ""
	cfg.Server.Pages.Contact.CaptchaSecretKey = ""
	cfg.Server.Notifications.Email.SMTP.Password = ""
	cfg.Server.Backup.EncryptionPassword = ""
	cfg.Server.Metrics.Auth.Tokens.Prometheus = ""
	cfg.Server.Metrics.Auth.Tokens.Grafana = ""
	cfg.Server.Metrics.Auth.Tokens.Loki = ""
	cfg.Server.Logs.Remote.Loki.Auth.BearerToken = ""
	cfg.Server.Logs.Remote.Loki.Auth.Username = ""
	cfg.Server.Logs.Remote.Loki.Auth.Password = ""
	path := cfg.Server.TLS.LetsEncrypt.DNSCredentials[dnsUpdateTSIGFile]
	cfg.Server.TLS.LetsEncrypt.DNSCredentials = nil
	if path != "" {
		cfg.Server.TLS.LetsEncrypt.DNSCredentials = map[string]string{dnsUpdateTSIGFile: path}
	}
	cfg.Data.CVE.APIKey = ""
	for _, recipient := range []*ContactRecipient{&cfg.Server.Contact.Admin, &cfg.Server.Contact.General, &cfg.Server.Contact.Security, &cfg.Server.Contact.Abuse} {
		recipient.Webhooks = nil
	}
}

func hasWebhookCredentials(cfg *Config) bool {
	for _, recipient := range []ContactRecipient{cfg.Server.Contact.Admin, cfg.Server.Contact.General, cfg.Server.Contact.Security, cfg.Server.Contact.Abuse} {
		for _, value := range recipient.Webhooks {
			if value != "" {
				return true
			}
		}
	}
	return false
}

func hasPersistedWebhookCredentials(configPath string) bool {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil {
		return false
	}
	var root map[string]any
	if yaml.Unmarshal(data, &root) != nil {
		return false
	}
	server, _ := root["server"].(map[string]any)
	contact, _ := root["contact"].(map[string]any)
	if contact == nil {
		contact, _ = server["contact"].(map[string]any)
	}
	for _, role := range []string{"admin", "general", "security", "abuse"} {
		roleMap, _ := contact[role].(map[string]any)
		webhooks, _ := roleMap["webhooks"].(map[string]any)
		if len(webhooks) > 0 {
			return true
		}
		for key, value := range roleMap {
			if strings.HasPrefix(key, "webhooks_") && value != "" {
				return true
			}
		}
	}
	return false
}

func hasPersistedRemoteLokiCredentials(configPath string) bool {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	if err != nil {
		return false
	}
	var root map[string]any
	if yaml.Unmarshal(data, &root) != nil {
		return false
	}
	metrics, _ := root["metrics"].(map[string]any)
	loki, _ := metrics["loki"].(map[string]any)
	tokens, _ := loki["token"].(map[string]any)
	for _, value := range []any{loki["username"], loki["password"], tokens["push"]} {
		if text, ok := value.(string); ok && text != "" {
			return true
		}
	}
	server, _ := root["server"].(map[string]any)
	logs, _ := server["logs"].(map[string]any)
	remote, _ := logs["remote"].(map[string]any)
	loki, _ = remote["loki"].(map[string]any)
	auth, _ := loki["auth"].(map[string]any)
	for _, key := range []string{"bearer_token", "username", "password"} {
		if value, ok := auth[key].(string); ok && value != "" {
			return true
		}
	}
	return false
}

func configFileContactRecipient(recipient ContactRecipient) ContactRecipient {
	// Webhook URLs and signing keys are credentials; keep the entire map in
	// secrets.yml rather than exposing URL tokens in server.yml.
	recipient.Webhooks = nil
	return recipient
}

func writeAtomic(path string, data []byte, perm os.FileMode) (resultErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("config: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err := os.Remove(tmpName); err != nil && !os.IsNotExist(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("config: remove temporary file %s: %w", tmpName, err))
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: chmod %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("config: replace %s: %w", path, err)
	}
	return nil
}

// EnsureToken generates a fresh operator token (`adm_` + 32 URL-safe base62
// chars) when cfg.Server.Token is empty, per AI.md PART 11 "API Token
// Model". Returns true when a new token was generated.
func EnsureToken(cfg *Config) (bool, error) {
	if cfg.secretsUnreadable {
		return false, nil
	}
	if cfg.Server.Token != "" {
		if !validGeneratedToken(cfg.Server.Token, "adm") {
			cfg.serverTokenInvalid = true
			return false, nil
		}
		cfg.serverTokenInvalid = false
		return false, nil
	}
	tok, err := generateToken("adm")
	if err != nil {
		return false, err
	}
	cfg.Server.Token = tok
	return true, nil
}

// SecretsUnreadable reports that secrets.yml could not be parsed or read.
func (cfg *Config) SecretsUnreadable() bool { return cfg != nil && cfg.secretsUnreadable }

// ServerTokenInvalid reports that a configured operator token is malformed.
func (cfg *Config) ServerTokenInvalid() bool { return cfg != nil && cfg.serverTokenInvalid }

// HealthDegradedReasons returns configuration failures safe to expose in health output.
func (cfg *Config) HealthDegradedReasons() []string {
	if cfg == nil {
		return nil
	}
	var reasons []string
	if cfg.serverTokenInvalid {
		reasons = append(reasons, "server_token_invalid")
	}
	if cfg.secretsUnreadable {
		reasons = append(reasons, "secrets_unreadable")
	}
	if legacyDNSProviderConflict.Load() {
		reasons = append(reasons, "config_conflict")
	}
	return reasons
}

// EnsureMetricsTokens creates missing bearer tokens for each metrics service.
func EnsureMetricsTokens(cfg *Config) (bool, error) {
	if cfg.secretsUnreadable {
		return false, nil
	}
	generated := false
	values := []*string{&cfg.Server.Metrics.Auth.Tokens.Prometheus, &cfg.Server.Metrics.Auth.Tokens.Grafana, &cfg.Server.Metrics.Auth.Tokens.Loki}
	for _, value := range values {
		if validGeneratedToken(*value, "mtr") {
			continue
		}
		token, err := generateToken("mtr")
		if err != nil {
			return false, err
		}
		*value = token
		generated = true
	}
	return generated, nil
}

func validGeneratedToken(token, prefix string) bool {
	if len(token) != len(prefix)+1+security.TokenLength || !strings.HasPrefix(token, prefix+"_") {
		return false
	}
	for _, char := range token[len(prefix)+1:] {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		default:
			return false
		}
	}
	return true
}

// ValidMetricsToken reports whether a configured metrics credential uses the
// required mtr_ prefix and 32-character base62 token format.
func ValidMetricsToken(token string) bool { return validGeneratedToken(token, "mtr") }

func generateToken(prefix string) (string, error) {
	tok, err := security.GenerateTokenWithPrefix(prefix)
	if err != nil {
		return "", fmt.Errorf("config: generate token: %w", err)
	}
	return tok, nil
}
