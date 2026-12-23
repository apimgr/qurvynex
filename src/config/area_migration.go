package config

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

const serverConfigHeader = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"

var legacyAreaMigrationWriteFailed atomic.Bool
var legacyAreaFallbackWarningLogged atomic.Bool
var legacyWebhookSecretMigrated atomic.Bool

// MigrateAreaFiles upgrades the legacy drop-in directory without moving
// settings between configuration files.
func MigrateAreaFiles(path string) error {
	resetLegacyDNSProviderConflict()
	legacyAreaMigrationWriteFailed.Store(false)
	legacyAreaFallbackWarningLogged.Store(false)
	legacyWebhookSecretMigrated.Store(false)
	unknownConfigWarnings.Range(func(key, _ any) bool {
		unknownConfigWarnings.Delete(key)
		return true
	})
	dir := filepath.Dir(path)
	legacy := filepath.Join(dir, "yaml.d")
	current := filepath.Join(dir, "server.d")
	if _, err := os.Stat(current); err == nil {
		return migrateLegacyKeysWithFallback(path)
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Stat(legacy); os.IsNotExist(err) {
		return migrateLegacyKeysWithFallback(path)
	} else if err != nil {
		return err
	}
	if err := os.Rename(legacy, current); err != nil {
		legacyAreaMigrationWriteFailed.Store(true)
		return nil
	}
	if err := os.Chmod(current, 0o700); err != nil {
		legacyAreaMigrationWriteFailed.Store(true)
		return nil
	}
	err := migrateLegacyKeysWithFallback(path)
	return err
}

func migrateLegacyKeysWithFallback(path string) error {
	err := migrateLegacyKeysInPlace(path)
	var writeErr *legacyMigrationWriteError
	if errors.As(err, &writeErr) {
		legacyAreaMigrationWriteFailed.Store(true)
		return nil
	}
	return err
}

func migrateLegacyKeysInPlace(path string) error {
	files, err := migrationConfigFiles(path)
	if err != nil {
		return err
	}
	for _, source := range files {
		data, err := os.ReadFile(source)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		doc, err := parseConfigDocument(data)
		if err != nil {
			if source != path {
				log.Printf("config: ignoring invalid legacy-key source %s: %v", source, err)
				continue
			}
			return err
		}
		conflictingDNSAliases := legacyDNSProviderAliasConflict(doc.Content[0])
		webhookSecretFound := yamlPathValue(doc.Content[0], "server.security.webhook_secret") != nil
		changed := migrateLegacyConfig(doc.Content[0])
		if !changed && !conflictingDNSAliases {
			continue
		}
		if err := writeAtomic(source+".bak", data, 0o600); err != nil {
			return &legacyMigrationWriteError{err: fmt.Errorf("config: preserve legacy configuration %s: %w", source, err)}
		}
		if !changed {
			continue
		}
		updated, err := encodeYAML(doc)
		if err != nil {
			return err
		}
		if err := writeAtomic(source, updated, 0o600); err != nil {
			return &legacyMigrationWriteError{err: fmt.Errorf("config: migrate legacy configuration %s: %w", source, err)}
		}
		if webhookSecretFound {
			legacyWebhookSecretMigrated.Store(true)
		}
	}
	return nil
}

// LegacyWebhookSecretMigrated reports whether this migration pass removed
// the pre-per-provider inbound webhook credential from a source file.
func LegacyWebhookSecretMigrated() bool {
	return legacyWebhookSecretMigrated.Load()
}

type legacyMigrationWriteError struct{ err error }

func (e *legacyMigrationWriteError) Error() string { return e.err.Error() }
func (e *legacyMigrationWriteError) Unwrap() error { return e.err }

var legacyAppSecretNames = []string{
	"installation_secret", "installation_secret_previous", "installation_secret_previous_expires",
	"encryption_key_previous", "encryption_key_previous_expires",
}

// ReadLegacyAppSecrets returns legacy project secrets from the merged config
// sources so startup can import them into app_secrets before removing them.
func ReadLegacyAppSecrets(path string) (map[string]string, error) {
	files, err := migrationConfigFiles(path)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for _, source := range files {
		data, err := os.ReadFile(source)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		doc, err := parseConfigDocument(data)
		if err != nil {
			return nil, fmt.Errorf("config: parse %s for legacy app secrets: %w", source, err)
		}
		for _, name := range legacyAppSecretNames {
			value := yamlPathValue(doc.Content[0], "security."+name)
			if value == nil {
				value = yamlPathValue(doc.Content[0], "server.security."+name)
			}
			if value != nil && value.Kind == yaml.ScalarNode && value.Value != "" {
				values[name] = value.Value
			}
		}
	}
	return values, nil
}

// RemoveLegacyAppSecrets removes migrated project secrets from all config
// sources, retaining a mode-0600 backup of every changed file.
func RemoveLegacyAppSecrets(path string) error {
	files, err := migrationConfigFiles(path)
	if err != nil {
		return err
	}
	for _, source := range files {
		data, err := os.ReadFile(source)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		doc, err := parseConfigDocument(data)
		if err != nil {
			return fmt.Errorf("config: parse %s while removing legacy app secrets: %w", source, err)
		}
		changed := false
		for _, name := range legacyAppSecretNames {
			if removeYAMLPath(doc.Content[0], "security."+name) || removeYAMLPath(doc.Content[0], "server.security."+name) {
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := writeAtomic(source+".bak", data, 0o600); err != nil {
			return err
		}
		updated, err := encodeYAML(doc)
		if err != nil {
			return err
		}
		if err := writeAtomic(source, updated, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func migrationConfigFiles(path string) ([]string, error) {
	files := []string{path}
	dropDir := configDropInDirectory(filepath.Dir(path))
	entries, err := os.ReadDir(dropDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || (filepath.Ext(entry.Name()) != ".yml" && filepath.Ext(entry.Name()) != ".yaml") {
			continue
		}
		files = append(files, filepath.Join(dropDir, entry.Name()))
	}
	sort.Strings(files[1:])
	return files, nil
}

func configDropInDirectory(configDir string) string {
	current := filepath.Join(configDir, "server.d")
	if _, err := os.Stat(current); err == nil {
		return current
	}
	return filepath.Join(configDir, "yaml.d")
}

func migrateLegacyConfig(root *yaml.Node) bool {
	changed := migrateLegacyDatabase(root)
	changed = migrateLegacyCanonicalDatabase(root) || changed
	changed = migrateLegacyDNSProviderAliases(root) || changed
	for _, move := range [][2]string{
		{"server.logging.access_format", "server.logs.access.format"},
		{"server.logging.level", "server.logs.level"},
		{"server.logging", "server.logs"},
		{"server.web.cookie_consent.message", "server.privacy.consent.message"},
		{"server.web.cookie_consent.policy_url", "server.privacy.consent.policy_url"},
		{"server.web", "web"},
		{"server.security.hsts", "web.hsts"},
		{"server.security.nel", "web.headers.nel"},
		{"server.security.headers.clear_site_data", "web.headers.clear_site_data"},
		{"server.security.csrf", "web.csrf"},
		{"server.csrf", "web.csrf"},
		{"server.security_headers.hsts", "web.hsts.enabled"},
		{"server.security_headers.hsts_max_age", "web.hsts.max_age_seconds"},
		{"server.title", "server.branding.title"},
		{"server.description", "server.branding.description"},
		{"server.branding.logo_url", "server.branding.logo"},
		{"server.branding.favicon_url", "server.branding.favicon"},
		{"server.branding.primary_color", "web.ui.accent"},
		{"server.admin.email", "server.contact.admin.email"},
		{"web.favicon_url", "server.branding.favicon"},
		{"web.ui.favicon", "server.branding.favicon"},
		{"web.ui.logo", "server.branding.logo"},
	} {
		if moveYAMLPath(root, move[0], move[1]) {
			changed = true
		}
	}
	if migrateLegacyCORS(root) {
		changed = true
	}
	for _, section := range []string{"server.notifications.email", "server.email"} {
		for _, move := range [][2]string{
			{"smtp.host", "notify.email.smtp_host"},
			{"smtp.port", "notify.email.smtp_port"},
			{"smtp.username", "notify.email.smtp_username"},
			{"smtp.tls", "notify.email.smtp_tls"},
			{"smtp.password", "notify.email.smtp_password"},
			{"from_name", "notify.email.from_name"},
			{"from_email", "notify.email.from_email"},
		} {
			if moveYAMLPathWhenEmpty(root, section+"."+move[0], move[1]) {
				changed = true
			}
		}
	}
	for _, move := range [][2]string{
		{"server.seo.default_title", "server.branding.title"},
		{"server.seo.default_description", "server.branding.description"},
		{"server.seo.opengraph.image", "server.seo.og_image"},
		{"server.seo.twitter.site", "server.seo.twitter_handle"},
	} {
		if moveYAMLPathWhenEmpty(root, move[0], move[1]) {
			changed = true
		}
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		if migrateLegacyPageContent(root, page) {
			changed = true
		}
	}
	if value := removeYAMLPathValue(root, "server.branding.footer_text"); value != nil {
		body := cloneYAMLNode(value)
		if body.Kind == yaml.ScalarNode {
			body.Value = "<p>" + html.EscapeString(body.Value) + "</p>"
		}
		setLegacyContent(root, "footer", "html", body)
		changed = true
	}
	if value := removeYAMLPathValue(root, "web.footer.custom_html"); value != nil {
		setLegacyContent(root, "footer", "html", value)
		changed = true
	}
	if migrateLegacyHTTPSPort(root) {
		changed = true
	}
	for _, oldPath := range []string{
		"server.branding.theme_color", "server.branding.source_code_url", "server.security_headers", "server.security.headers",
		"server.privacy.content", "server.mcp", "server.rate_limit.enabled", "server.rate_limit.requests",
		"server.rate_limit.window", "server.maintenance_mode", "server.secret_key", "web.permissions_policy",
		"web.honor_dnt", "web.robots.ai_bots", "server.web.cookie_consent.enabled",
		"server.admin.path", "server.admin.password", "server.admin.token", "server.admin.username", "server.admin.two_factor",
		"server.seo.enabled", "server.seo.sitemap.enabled", "server.seo.feed.enabled", "server.seo.opengraph.description",
		"server.geoip.enabled", "server.geoip.dir", "server.geoip.databases", "server.geoip.country_mode", "server.database.sqlite",
		"server.database.cache.enabled", "server.database.cache.offline_mode",
		"server.metrics.endpoint", "server.notifications.email_enabled", "server.notifications.webhook_enabled",
		"web.llms.enabled", "privacy.content", "mcp", "limit.enabled", "limit.requests", "limit.window",
		"rate_limit.auth", "limits.auth",
		"scheduler.enabled", "i18n.auto_detect", "i18n.rtl_languages", "i18n.show_selector", "i18n.translations_dir",
		"geoip.enabled", "geoip.dir", "geoip.databases", "geoip.country_mode", "db.sqlite", "db.cache.enabled",
		"db.cache.offline_mode", "metrics.endpoint", "notify.email_enabled", "notify.webhook_enabled",
		"server.security.webhook_secret",
	} {
		if removeYAMLPathPruningEmptyParents(root, oldPath) {
			changed = true
		}
	}
	if normalizeLegacyScheduler(root) {
		changed = true
	}
	if migrateLegacySchedules(root) {
		changed = true
	}
	if migrateLegacySectionsToCanonical(root) {
		changed = true
	}
	return changed
}

func removeYAMLPathPruningEmptyParents(root *yaml.Node, path string) bool {
	if !removeYAMLPath(root, path) {
		return false
	}
	parts := strings.Split(path, ".")
	for depth := len(parts) - 1; depth > 0; depth-- {
		parentPath := strings.Join(parts[:depth], ".")
		parent := yamlPathValue(root, parentPath)
		if parent == nil || parent.Kind != yaml.MappingNode || len(parent.Content) != 0 {
			break
		}
		removeYAMLPath(root, parentPath)
	}
	return true
}

func migrateLegacyCanonicalDatabase(root *yaml.Node) bool {
	database := yamlMapEntry(root, "db")
	if database == nil || database.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	if legacy := yamlMapEntry(database, "primary"); legacy != nil && legacy.Kind == yaml.MappingNode {
		removeYAMLPath(database, "primary")
		for index := 0; index+1 < len(legacy.Content); index += 2 {
			key, value := legacy.Content[index], legacy.Content[index+1]
			if yamlMapEntry(database, key.Value) == nil {
				appendNodeMap(database, key, value)
			}
		}
		changed = true
	}
	if legacy := removeYAMLPathValue(database, "type"); legacy != nil {
		if yamlMapEntry(database, "driver") == nil {
			insertYAMLPath(database, []string{"driver"}, legacy)
		}
		changed = true
	}
	for _, path := range []string{"sqlite", "cache.enabled", "cache.offline_mode"} {
		if removeYAMLPath(database, path) {
			changed = true
		}
	}
	if cache := yamlMapEntry(database, "cache"); cache != nil && cache.Kind == yaml.MappingNode && len(cache.Content) == 0 {
		removeYAMLPath(database, "cache")
		changed = true
	}
	return changed
}

func migrateLegacyDNSProviderAliases(root *yaml.Node) bool {
	const canonical = "ssl.letsencrypt.dns_provider"
	aliases := []string{
		"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
		"ssl.dns01.provider", "ssl.letsencrypt.provider",
	}
	canonicalNode := yamlPathValue(root, canonical)
	if canonicalNode == nil {
		canonicalNode = yamlPathValue(root, "server.ssl.letsencrypt.dns_provider")
	}
	values := make([]*yaml.Node, len(aliases))
	for index, alias := range aliases {
		values[index] = yamlPathValue(root, alias)
	}
	if legacyDNSProviderAliasConflict(root) {
		markLegacyDNSProviderConflict()
		return false
	}
	changed := false
	chosen := canonicalNode
	for _, value := range values {
		if value != nil && chosen == nil {
			chosen = value
		}
	}
	for _, alias := range aliases {
		if removeYAMLPath(root, alias) {
			changed = true
		}
	}
	if canonicalNode == nil && chosen != nil {
		insertYAMLPath(root, strings.Split(canonical, "."), cloneYAMLNode(chosen))
		changed = true
	}
	return changed
}

func legacyDNSProviderAliasConflict(root *yaml.Node) bool {
	if yamlPathValue(root, "ssl.letsencrypt.dns_provider") != nil || yamlPathValue(root, "server.ssl.letsencrypt.dns_provider") != nil {
		return false
	}
	aliases := []string{
		"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider",
		"ssl.dns01.provider", "ssl.letsencrypt.provider",
	}
	var first *yaml.Node
	for _, alias := range aliases {
		value := yamlPathValue(root, alias)
		if value == nil {
			continue
		}
		if first == nil {
			first = value
			continue
		}
		if !yamlNodesEqual(first, value) {
			return true
		}
	}
	return false
}

func migrateLegacyCORS(root *yaml.Node) bool {
	legacy := removeYAMLPathValue(root, "server.cors")
	if legacy == nil {
		legacy = removeYAMLPathValue(root, "web.cors")
		if legacy == nil || legacy.Kind != yaml.MappingNode {
			if legacy != nil {
				insertYAMLPath(root, []string{"web", "cors"}, legacy)
			}
			return false
		}
	}
	if legacy.Kind == yaml.ScalarNode {
		if yamlPathValue(root, "web.cors") == nil {
			insertYAMLPath(root, []string{"web", "cors"}, legacy)
		}
		return true
	}
	if legacy.Kind != yaml.MappingNode {
		return true
	}
	var origins []string
	if allowed := yamlMapEntry(legacy, "allowed_origins"); allowed != nil {
		switch allowed.Kind {
		case yaml.SequenceNode:
			for _, value := range allowed.Content {
				if value.Kind == yaml.ScalarNode {
					origins = append(origins, strings.TrimSpace(value.Value))
				}
			}
		case yaml.ScalarNode:
			origins = append(origins, strings.TrimSpace(allowed.Value))
		}
	}
	policy := ""
	if len(origins) == 0 || (len(origins) == 1 && origins[0] == "*") {
		policy = "*"
	} else {
		policy = strings.Join(origins, ",")
	}
	if yamlPathValue(root, "web.cors") == nil {
		insertYAMLPath(root, []string{"web", "cors"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: policy})
	}
	return true
}

func migrateLegacySchedules(root *yaml.Node) bool {
	legacy := yamlPathValue(root, "server.schedule")
	if legacy == nil || legacy.Kind != yaml.MappingNode {
		return false
	}
	known := Default("").Server.Scheduler.Tasks
	changed := false
	warned := false
	for index := 0; index+1 < len(legacy.Content); {
		key, value := legacy.Content[index], legacy.Content[index+1]
		if _, ok := known[key.Value]; !ok || value.Kind != yaml.ScalarNode || value.Tag != "!!str" || !validLegacySchedule(value.Value) {
			warned = true
			index += 2
			continue
		}
		destination := "scheduler." + key.Value + ".schedule"
		if yamlPathValue(root, destination) == nil {
			insertYAMLPath(root, strings.Split(destination, "."), value)
		}
		legacy.Content = append(legacy.Content[:index], legacy.Content[index+2:]...)
		changed = true
	}
	if warned {
		log.Printf("config: warning: unknown or malformed server.schedule task entries were retained in server.yml.bak")
	}
	if len(legacy.Content) == 0 {
		removeYAMLPath(root, "server.schedule")
	}
	return changed || warned
}

func validLegacySchedule(value string) bool {
	switch value {
	case "@hourly", "@daily", "@weekly", "@monthly":
		return true
	}
	if strings.HasPrefix(value, "@every ") {
		interval, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(value, "@every ")))
		return err == nil && interval > 0
	}
	fields := strings.Fields(value)
	if len(fields) != 5 {
		return false
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 6}}
	for index, field := range fields {
		for _, item := range strings.Split(field, ",") {
			base, step, hasStep := strings.Cut(item, "/")
			if hasStep {
				stepValue, err := strconv.Atoi(step)
				if err != nil || stepValue < 1 || base == "" {
					return false
				}
			}
			if base == "*" {
				continue
			}
			low, high := base, base
			if strings.Contains(base, "-") {
				low, high, _ = strings.Cut(base, "-")
			}
			lo, errLo := strconv.Atoi(low)
			hi, errHi := strconv.Atoi(high)
			if errLo != nil || errHi != nil || lo < limits[index][0] || hi > limits[index][1] || lo > hi {
				return false
			}
		}
	}
	return true
}

func migrateLegacyDatabase(root *yaml.Node) bool {
	legacy := removeYAMLPathValue(root, "database")
	if legacy == nil {
		return false
	}
	if legacy.Kind != yaml.MappingNode {
		insertYAMLPath(root, strings.Split("database", "."), legacy)
		return false
	}
	destination := yamlPathValue(root, "server.database")
	if destination == nil {
		destination = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		insertYAMLPath(root, strings.Split("server.database", "."), destination)
		destination = yamlPathValue(root, "server.database")
	}
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		if key.Value == "primary" && value.Kind == yaml.MappingNode {
			for childIndex := 0; childIndex+1 < len(value.Content); childIndex += 2 {
				if yamlMapValue(destination, value.Content[childIndex].Value) == nil {
					appendNodeMap(destination, value.Content[childIndex], value.Content[childIndex+1])
				}
			}
			continue
		}
		name := key.Value
		if name == "type" {
			name = "driver"
		}
		if yamlMapValue(destination, name) == nil {
			insertYAMLPath(destination, []string{name}, value)
		}
	}
	return true
}

func migrateLegacyHTTPSPort(root *yaml.Node) bool {
	value := removeYAMLPathValue(root, "server.https_port")
	if value == nil {
		return false
	}
	port, err := strconv.Atoi(strings.TrimSpace(value.Value))
	if err != nil || port <= 0 {
		return true
	}
	current := yamlPathValue(root, "server.port")
	if current == nil || strings.TrimSpace(current.Value) == "" {
		insertYAMLPath(root, strings.Split("server.port", "."), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: strconv.Itoa(port)})
		return true
	}
	currentPort, err := strconv.Atoi(strings.TrimSpace(current.Value))
	if err != nil || currentPort <= 0 {
		return true
	}
	current.Value = strconv.Itoa(currentPort) + "," + strconv.Itoa(port)
	return true
}

func moveYAMLPathWhenEmpty(root *yaml.Node, from, to string) bool {
	if root == nil {
		return false
	}
	value := removeYAMLPathValue(root, from)
	if value == nil {
		return false
	}
	if existing := yamlPathValue(root, to); existing != nil && strings.TrimSpace(existing.Value) != "" {
		return true
	}
	insertYAMLPath(root, strings.Split(to, "."), value)
	return true
}

func normalizeLegacyScheduler(root *yaml.Node) bool {
	changed := normalizeLegacySchedulerNode(yamlPathValue(root, "server.scheduler"))
	return normalizeLegacySchedulerNode(yamlPathValue(root, "scheduler")) || changed
}

func normalizeLegacySchedulerNode(scheduler *yaml.Node) bool {
	if scheduler == nil || scheduler.Kind != yaml.MappingNode {
		return false
	}
	defaults := Default("").Server.Scheduler.Tasks
	changed := false
	for index := 0; index+1 < len(scheduler.Content); {
		key, value := scheduler.Content[index], scheduler.Content[index+1]
		if key.Value == "timezone" || key.Value == "catch_up_window" {
			index += 2
			continue
		}
		defaultTask, known := defaults[key.Value]
		if !known || value.Kind != yaml.MappingNode {
			index += 2
			continue
		}
		for fieldIndex := 0; fieldIndex+1 < len(value.Content); {
			field := value.Content[fieldIndex].Value
			allowed := field == "enabled" || field == "schedule" || field == "retry_on_fail" || field == "retry_delay" || field == "timeout"
			if !allowed {
				value.Content = append(value.Content[:fieldIndex], value.Content[fieldIndex+2:]...)
				changed = true
				continue
			}
			fieldIndex += 2
		}
		var configured SchedulerTaskYAML
		if err := value.Decode(&configured); err == nil && legacySchedulerTaskMatchesDefault(configured, defaultTask) {
			scheduler.Content = append(scheduler.Content[:index], scheduler.Content[index+2:]...)
			changed = true
			continue
		}
		index += 2
	}
	return changed
}

func legacySchedulerTaskMatchesDefault(configured, defaults SchedulerTaskYAML) bool {
	configuredTimeout := configured.Timeout
	defaultTimeout := defaults.Timeout
	if configuredTimeout == "" {
		configuredTimeout = "1h"
	}
	if defaultTimeout == "" {
		defaultTimeout = "1h"
	}
	configured.Timeout = configuredTimeout
	defaults.Timeout = defaultTimeout
	return reflect.DeepEqual(configured, defaults)
}

func migrateLegacyPageContent(root *yaml.Node, name string) bool {
	value := removeYAMLPathValue(root, "server.pages."+name+".content")
	if value == nil {
		return false
	}
	setLegacyContent(root, name, "md", value)
	return true
}

func setLegacyContent(root *yaml.Node, name, format string, body *yaml.Node) {
	content := yamlPathValue(root, "server.branding.content")
	if content == nil {
		content = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		insertYAMLPath(root, strings.Split("server.branding.content", "."), content)
		content = yamlPathValue(root, "server.branding.content")
	}
	for index := 0; index+1 < len(content.Content); index += 2 {
		if content.Content[index].Value == name {
			return
		}
	}
	page := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "format"}, {Kind: yaml.ScalarNode, Tag: "!!str", Value: format},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "body"}, cloneYAMLNode(body),
	}}
	content.Content = append(content.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, page)
}

func moveYAMLPath(root *yaml.Node, from, to string) bool {
	value := removeYAMLPathValue(root, from)
	if value == nil {
		return false
	}
	if existing := yamlPathValue(root, to); existing != nil {
		return true
	}
	insertYAMLPath(root, strings.Split(to, "."), value)
	return true
}

func removeYAMLPath(root *yaml.Node, path string) bool {
	return removeYAMLPathValue(root, path) != nil
}

func removeYAMLPathValue(root *yaml.Node, path string) *yaml.Node {
	parts := strings.Split(path, ".")
	parent := root
	for _, part := range parts[:len(parts)-1] {
		parent = yamlMapValue(parent, part)
		if parent == nil {
			return nil
		}
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == parts[len(parts)-1] {
			value := parent.Content[index+1]
			parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
			return value
		}
	}
	return nil
}

func yamlPathValue(root *yaml.Node, path string) *yaml.Node {
	current := root
	for _, part := range strings.Split(path, ".") {
		current = yamlMapEntry(current, part)
		if current == nil {
			return nil
		}
	}
	return current
}

func yamlMapEntry(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

// MigrateSecretsFiles moves supported credentials from server.yml and drop-ins
// into secrets.yml before the merged config is loaded.
func MigrateSecretsFiles(path string) error {
	dir := filepath.Dir(path)
	secretsPath := filepath.Join(dir, "secrets.yml")
	existingSecrets, secretsErr := os.ReadFile(secretsPath)
	secretsExist := secretsErr == nil
	if secretsErr != nil && !os.IsNotExist(secretsErr) {
		return fmt.Errorf("config: read secrets.yml before credential migration: %w", secretsErr)
	}
	if secretsExist {
		if _, err := parseConfigDocument(existingSecrets); err != nil {
			return fmt.Errorf("config: parse secrets.yml before credential migration: %w", err)
		}
	}
	files, err := migrationConfigFiles(path)
	if err != nil {
		return err
	}
	dnsKey, keyPresent, keyErr := dnsCredentialMigrationKey(files, existingSecrets, secretsExist)
	if keyErr != nil {
		dnsMigrationDegraded.Store(true)
		return fmt.Errorf("config: DNS credentials require a valid security.encryption_key")
	}
	if err := removeLegacyLokiMetricsConfig(path); err != nil {
		return err
	}
	var sources []secretSource
	extracted := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, sourcePath := range files {
		data, readErr := os.ReadFile(sourcePath)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			return readErr
		}
		doc, parseErr := parseConfigDocument(data)
		if parseErr != nil {
			if sourcePath != path {
				continue
			}
			return fmt.Errorf("config: parse %s for credential migration: %w", sourcePath, parseErr)
		}
		changed := extractSecretNodesWithDNSKey(doc.Content[0], nil, extracted, keyPresent)
		if changed {
			sources = append(sources, secretSource{path: sourcePath, original: data, document: doc})
		}
	}
	if secretsExist {
		doc, parseErr := parseConfigDocument(existingSecrets)
		if parseErr != nil {
			return fmt.Errorf("config: parse secrets.yml: %w", parseErr)
		}
		mergeYAMLNode(extracted, doc.Content[0])
	}
	if !keyPresent && hasDNSCredentialValues(extracted) {
		dnsMigrationDegraded.Store(true)
		return fmt.Errorf("config: DNS credentials cannot be moved without a valid security.encryption_key")
	}
	if keyPresent {
		if err := sealDNSCredentialNodes(extracted, dnsKey); err != nil {
			dnsMigrationDegraded.Store(true)
			return err
		}
	}
	migrateLegacySectionsToCanonical(extracted)
	if len(sources) == 0 && !secretsExist {
		return nil
	}
	if len(sources) == 0 && secretsExist && yamlNodesEqual(extracted, func() *yaml.Node {
		document, parseErr := parseConfigDocument(existingSecrets)
		if parseErr != nil {
			return nil
		}
		return document.Content[0]
	}()) {
		return nil
	}
	secretBytes, err := encodeYAML(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{extracted}})
	if err != nil {
		return err
	}
	for _, source := range sources {
		current, readErr := os.ReadFile(source.path)
		if readErr != nil || !bytes.Equal(current, source.original) {
			return fmt.Errorf("config: source changed during credential migration; retained %s", filepath.Base(source.path))
		}
		if err := writeAtomic(source.path+".bak", source.original, 0o600); err != nil {
			return err
		}
	}
	if len(sources) == 0 && secretsExist {
		if err := writeAtomic(secretsPath+".bak", existingSecrets, 0o600); err != nil {
			return err
		}
	}
	if err := writeAtomic(secretsPath, secretBytes, 0o600); err != nil {
		return err
	}
	for _, source := range sources {
		current, readErr := os.ReadFile(source.path)
		if readErr != nil || !bytes.Equal(current, source.original) {
			return fmt.Errorf("config: source changed during credential migration; retained %s", filepath.Base(source.path))
		}
		remaining, err := encodeYAML(source.document)
		if err != nil {
			return err
		}
		if err := writeAtomic(source.path, remaining, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func removeLegacyLokiMetricsConfig(path string) error {
	dir := filepath.Dir(path)
	files := []string{path, filepath.Join(dir, "secrets.yml")}
	dropDir := configDropInDirectory(dir)
	entries, err := os.ReadDir(dropDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
			files = append(files, filepath.Join(dropDir, entry.Name()))
		}
	}
	for _, source := range files {
		data, err := os.ReadFile(source)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		doc, err := parseConfigDocument(data)
		if err != nil {
			if source == filepath.Join(dir, "secrets.yml") {
				continue
			}
			return fmt.Errorf("config: parse %s while removing obsolete Loki metrics settings: %w", source, err)
		}
		root := doc.Content[0]
		server := yamlMapEntry(root, "server")
		metrics := yamlMapEntry(server, "metrics")
		obsoleteConfig := metrics != nil && yamlMapEntry(metrics, "loki") != nil
		if !obsoleteConfig {
			continue
		}
		yamlRemoveMapKey(metrics, "loki")
		if len(metrics.Content) == 0 {
			yamlRemoveMapKey(server, "metrics")
		}
		if len(server.Content) == 0 {
			yamlRemoveMapKey(root, "server")
		}
		updated, err := encodeYAML(doc)
		if err != nil {
			return err
		}
		if err := writeAtomic(source+".bak", data, 0o600); err != nil {
			return err
		}
		if err := writeAtomic(source, updated, 0o600); err != nil {
			return err
		}
	}
	return nil
}

type secretSource struct {
	path     string
	original []byte
	document *yaml.Node
}

func extractSecretNodesWithDNSKey(mapping *yaml.Node, prefix []string, secrets *yaml.Node, hasDNSKey bool) bool {
	changed := false
	if mapping.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(mapping.Content); {
			key, value := mapping.Content[index], mapping.Content[index+1]
			path := append(append([]string(nil), prefix...), key.Value)
			dnsCredentialsContainer := isDNSCredentialsPath(path)
			dnsCredentialLeaf := len(path) > 0 && isDNSCredentialsPath(path[:len(path)-1])
			moveToSecrets := isSecretPath(path) && !dnsCredentialsContainer
			if dnsCredentialLeaf {
				moveToSecrets = hasDNSKey && !IsDNSKeyFileCredential(key.Value)
			}
			if moveToSecrets || ((joinedPath(path) == "server.database.url" || joinedPath(path) == "server.cache.url") && value.Kind == yaml.ScalarNode && connectionHasCredentials(value.Value)) {
				insertYAMLPath(secrets, path, value)
				mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
				changed = true
				continue
			}
			if extractSecretNodesWithDNSKey(value, path, secrets, hasDNSKey) {
				changed = true
			}
			index += 2
		}
	} else if mapping.Kind == yaml.SequenceNode {
		for index, child := range mapping.Content {
			if extractSecretNodesWithDNSKey(child, append(append([]string(nil), prefix...), strconv.Itoa(index)), secrets, hasDNSKey) {
				changed = true
			}
		}
	}
	return changed
}

func isDNSCredentialsPath(path []string) bool {
	joined := joinedPath(path)
	return joined == "ssl.letsencrypt.dns_credentials" || joined == "server.ssl.letsencrypt.dns_credentials"
}

func hasDNSCredentialValues(root *yaml.Node) bool {
	for _, path := range []string{"ssl.letsencrypt.dns_credentials", "server.ssl.letsencrypt.dns_credentials"} {
		if credentials := yamlPathValue(root, path); credentials != nil && credentials.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(credentials.Content); index += 2 {
				if !IsDNSKeyFileCredential(credentials.Content[index].Value) {
					return true
				}
			}
		}
	}
	return false
}

func dnsCredentialMigrationKey(files []string, existingSecrets []byte, secretsExist bool) ([]byte, bool, error) {
	encoded := ""
	for _, file := range files {
		data, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		doc, err := parseConfigDocument(data)
		if err != nil {
			continue
		}
		for _, path := range []string{"security.encryption_key", "server.security.encryption_key"} {
			if value := yamlPathValue(doc.Content[0], path); value != nil && value.Kind == yaml.ScalarNode && value.Value != "" {
				encoded = value.Value
			}
		}
	}
	if secretsExist {
		if doc, err := parseConfigDocument(existingSecrets); err == nil {
			for _, path := range []string{"security.encryption_key", "server.security.encryption_key"} {
				if value := yamlPathValue(doc.Content[0], path); value != nil && value.Kind == yaml.ScalarNode && value.Value != "" {
					encoded = value.Value
				}
			}
		}
	}
	if encoded == "" {
		return nil, false, nil
	}
	cfg := Default("")
	cfg.Server.Security.EncryptionKey = encoded
	key, err := DecodeEncryptionKey(cfg)
	return key, true, err
}

func sealDNSCredentialNodes(root *yaml.Node, key []byte) error {
	for _, path := range []string{"ssl.letsencrypt.dns_credentials", "server.ssl.letsencrypt.dns_credentials"} {
		credentials := yamlPathValue(root, path)
		if credentials == nil {
			continue
		}
		if credentials.Kind != yaml.MappingNode {
			return fmt.Errorf("config: DNS credentials must be a mapping")
		}
		for index := 0; index+1 < len(credentials.Content); index += 2 {
			name, value := credentials.Content[index].Value, credentials.Content[index+1]
			if IsDNSKeyFileCredential(name) {
				continue
			}
			if !dnsCredentialNamePattern.MatchString(name) || value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
				return fmt.Errorf("config: invalid DNS credential entry %s", name)
			}
			if strings.HasPrefix(value.Value, dnsCredentialPrefix) {
				if _, err := decryptDNSCredential(key, value.Value); err != nil {
					return fmt.Errorf("config: invalid encrypted DNS credential %s", name)
				}
				continue
			}
			sealed, err := encryptDNSCredential(key, value.Value)
			if err != nil {
				return fmt.Errorf("config: encrypt DNS credential %s", name)
			}
			value.Value = sealed
		}
	}
	return nil
}

func isSecretPath(path []string) bool {
	joined := strings.Join(path, ".")
	for _, exact := range []string{
		"server.token", "security.encryption_key", "security.encryption_key_version",
		"notify.email.smtp_password", "cache.password", "db.token", "page.contact.captcha_secret_key",
		"ssl.letsencrypt.dns_credentials", "data.cve.api_key", "backup.encryption.password",
		"metrics.prometheus.token", "metrics.grafana.token", "metrics.loki.token.pull", "metrics.loki.token.push",
		"metrics.loki.username", "metrics.loki.password",
		"notify.email.smtp.password", "backup.encryption_password",
		"metrics.auth.tokens.prometheus", "metrics.auth.tokens.grafana", "metrics.auth.tokens.loki",
		"log.remote.loki.auth.bearer_token", "log.remote.loki.auth.username", "log.remote.loki.auth.password",
		"server.token", "server.security.encryption_key", "server.security.encryption_key_version",
		"server.notifications.email.smtp.password", "server.cache.password",
		"server.email.smtp.password",
		"server.database.token", "server.database.password", "server.pages.contact.captcha_secret_key", "server.ssl.letsencrypt.dns_credentials",
		"data.cve.api_key", "server.backup.encryption_password", "server.metrics.auth.tokens.prometheus",
		"server.metrics.auth.tokens.grafana", "server.metrics.auth.tokens.loki",
		"server.logs.remote.loki.auth.bearer_token", "server.logs.remote.loki.auth.username", "server.logs.remote.loki.auth.password",
	} {
		if joined == exact {
			return true
		}
	}
	if len(path) >= 4 && ((path[0] == "server" && path[1] == "contact") || path[0] == "contact") {
		// Contact role webhook URLs and their secrets are credentials.
		if (path[0] == "server" && len(path) >= 5 && path[3] == "webhooks") || (path[0] == "contact" && len(path) >= 4 && path[2] == "webhooks") {
			return true
		}
	}
	if len(path) == 3 && path[0] == "contact" && strings.HasPrefix(path[2], "webhooks_") {
		return true
	}
	if len(path) == 6 && strings.Join(path[:4], ".") == "server.auth.ldap.providers" && isIndex(path[4]) && path[5] == "bind_password" {
		return true
	}
	if len(path) == 6 && strings.Join(path[:4], ".") == "server.auth.oidc.providers" && isIndex(path[4]) && path[5] == "client_secret" {
		return true
	}
	return false
}

func joinedPath(path []string) string { return strings.Join(path, ".") }

func insertYAMLPath(root *yaml.Node, path []string, value *yaml.Node) {
	current := root
	for _, part := range path[:len(path)-1] {
		if isIndex(part) {
			index, _ := strconv.Atoi(part)
			if current.Kind != yaml.SequenceNode {
				current.Kind, current.Tag, current.Content = yaml.SequenceNode, "!!seq", nil
			}
			for len(current.Content) <= index {
				current.Content = append(current.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
			}
			current = current.Content[index]
			continue
		}
		next := yamlMapValue(current, part)
		if next == nil {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			current.Content = append(current.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, next)
		}
		current = next
	}
	key := path[len(path)-1]
	if isIndex(key) {
		index, _ := strconv.Atoi(key)
		if current.Kind != yaml.SequenceNode {
			current.Kind, current.Tag, current.Content = yaml.SequenceNode, "!!seq", nil
		}
		for len(current.Content) <= index {
			current.Content = append(current.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
		}
		current.Content[index] = cloneYAMLNode(value)
		return
	}
	for index := 0; index+1 < len(current.Content); index += 2 {
		if current.Content[index].Value == key {
			current.Content[index+1] = cloneYAMLNode(value)
			return
		}
	}
	current.Content = append(current.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, cloneYAMLNode(value))
}

func isIndex(value string) bool {
	_, err := strconv.Atoi(value)
	return err == nil
}

func appendNodeMap(target, key, value *yaml.Node) {
	target.Content = append(target.Content, cloneYAMLNode(key), cloneYAMLNode(value))
}

func cloneYAMLNode(source *yaml.Node) *yaml.Node {
	copy := *source
	copy.Content = make([]*yaml.Node, len(source.Content))
	for index, child := range source.Content {
		copy.Content[index] = cloneYAMLNode(child)
	}
	return &copy
}

func encodeYAML(document *yaml.Node) ([]byte, error) {
	var output strings.Builder
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(output.String(), "\n") + "\n"), nil
}
