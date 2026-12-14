package config

import (
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type configAlias Config

var configSections = [][2]string{
	{"db", "database"},
	{"maintenance", "maintenance"},
	{"compression", "compression"},
	{"proxy", "trusted_proxies"},
	{"url_detection", "url_detection"},
	{"log", "logs"},
	{"cache", "cache"},
	{"healthz", "healthz"},
	{"ssl", "ssl"},
	{"branding", "branding"},
	{"seo", "seo"},
	{"contact", "contact"},
	{"privacy", "privacy"},
	{"tracking", "tracking"},
	{"scheduler", "scheduler"},
	{"geoip", "geoip"},
	{"metrics", "metrics"},
	{"backup", "backup"},
	{"restore", "restore"},
	{"compliance", "compliance"},
	{"update", "update"},
	{"security", "security"},
	{"notify", "notifications"},
	{"i18n", "i18n"},
	{"tor", "tor"},
	{"i2p", "i2p"},
	{"token", "tokens"},
	{"page", "pages"},
}

func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	canonical := cloneYAMLNode(node)
	if output := yamlMapEntry(canonical, "output"); output != nil {
		if emoji := yamlMapEntry(output, "emoji"); emoji != nil {
			if emoji.Tag == "!!null" {
				removeYAMLPath(canonical, "output.emoji")
			} else {
				value, err := ParseBool(emoji.Value, false)
				if err != nil {
					c.outputEmojiInvalid = true
					for index := 0; index+1 < len(output.Content); index += 2 {
						if output.Content[index].Value == "emoji" {
							output.Content = append(output.Content[:index], output.Content[index+2:]...)
							break
						}
					}
				} else if emoji.Tag != "!!null" {
					c.outputEmojiInvalid = false
					emoji.Tag = "!!bool"
					emoji.Value = strconv.FormatBool(value)
				}
			}
		}
	}
	moveCanonicalSectionsToServer(canonical)
	return canonical.Decode((*configAlias)(c))
}

func moveCanonicalSectionsToServer(root *yaml.Node) {
	server := yamlMapEntry(root, "server")
	for _, section := range configSections {
		value := removeYAMLPathValue(root, section[0])
		if value == nil {
			continue
		}
		if server == nil {
			server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
		}
		mergeSectionIntoServer(server, section[1], value)
	}
	if limit := removeYAMLPathValue(root, "limit"); limit != nil {
		if server == nil {
			server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
		}
		moveCanonicalLimitToServer(server, limit)
	}
	if proxy := yamlMapEntry(server, "trusted_proxies"); proxy != nil {
		moveYAMLPathOverride(proxy, "trusted", "additional")
	}
	if server != nil {
		normalizeCanonicalServerSections(server)
		if pid := removeYAMLPathValue(server, "pidfile"); pid != nil && yamlMapEntry(server, "pid") == nil {
			insertYAMLPath(server, []string{"pid"}, pid)
		}
	}
}

func moveServerSectionsToCanonical(root *yaml.Node) {
	server := yamlMapEntry(root, "server")
	if server == nil {
		return
	}
	for _, section := range configSections {
		value := removeYAMLPathValue(server, section[1])
		if value != nil {
			insertCanonicalSection(root, section[0], value)
		}
	}
	limits := removeYAMLPathValue(server, "limits")
	rateLimits := removeYAMLPathValue(server, "rate_limit")
	if limits != nil || rateLimits != nil {
		combined := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if limits != nil {
			mergeYAMLNode(combined, limits)
		}
		if rateLimits != nil {
			mergeYAMLNode(combined, rateLimits)
		}
		insertCanonicalSection(root, "limit", combined)
	}
	if proxy := yamlMapEntry(root, "proxy"); proxy != nil {
		if additional := removeYAMLPathValue(proxy, "additional"); additional != nil {
			insertYAMLPath(proxy, []string{"trusted"}, additional)
		}
	}
	normalizeInternalSectionsToCanonical(root)
	if len(server.Content) == 0 {
		removeYAMLPathValue(root, "server")
	}
}

func migrateLegacySectionsToCanonical(root *yaml.Node) bool {
	server := yamlMapEntry(root, "server")
	if server == nil {
		return false
	}
	changed := moveYAMLPathWhenEmpty(root, "server.pidfile", "server.pid")
	for _, section := range configSections {
		value := removeYAMLPathValue(server, section[1])
		if value == nil {
			continue
		}
		if value.Kind == yaml.MappingNode && len(value.Content) == 0 {
			changed = true
			continue
		}
		if existing := yamlMapEntry(root, section[0]); existing != nil {
			mergeYAMLNode(value, existing)
			removeYAMLPathValue(root, section[0])
		}
		insertCanonicalSection(root, section[0], value)
		changed = true
	}
	limits := removeYAMLPathValue(server, "limits")
	rateLimits := removeYAMLPathValue(server, "rate_limit")
	if limits != nil || rateLimits != nil {
		combined := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		if limits != nil {
			mergeYAMLNode(combined, limits)
		}
		if rateLimits != nil {
			mergeYAMLNode(combined, rateLimits)
		}
		if existing := yamlMapEntry(root, "limit"); existing != nil {
			mergeYAMLNode(combined, existing)
			removeYAMLPathValue(root, "limit")
		}
		insertCanonicalSection(root, "limit", combined)
		changed = true
	}
	if proxy := yamlMapEntry(root, "proxy"); proxy != nil {
		if additional := removeYAMLPathValue(proxy, "additional"); additional != nil {
			insertYAMLPath(proxy, []string{"trusted"}, additional)
			changed = true
		}
	}
	if canonical := yamlMapEntry(root, "log"); canonical != nil {
		changed = normalizeLegacyLogKinds(canonical) || changed
	}
	if server = yamlMapEntry(root, "server"); server != nil && len(server.Content) == 0 {
		removeYAMLPathValue(root, "server")
		changed = true
	}
	changed = normalizeInternalSectionsToCanonical(root) || changed
	return changed
}

func normalizeCanonicalServerSections(server *yaml.Node) {
	normalizeCanonicalContact(server)
	normalizeCanonicalNotifications(yamlMapEntry(server, "notifications"))
	logs := yamlMapEntry(server, "logs")
	if logs != nil {
		normalizeCanonicalLogKinds(logs)
		if syslog := removeYAMLPathValue(logs, "syslog"); syslog != nil {
			insertYAMLPath(logs, []string{"remote", "syslog"}, syslog)
		}
	}
	moveYAMLPathOverride(yamlMapEntry(server, "backup"), "encryption.password", "encryption_password")
	metrics := yamlMapEntry(server, "metrics")
	if metrics == nil {
		return
	}
	for _, service := range []string{"prometheus", "grafana"} {
		if token := removeYAMLPathValue(metrics, service+".token"); token != nil {
			insertYAMLPath(metrics, []string{"auth", "tokens", service}, token)
		}
	}
	if loki := removeYAMLPathValue(metrics, "loki"); loki != nil {
		lokiToken := removeYAMLPathValue(loki, "token")
		if lokiToken != nil {
			if push := removeYAMLPathValue(lokiToken, "push"); push != nil {
				insertYAMLPath(loki, []string{"auth", "bearer_token"}, push)
			}
			if pull := removeYAMLPathValue(lokiToken, "pull"); pull != nil {
				insertYAMLPath(metrics, []string{"auth", "tokens", "loki"}, pull)
			}
		}
		moveYAMLPathOverride(loki, "url", "push_url")
		moveYAMLPathOverride(loki, "tenant", "tenant_id")
		moveYAMLPathOverride(loki, "debug", "forward_debug")
		moveYAMLPathOverride(loki, "username", "auth.username")
		moveYAMLPathOverride(loki, "password", "auth.password")
		moveYAMLPathOverride(loki, "environment", "labels.environment")
		if auth := yamlMapEntry(loki, "auth"); auth != nil && yamlMapEntry(auth, "type") == nil {
			if yamlMapEntry(auth, "username") != nil || yamlMapEntry(auth, "password") != nil {
				insertYAMLPath(auth, []string{"type"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "basic"})
			} else if yamlMapEntry(auth, "bearer_token") != nil {
				insertYAMLPath(auth, []string{"type"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "bearer"})
			}
		}
		logs := yamlMapEntry(server, "logs")
		if logs == nil {
			logs = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			insertYAMLPath(server, []string{"logs"}, logs)
			logs = yamlMapEntry(server, "logs")
		}
		remote := yamlMapEntry(logs, "remote")
		if remote == nil {
			remote = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			insertYAMLPath(logs, []string{"remote"}, remote)
			remote = yamlMapEntry(logs, "remote")
		}
		mergeSectionIntoServer(remote, "loki", loki)
	}
}

func normalizeCanonicalLogKinds(logs *yaml.Node) bool {
	changed := false
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		entry := yamlMapEntry(logs, kind)
		if entry == nil {
			continue
		}
		changed = moveYAMLPathOverride(entry, "type", "format") || changed
		changed = moveYAMLPathOverride(entry, "file", "filename") || changed
	}
	return changed
}

func normalizeLegacyLogKinds(logs *yaml.Node) bool {
	changed := false
	for _, kind := range []string{"access", "server", "error", "audit", "security", "debug"} {
		entry := yamlMapEntry(logs, kind)
		if entry == nil {
			continue
		}
		changed = moveYAMLPathWhenEmpty(entry, "format", "type") || changed
		changed = moveYAMLPathWhenEmpty(entry, "filename", "file") || changed
	}
	return changed
}

func normalizeInternalSectionsToCanonical(root *yaml.Node) bool {
	changed := false
	normalizeInternalContact(root)
	if notify := yamlMapEntry(root, "notify"); notify != nil {
		changed = normalizeInternalNotifications(notify) || changed
	}
	logs := yamlMapEntry(root, "log")
	if logs != nil {
		changed = normalizeLegacyLogKinds(logs) || changed
		if syslog := removeYAMLPathValue(logs, "remote.syslog"); syslog != nil {
			insertYAMLPath(logs, []string{"syslog"}, syslog)
			changed = true
		}
		if remote := yamlMapEntry(logs, "remote"); remote != nil && len(remote.Content) == 0 {
			removeYAMLPathValue(logs, "remote")
			changed = true
		}
	}
	if backup := yamlMapEntry(root, "backup"); backup != nil {
		changed = moveYAMLPathWhenEmpty(backup, "encryption_password", "encryption.password") || changed
	}
	metrics := yamlMapEntry(root, "metrics")
	for _, service := range []string{"prometheus", "grafana"} {
		if metrics != nil {
			if token := removeYAMLPathValue(metrics, "auth.tokens."+service); token != nil {
				insertYAMLPath(metrics, []string{service, "token"}, token)
				changed = true
			}
		}
	}
	if metrics != nil {
		if token := removeYAMLPathValue(metrics, "auth.tokens.loki"); token != nil {
			insertYAMLPath(metrics, []string{"loki", "token", "pull"}, token)
			changed = true
		}
	}
	if logs == nil {
		return changed
	}
	loki := removeYAMLPathValue(logs, "remote.loki")
	if loki == nil {
		return changed
	}
	changed = true
	if remote := yamlMapEntry(logs, "remote"); remote != nil && len(remote.Content) == 0 {
		removeYAMLPathValue(logs, "remote")
	}
	if metrics == nil {
		metrics = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		insertYAMLPath(root, []string{"metrics"}, metrics)
		metrics = yamlMapEntry(root, "metrics")
	}
	moveYAMLPathWhenEmpty(loki, "push_url", "url")
	moveYAMLPathWhenEmpty(loki, "tenant_id", "tenant")
	moveYAMLPathWhenEmpty(loki, "forward_debug", "debug")
	moveYAMLPathWhenEmpty(loki, "auth.username", "username")
	moveYAMLPathWhenEmpty(loki, "auth.password", "password")
	moveYAMLPathWhenEmpty(loki, "labels.environment", "environment")
	if token := removeYAMLPathValue(loki, "auth.bearer_token"); token != nil {
		insertYAMLPath(loki, []string{"token", "push"}, token)
	}
	if existing := yamlMapEntry(metrics, "loki"); existing != nil {
		mergeYAMLNode(loki, existing)
		insertYAMLPath(metrics, []string{"loki"}, loki)
	} else {
		insertYAMLPath(metrics, []string{"loki"}, loki)
	}
	return changed
}

func normalizeCanonicalNotifications(notify *yaml.Node) {
	if notify == nil {
		return
	}
	for _, field := range []string{"host", "port", "username", "password", "tls"} {
		moveYAMLPathOverride(notify, "email.smtp_"+field, "email.smtp."+field)
	}
	moveYAMLPathOverride(notify, "email.from_name", "email.from.name")
	moveYAMLPathOverride(notify, "email.from_email", "email.from.email")
	for _, event := range []string{"startup", "shutdown", "backup_complete", "backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "security_alert", "scheduler_error", "update_available", "update_installed", "update_failed", "update_staged", "ip_blocked"} {
		moveYAMLPathOverride(notify, "email.events_"+event, "email.events."+event)
	}
}

func normalizeInternalNotifications(notify *yaml.Node) bool {
	changed := false
	for _, field := range []string{"host", "port", "username", "password", "tls"} {
		changed = moveYAMLPathOverride(notify, "email.smtp."+field, "email.smtp_"+field) || changed
	}
	changed = moveYAMLPathOverride(notify, "email.from.name", "email.from_name") || changed
	changed = moveYAMLPathOverride(notify, "email.from.email", "email.from_email") || changed
	for _, event := range []string{"startup", "shutdown", "backup_complete", "backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "security_alert", "scheduler_error", "update_available", "update_installed", "update_failed", "update_staged", "ip_blocked"} {
		changed = moveYAMLPathOverride(notify, "email.events."+event, "email.events_"+event) || changed
	}
	return changed
}

func normalizeCanonicalContact(server *yaml.Node) {
	contact := yamlMapEntry(server, "contact")
	if contact == nil {
		return
	}
	for _, role := range []string{"admin", "general", "security", "abuse"} {
		roleNode := yamlMapEntry(contact, role)
		if roleNode == nil {
			continue
		}
		webhooks := yamlMapEntry(roleNode, "webhooks")
		if webhooks == nil {
			webhooks = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			insertYAMLPath(roleNode, []string{"webhooks"}, webhooks)
			webhooks = yamlMapEntry(roleNode, "webhooks")
		}
		for index := 0; index+1 < len(roleNode.Content); {
			key, value := roleNode.Content[index], roleNode.Content[index+1]
			if len(key.Value) <= len("webhooks_") || key.Value[:len("webhooks_")] != "webhooks_" {
				index += 2
				continue
			}
			name := key.Value[len("webhooks_"):]
			removeYAMLPathValue(roleNode, key.Value)
			insertYAMLPath(webhooks, []string{name}, value)
		}
	}
}

func normalizeInternalContact(root *yaml.Node) {
	contact := yamlMapEntry(root, "contact")
	if contact == nil {
		return
	}
	for _, role := range []string{"admin", "general", "security", "abuse"} {
		roleNode := yamlMapEntry(contact, role)
		if roleNode == nil {
			continue
		}
		webhooks := removeYAMLPathValue(roleNode, "webhooks")
		if webhooks == nil {
			continue
		}
		for index := 0; index+1 < len(webhooks.Content); index += 2 {
			key, value := webhooks.Content[index], webhooks.Content[index+1]
			insertYAMLPath(roleNode, []string{"webhooks_" + key.Value}, value)
		}
	}
}

func mergeSectionIntoServer(server *yaml.Node, name string, value *yaml.Node) {
	current := yamlMapEntry(server, name)
	if current != nil {
		mergeYAMLNode(current, value)
		return
	}
	appendNodeMap(server, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, value)
}

func moveYAMLPathOverride(root *yaml.Node, from, to string) bool {
	if root == nil {
		return false
	}
	value := removeYAMLPathValue(root, from)
	if value == nil {
		return false
	}
	insertYAMLPath(root, strings.Split(to, "."), value)
	return true
}

func insertCanonicalSection(root *yaml.Node, name string, value *yaml.Node) {
	current := yamlMapEntry(root, name)
	if current != nil {
		mergeYAMLNode(current, value)
		return
	}
	appendNodeMap(root, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, value)
}

func moveCanonicalLimitToServer(server, limit *yaml.Node) {
	limits := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	rateLimits := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for index := 0; index+1 < len(limit.Content); index += 2 {
		key, value := limit.Content[index], limit.Content[index+1]
		switch key.Value {
		case "read", "write", "health", "strict", "auth_failures", "global_burst":
			appendNodeMap(rateLimits, key, value)
		default:
			appendNodeMap(limits, key, value)
		}
	}
	if len(limits.Content) > 0 {
		mergeSectionIntoServer(server, "limits", limits)
	}
	if len(rateLimits.Content) > 0 {
		mergeSectionIntoServer(server, "rate_limit", rateLimits)
	}
}
