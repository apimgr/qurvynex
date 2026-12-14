package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCanonicalConfigSectionsMapToRuntimeAndBack(t *testing.T) {
	input := `server:
  port: "8080"
db:
  driver: sqlite
  url: /tmp/shortner.db
log:
  level: info
  access:
    type: nginx
    file: access.log
metrics:
  prometheus:
    token: mtr_prometheus
  grafana:
    token: mtr_grafana
  loki:
    enabled: true
    url: https://logs.example/api/push
    tenant: north
    token:
      push: push-token
      pull: pull-token
limit:
  max_body_size: 2MB
  read:
    requests: 90
proxy:
  trusted:
    - 192.0.2.10
token:
  max_linked: 12
contact:
  admin:
    webhooks_discord: https://discord.example/hook?token=endpoint
    webhooks_discord_secret: signing-secret
privacy:
  consent:
    policy_text: "Privacy information"
    policy_url: /server/privacy
    policy_version: v2
    buttons_decline: "No thanks"
    buttons_accept: "I Agree"
notify:
  email:
    smtp_host: smtp.example.test
    smtp_password: smtp-secret
    from_name: Shortner
    events_startup: true
`
	document, err := parseConfigDocument([]byte(input))
	if err != nil {
		t.Fatalf("parse canonical config: %v", err)
	}
	moveCanonicalSectionsToServer(document.Content[0])
	canonicalRuntime, _ := encodeYAML(document)
	if yamlPathValue(document.Content[0], "server.metrics.loki") != nil {
		t.Error("canonical Loki section remained under the metrics runtime node")
	}
	if yamlPathValue(document.Content[0], "server.logs.remote.loki") == nil {
		t.Error("canonical Loki section was not attached to runtime logs")
	}
	for _, path := range []string{"server.logs.access.format", "server.logs.remote.loki.push_url", "server.logs.remote.loki.auth.bearer_token"} {
		if yamlPathValue(document.Content[0], path) == nil {
			t.Errorf("canonical path was not mapped to runtime key %s; normalized config:\n%s", path, canonicalRuntime)
		}
	}
	cfg := Default("")
	if err := yaml.Unmarshal([]byte(input), cfg); err != nil {
		t.Fatalf("yaml.Unmarshal() error = %v", err)
	}
	if cfg.Server.Port != "8080" || cfg.Server.Database.URL != "/tmp/shortner.db" || cfg.Server.Logs.Level != "info" {
		t.Fatalf("server/db/log config = port %q, db %q, level %q", cfg.Server.Port, cfg.Server.Database.URL, cfg.Server.Logs.Level)
	}
	if cfg.Server.Logs.Access.Format != "nginx" || cfg.Server.Logs.Access.Filename != "access.log" {
		t.Fatalf("canonical log kind = %+v", cfg.Server.Logs.Access)
	}
	if cfg.Server.Metrics.Auth.Tokens.Prometheus != "mtr_prometheus" || cfg.Server.Metrics.Auth.Tokens.Grafana != "mtr_grafana" || cfg.Server.Metrics.Auth.Tokens.Loki != "pull-token" {
		t.Fatalf("canonical metrics tokens = %+v", cfg.Server.Metrics.Auth.Tokens)
	}
	if loki := cfg.Server.Logs.Remote.Loki; !loki.Enabled || loki.PushURL != "https://logs.example/api/push" || loki.TenantID != "north" || loki.Auth.BearerToken != "push-token" {
		t.Fatalf("canonical Loki config = %+v", loki)
	}
	if consent := cfg.Server.Privacy.Consent; consent.PolicyText != "Privacy information" || consent.PolicyURL != "/server/privacy" || consent.PolicyVersion != "v2" || consent.ButtonsDecline != "No thanks" || consent.ButtonsAccept != "I Agree" {
		t.Fatalf("canonical privacy consent policy = %+v", consent)
	}
	if cfg.Server.Limits.MaxBodySize != "2MB" || cfg.Server.RateLimit.Read.Requests != 90 {
		t.Fatalf("limit config = limits %+v, rates %+v", cfg.Server.Limits, cfg.Server.RateLimit)
	}
	if len(cfg.Server.TrustedProxies.Additional) != 1 || cfg.Server.TrustedProxies.Additional[0] != "192.0.2.10" {
		t.Fatalf("proxy config = %+v", cfg.Server.TrustedProxies)
	}
	if cfg.Server.Tokens.MaxLinked != 12 {
		t.Fatalf("token config = %+v", cfg.Server.Tokens)
	}
	if cfg.Server.Contact.Admin.Webhooks["discord"] != "https://discord.example/hook?token=endpoint" || cfg.Server.Contact.Admin.Webhooks["discord_secret"] != "signing-secret" {
		t.Fatalf("canonical contact webhook config = %+v", cfg.Server.Contact.Admin.Webhooks)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "smtp.example.test" || cfg.Server.Notifications.Email.SMTP.Password != "smtp-secret" || cfg.Server.Notifications.Email.From.Name != "Shortner" || !cfg.Server.Notifications.Email.Events.Startup {
		t.Fatalf("canonical notification config = %+v", cfg.Server.Notifications.Email)
	}

	cfg.firstRun = true
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	for _, path := range []string{"db:", "log:", "limit:", "proxy:", "token:"} {
		if !strings.Contains(string(encoded), "\n"+path) {
			t.Errorf("serialized canonical config lacks %q:\n%s", path, encoded)
		}
	}
	savedDocument, err := parseConfigDocument(encoded)
	if err != nil {
		t.Fatalf("parse saved canonical config: %v", err)
	}
	if yamlPathValue(savedDocument.Content[0], "log.access.type") == nil || yamlPathValue(savedDocument.Content[0], "log.access.file") == nil || yamlPathValue(savedDocument.Content[0], "metrics.loki.url") == nil {
		t.Fatalf("serialized settings lack canonical nested log/Loki keys:\n%s", encoded)
	}
	if yamlPathValue(savedDocument.Content[0], "log.remote") != nil {
		t.Fatalf("serialized settings retain the legacy empty remote-log section:\n%s", encoded)
	}
	if strings.Contains(string(encoded), "format: nginx") || strings.Contains(string(encoded), "filename: access.log") {
		t.Fatalf("serialized settings retain legacy log kind keys:\n%s", encoded)
	}
	secretData, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatalf("read saved secrets: %v", err)
	}
	if !strings.Contains(string(secretData), "prometheus:\n    token: mtr_prometheus") || !strings.Contains(string(secretData), "grafana:\n    token: mtr_grafana") || !strings.Contains(string(secretData), "push: push-token") || !strings.Contains(string(secretData), "pull: pull-token") {
		t.Fatalf("serialized secrets lack canonical metrics credentials:\n%s", secretData)
	}
	if !strings.Contains(string(secretData), "webhooks_discord:") || !strings.Contains(string(secretData), "webhooks_discord_secret:") || strings.Contains(string(secretData), "webhooks:\n") {
		t.Fatalf("serialized contact secrets lack canonical flattened webhook keys:\n%s", secretData)
	}
	if !strings.Contains(string(secretData), "smtp_password: smtp-secret") || strings.Contains(string(encoded), "smtp-secret") {
		t.Fatal("SMTP password was not stored under its canonical secrets.yml key")
	}
	for _, path := range []string{"database:", "logs:", "limits:", "rate_limit:", "trusted_proxies:", "tokens:"} {
		if strings.Contains(string(encoded), "\n  "+path) {
			t.Errorf("serialized config retains legacy server section %q:\n%s", path, encoded)
		}
	}
}

func TestOutputPreferencesAcceptBooleanSpellings(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"oui", true},
		{"enabled", true},
		{"niet", false},
		{"disabled", false},
	} {
		t.Run(test.value, func(t *testing.T) {
			cfg := Default("")
			input := "output:\n  color: " + test.value + "\n  emoji: " + test.value + "\n"
			if err := yaml.Unmarshal([]byte(input), cfg); err != nil {
				t.Fatalf("decode output preferences: %v", err)
			}
			Validate(cfg)
			want := "no"
			if test.want {
				want = "yes"
			}
			if cfg.Output.Color != want || cfg.Output.Emoji == nil || *cfg.Output.Emoji != test.want {
				t.Fatalf("output preferences = (%q, %v), want (%q, %t)", cfg.Output.Color, cfg.Output.Emoji, want, test.want)
			}
		})
	}
}

func TestInvalidOutputEmojiIsIgnoredAndWarned(t *testing.T) {
	cfg := Default("")
	if err := yaml.Unmarshal([]byte("output:\n  emoji: maybe\n"), cfg); err != nil {
		t.Fatalf("decode invalid output emoji: %v", err)
	}
	warnings := Validate(cfg)
	if cfg.Output.Emoji != nil {
		t.Fatalf("invalid output.emoji was not ignored: %v", *cfg.Output.Emoji)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "output.emoji") {
		t.Fatalf("warnings = %v, want invalid output.emoji warning", warnings)
	}
}
