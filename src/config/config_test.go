package config

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMigrateLegacyDNSCredentialsEncryptsAndFlattensValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	plain := `{"CF_DNS_API_TOKEN":"private-token"}`
	key := []byte(strings.Repeat("k", 32))
	sealed, err := encryptDNSCredential(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      credentials_encrypted: "+sealed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Default("")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	cfg.Server.TLS.LetsEncrypt.DNSProvider = "cloudflare"
	if err := MigrateLegacyDNSCredentials(path, cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.TLS.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] == "" || cfg.Server.TLS.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] == "private-token" {
		t.Fatal("legacy credential was not stored encrypted under its flat lego field")
	}
	stored, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "private-token") || !strings.Contains(string(stored), "CF_DNS_API_TOKEN") {
		t.Fatalf("secrets.yml has incorrect credential contents: %s", stored)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "credentials_encrypted") || strings.Contains(string(updated), "private-token") {
		t.Fatal("legacy DNS credential remains in server.yml")
	}
	if !strings.Contains(string(updated), "dns_provider: cloudflare") {
		t.Fatal("provider was not retained separately")
	}
}

func TestParseDNSKeyFileFormatsAndRejectsMD5(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("tsig-secret"))
	bind := []byte("key \"example.\" {\n  algorithm hmac-sha512.;\n  secret \"" + secret + "\";\n};\n")
	values, err := parseDNSKeyFile(bind)
	if err != nil || values.KeyName != "example." || values.Algorithm != "hmac-sha512." {
		t.Fatalf("BIND key parse failed: values=%+v err=%v", values, err)
	}
	certbot := []byte("dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = example.\ndns_rfc2136_secret = " + secret + "\ndns_rfc2136_algorithm = HMAC-SHA256\n")
	values, err = parseDNSKeyFile(certbot)
	if err != nil || values.Nameserver != "ns.example.test:53" || values.Algorithm != "hmac-sha256." {
		t.Fatalf("certbot key parse failed: values=%+v err=%v", values, err)
	}
	md5 := []byte("dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = example.\ndns_rfc2136_secret = " + secret + "\ndns_rfc2136_algorithm = HMAC-MD5\n")
	if _, err := parseDNSKeyFile(md5); err == nil {
		t.Fatal("MD5 TSIG algorithm was accepted")
	}
	missingAlgorithm := []byte("dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = example.\ndns_rfc2136_secret = " + secret + "\n")
	if _, err := parseDNSKeyFile(missingAlgorithm); err == nil {
		t.Fatal("certbot's implicit MD5 algorithm was accepted")
	}
}

func TestApplyDNSKeyFileImportPreservesUnchangedEncryptedValues(t *testing.T) {
	cfg := Default("")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	cfg.Server.TLS.LetsEncrypt.DNSCredentials = map[string]string{
		"DNSUPDATE_TSIG_FILE":      "/etc/certbot/dns.conf",
		"DNSUPDATE_TSIG_KEY":       "example.",
		"DNSUPDATE_TSIG_SECRET":    "tsig-secret",
		"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.",
		"DNSUPDATE_NAMESERVER":     "dns.example.test:53",
	}
	if _, err := SealDNSCredentials(cfg); err != nil {
		t.Fatal(err)
	}
	sealedSecret := cfg.Server.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"]
	sealedNameserver := cfg.Server.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_NAMESERVER"]
	changed := ApplyDNSKeyFileImport(cfg, DNSKeyFileImport{
		SettingPath: "/etc/certbot/dns.conf", KeyName: "example.",
		Secret: "tsig-secret", Algorithm: "hmac-sha256.", Nameserver: "other.example.test:53",
	})
	if len(changed) != 0 {
		t.Fatalf("unchanged import reported changed keys: %v", changed)
	}
	if cfg.Server.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"] != sealedSecret {
		t.Fatal("unchanged encrypted TSIG secret was replaced")
	}
	if cfg.Server.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_NAMESERVER"] != sealedNameserver {
		t.Fatal("import overwrote the configured nameserver")
	}
}

func TestReadDNSKeyFileIsReadOnlyRejectsSymlinksAndSeesNextStartChange(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := base64.StdEncoding.EncodeToString([]byte("tsig-secret"))
	path := filepath.Join(sslDir, "dns.conf")
	first := []byte("key \"example.\" {\n  algorithm hmac-sha256.;\n  secret \"" + secret + "\";\n};\n")
	if err := os.WriteFile(path, first, 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err := ReadDNSKeyFile(dir, "dns.conf")
	if err != nil || imported.Algorithm != "hmac-sha256." || imported.WarnReadable {
		t.Fatalf("ReadDNSKeyFile() = (%+v, %v)", imported, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(contents, first) {
		t.Fatalf("DNS key file changed during import: %v", err)
	}
	link := filepath.Join(sslDir, "linked.conf")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDNSKeyFile(dir, "linked.conf"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink was not refused: %v", err)
	}
	second := bytes.Replace(first, []byte("hmac-sha256"), []byte("hmac-sha512"), 1)
	if err := os.WriteFile(path, second, 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err = ReadDNSKeyFile(dir, "dns.conf")
	if err != nil || imported.Algorithm != "hmac-sha512." {
		t.Fatalf("next read did not pick up changed file: (%+v, %v)", imported, err)
	}
}

func TestMigrateLegacyDNSCredentialsFailurePreservesSourceAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  ssl:\n    dns01:\n      credentials_encrypted: enc:v1:invalid\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Default("")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	cfg.Server.TLS.LetsEncrypt.DNSProvider = "cloudflare"
	if err := MigrateLegacyDNSCredentials(path, cfg); err == nil {
		t.Fatal("expected failed legacy credential migration")
	}
	for _, name := range []string{"server.yml", "server.yml.bak"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(data) != string(original) {
			t.Fatalf("%s changed after failed migration", name)
		}
	}
	if !DNSMigrationDegraded() {
		t.Fatal("failed migration did not mark configuration health degraded")
	}
	dnsMigrationDegraded.Store(false)
}

func TestDefault(t *testing.T) {
	cfg := Default("/tmp/db")
	if cfg.Server.TLS.MinVersion != "TLS1.2" {
		t.Errorf("TLS.MinVersion = %q, want TLS1.2", cfg.Server.TLS.MinVersion)
	}
	if cfg.Server.TLS.LetsEncrypt.Challenge != "http-01" || cfg.Server.TLS.LetsEncrypt.Enabled {
		t.Errorf("Let's Encrypt defaults = %+v, want disabled HTTP-01", cfg.Server.TLS.LetsEncrypt)
	}
	if cfg.Server.Listen != "[::]" {
		t.Errorf("Listen = %q, want [::]", cfg.Server.Listen)
	}
	if cfg.Server.Port != "8090" {
		t.Errorf("Port = %q, want 8090", cfg.Server.Port)
	}
	if cfg.Server.BaseURL != "/" {
		t.Errorf("BaseURL = %q, want /", cfg.Server.BaseURL)
	}
	if cfg.Server.Database.Driver != "sqlite" {
		t.Errorf("Driver = %q, want sqlite", cfg.Server.Database.Driver)
	}
	if cfg.Server.Database.URL != "/tmp/db" {
		t.Errorf("Database.URL = %q, want /tmp/db", cfg.Server.Database.URL)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || !cfg.Server.Maintenance.Notify.OnEnter || !cfg.Server.Maintenance.Notify.OnExit {
		t.Errorf("Maintenance = %+v, want AI.md maintenance defaults", cfg.Server.Maintenance)
	}
	if cfg.Server.Token != "" {
		t.Errorf("Token = %q, want empty", cfg.Server.Token)
	}
	if cfg.Web.CORS.Policy != "*" || !cfg.Web.CSRF.Enabled || cfg.Web.CSRF.Secure != "auto" {
		t.Errorf("web security defaults = CORS:%+v CSRF:%+v", cfg.Web.CORS, cfg.Web.CSRF)
	}
	if !reflect.DeepEqual(cfg.Server.Pages.Contact.Antispam, ContactAntispam{
		Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, ReviewMinSeconds: 2, ReviewMaxSeconds: 900,
		PerIP: 5, PerEmail: 3, Global: 60, Window: "1h",
		MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24, DuplicateWindowHours: 24,
	}) {
		t.Errorf("Pages.Contact.Antispam = %+v, want spec defaults", cfg.Server.Pages.Contact.Antispam)
	}
}

func TestStagedSecretsPromoteEncryptionKeyWithoutChangingActiveFileEarly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	cfg := Default(path)
	oldKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	newKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	cfg.Server.Security.EncryptionKey = oldKey
	if err := SaveSecrets(path, cfg); err != nil {
		t.Fatalf("SaveSecrets() error = %v", err)
	}

	staged := *cfg
	staged.Server.Security.EncryptionKey = newKey
	if err := StageSecrets(path, &staged); err != nil {
		t.Fatalf("StageSecrets() error = %v", err)
	}
	active, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read active secrets: %v", err)
	}
	if !bytes.Contains(active, []byte(oldKey)) {
		t.Fatal("staging changed the active encryption key")
	}
	if got, exists, err := StagedEncryptionKey(path); err != nil || !exists || got != newKey {
		t.Fatalf("StagedEncryptionKey() = (%q, %t, %v)", got, exists, err)
	}
	stagedInfo, err := os.Stat(filepath.Join(dir, "secrets.yml.new"))
	if err != nil || stagedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("staged secrets permissions = (%v, %v), want 0600", stagedInfo, err)
	}
	if err := ActivateStagedSecrets(path); err != nil {
		t.Fatalf("ActivateStagedSecrets() error = %v", err)
	}
	active, err = os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatalf("read promoted secrets: %v", err)
	}
	if !bytes.Contains(active, []byte(newKey)) {
		t.Fatal("activation did not promote the staged encryption key")
	}
	if _, exists, err := StagedEncryptionKey(path); err != nil || exists {
		t.Fatalf("staged key after activation = (%t, %v), want absent", exists, err)
	}
}

func TestFirstRunSaveCreatesBaseConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	cfg, err := Load(path, filepath.Join(filepath.Dir(path), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.FirstRun() {
		t.Fatal("missing server.yml was not recognized as first run")
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() first-run config: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "server:") {
		t.Fatalf("first-run server.yml does not contain the base server settings: %s", data)
	}
}

func TestValidateGeoIPRemovesInvalidPolicyEntries(t *testing.T) {
	cfg := Default("")
	cfg.Server.GeoIP.UnknownBehavior = "block"
	cfg.Server.GeoIP.DenyCountries = []string{"US", "usa"}
	cfg.Server.GeoIP.ContentRestrictions = map[string][]string{"us": {"link:12", "link:slug"}, "BAD!": {"link:1"}}
	warnings := ValidateGeoIP(cfg)
	if cfg.Server.GeoIP.UnknownBehavior != "allow" || !reflect.DeepEqual(cfg.Server.GeoIP.DenyCountries, []string{"US"}) {
		t.Fatalf("validated GeoIP policy = %+v", cfg.Server.GeoIP)
	}
	if !reflect.DeepEqual(cfg.Server.GeoIP.ContentRestrictions, map[string][]string{"US": {"link:12"}}) {
		t.Fatalf("content restrictions = %#v", cfg.Server.GeoIP.ContentRestrictions)
	}
	if len(warnings) != 4 {
		t.Fatalf("warnings = %d, want 4: %v", len(warnings), warnings)
	}
}

func TestValidateGeoIPCombinesCaseFoldedSelectors(t *testing.T) {
	cfg := Default("")
	cfg.Server.GeoIP.ContentRestrictions = map[string][]string{
		"us": {"link:12"},
		"US": {"link:13"},
	}
	ValidateGeoIP(cfg)
	if !reflect.DeepEqual(cfg.Server.GeoIP.ContentRestrictions, map[string][]string{"US": {"link:13", "link:12"}}) {
		t.Fatalf("content restrictions = %#v", cfg.Server.GeoIP.ContentRestrictions)
	}
}

func TestValidateTLSSettings(t *testing.T) {
	cfg := Default("")
	cfg.Server.TLS.MinVersion = "TLS1.0"
	cfg.Server.TLS.Cert = "cert.pem"
	warnings := Validate(cfg)
	if len(warnings) == 0 || cfg.Server.TLS.MinVersion != "TLS1.2" || cfg.Server.TLS.Cert != "" || cfg.Server.TLS.Key != "" {
		t.Fatalf("Validate TLS = warnings %v, TLS %+v", warnings, cfg.Server.TLS)
	}
}

func TestValidateLetsEncryptSettings(t *testing.T) {
	cfg := Default("")
	cfg.Server.TLS.LetsEncrypt.Challenge = "dns-01"
	cfg.Server.TLS.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.TLS.LetsEncrypt.Domains = []string{"Example.com.", "*.example.com", "example.com"}
	Validate(cfg)
	if cfg.Server.TLS.LetsEncrypt.Challenge != "dns-01" || !reflect.DeepEqual(cfg.Server.TLS.LetsEncrypt.Domains, []string{"example.com", "*.example.com"}) {
		t.Fatalf("validated Let's Encrypt settings = %+v", cfg.Server.TLS.LetsEncrypt)
	}

	cfg = Default("")
	cfg.Server.TLS.LetsEncrypt.Challenge = "invalid"
	cfg.Server.TLS.LetsEncrypt.Domains = []string{"bad host"}
	warnings := Validate(cfg)
	if cfg.Server.TLS.LetsEncrypt.Challenge != "http-01" || len(cfg.Server.TLS.LetsEncrypt.Domains) != 0 || len(warnings) == 0 {
		t.Fatalf("invalid Let's Encrypt settings were not defaulted: %+v, warnings=%v", cfg.Server.TLS.LetsEncrypt, warnings)
	}
}

func TestDatabaseCacheDefaults(t *testing.T) {
	cfg := Default("server.db")
	if cfg.Server.Database.Cache.SyncInterval != "30s" || cfg.Server.Database.Cache.MaxAge != "1h" {
		t.Fatalf("cache defaults = %#v", cfg.Server.Database.Cache)
	}
}

func TestLoadMigratesLegacyServerTLSBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	encryptionKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	legacy := "server:\n  ssl:\n    enabled: true\n    cert: cert.pem\n    key: private.pem\n    min_version: TLS1.3\n    letsencrypt:\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: old-value\n  security:\n    encryption_key: " + encryptionKey + "\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "old-value") || strings.Contains(string(secretData), "old-value") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("DNS credential was not encrypted in secrets.yml; server=%s secrets=%s", data, secretData)
	}
	values, err := DNSCredentialValues(cfg)
	if err != nil || values["CF_DNS_API_TOKEN"] != "old-value" {
		t.Fatalf("DNS credential could not be read securely: values=%#v err=%v", values, err)
	}
	if !cfg.Server.TLS.Enabled || cfg.Server.TLS.Cert != "cert.pem" || cfg.Server.TLS.Key != "private.pem" || cfg.Server.TLS.MinVersion != "TLS1.3" || cfg.Server.TLS.LetsEncrypt.DNSProvider != "cloudflare" {
		t.Fatalf("legacy TLS settings were not preserved: %+v; migrated file %s", cfg.Server.TLS, data)
	}
}

func TestMigrateDNSKeyFilePathStaysInServerConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	configText := "server:\n  security:\n    encryption_key: " + key + "\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n        DNSUPDATE_TSIG_SECRET: plain-tsig-secret\n"
	if err := os.WriteFile(path, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatalf("MigrateSecretsFiles() error = %v", err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secretsData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverData), "/etc/certbot/dns.conf") || strings.Contains(string(serverData), "plain-tsig-secret") {
		t.Fatalf("server.yml must keep only the file path: %s", serverData)
	}
	if strings.Contains(string(secretsData), "/etc/certbot/dns.conf") || !strings.Contains(string(secretsData), "enc:v1:") {
		t.Fatalf("secrets.yml must contain the encrypted key and no path: %s", secretsData)
	}
}

func TestPeekDNSKeyFilePathMergesDropIns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: old.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-dns.yml"), []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := PeekDNSKeyFilePath(dir)
	if err != nil || got != "/etc/certbot/dns.conf" {
		t.Fatalf("PeekDNSKeyFilePath() = (%q, %v)", got, err)
	}
}

func TestPeekDNSKeyFilePathUsesCanonicalPrecedenceAndEmptyFallthrough(t *testing.T) {
	tests := []struct {
		name   string
		base   string
		dropIn string
		want   string
	}{
		{
			name:   "empty path falls through and other keys merge",
			base:   "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: base.conf\n",
			dropIn: "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: ''\n        DNSUPDATE_TSIG_KEY: other-key\n",
			want:   "base.conf",
		},
		{
			name: "canonical ssl path wins within a file",
			base: "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: legacy.conf\nssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: canonical.conf\n",
			want: "canonical.conf",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			if err := os.WriteFile(path, []byte(test.base), 0o600); err != nil {
				t.Fatal(err)
			}
			if test.dropIn != "" {
				dropDir := filepath.Join(dir, "server.d")
				if err := os.Mkdir(dropDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dropDir, "10-dns.yml"), []byte(test.dropIn), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := PeekDNSKeyFilePath(dir)
			if err != nil || got != test.want {
				t.Fatalf("PeekDNSKeyFilePath() = (%q, %v), want %q", got, err, test.want)
			}
		})
	}
}

func TestLocalizedPageBodyResolveFallback(t *testing.T) {
	body := LocalizedPageBody{
		Values: map[string]string{"fr": "premier", "default": "fallback", "es": "hola"},
		Order:  []string{"fr", "default", "es"},
		Has:    true,
	}
	for _, test := range []struct{ language, want string }{
		{"es", "hola"}, {"de", "fallback"},
	} {
		got, ok := body.Resolve(test.language)
		if !ok || got != test.want {
			t.Errorf("Resolve(%q) = (%q,%t), want (%q,true)", test.language, got, ok, test.want)
		}
	}
	delete(body.Values, "default")
	got, ok := body.Resolve("de")
	if !ok || got != "premier" {
		t.Errorf("Resolve() without default = (%q,%t), want (premier,true)", got, ok)
	}
}

func TestPrivacyPeriodSupportsPlainAndLocalizedValues(t *testing.T) {
	for _, test := range []struct {
		name string
		yaml string
		lang string
		want string
	}{
		{name: "plain", yaml: "period: Plain retention text", lang: "fr", want: "Plain retention text"},
		{name: "localized", yaml: "period:\n  en: English text\n  default: Fallback text", lang: "en", want: "English text"},
		{name: "default fallback", yaml: "period:\n  en: English text\n  default: Fallback text", lang: "fr", want: "Fallback text"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg struct {
				Period PrivacyPeriod `yaml:"period"`
			}
			if err := yaml.Unmarshal([]byte(test.yaml), &cfg); err != nil {
				t.Fatalf("yaml.Unmarshal() error = %v", err)
			}
			if got := cfg.Period.Resolve(test.lang); got != test.want {
				t.Errorf("Resolve(%q) = %q, want %q", test.lang, got, test.want)
			}
		})
	}
}

func TestLogKindInheritsDefaults(t *testing.T) {
	logs := Default("/db").Server.Logs
	access, ok := logs.EffectiveLogKind("access")
	if !ok || access.Format != "apache" || access.Rotate != "monthly" || access.Keep != "none" {
		t.Fatalf("effective access log = %+v, ok=%v", access, ok)
	}
	server, ok := logs.EffectiveLogKind("server")
	if !ok || server.Rotate != "weekly,50MB" || server.Keep != "none" {
		t.Fatalf("effective server log = %+v, ok=%v", server, ok)
	}
	if _, ok := logs.EffectiveLogKind("unknown"); ok {
		t.Fatal("unknown log kind should not resolve")
	}
}

func TestLoadMissingFileReturnsDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist", "server.yml")

	cfg, err := Load(path, "/db/path")
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}
	want := Default("/db/path")
	if cfg.Server.Port != want.Server.Port || cfg.Server.Database.URL != want.Server.Database.URL || !cfg.FirstRun() {
		t.Errorf("Load() = port %q database %q first-run %v; want defaults and first-run initialization", cfg.Server.Port, cfg.Server.Database.URL, cfg.FirstRun())
	}
}

func TestLoadParsesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	yamlContent := "server:\n  token: existing-token\n  address: 127.0.0.1\n  port: \"9999\"\n  baseurl: /short/\n  database:\n    driver: libsql\n    url: mydb\n"
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/unused")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Token != "existing-token" {
		t.Errorf("Token = %q, want existing-token", cfg.Server.Token)
	}
	if cfg.Server.Listen != "127.0.0.1" {
		t.Errorf("Listen = %q, want 127.0.0.1", cfg.Server.Listen)
	}
	if cfg.Server.Port != "9999" {
		t.Errorf("Port = %q, want 9999", cfg.Server.Port)
	}
	if cfg.Server.Database.Driver != "libsql" {
		t.Errorf("Driver = %q, want libsql", cfg.Server.Database.Driver)
	}
}

func TestLoadDropsRemovedDatabaseCacheToggles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := "server:\n  database:\n    cache:\n      enabled: false\n      offline_mode: false\n      sync_interval: 1m\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyKeysInPlace(path); err != nil {
		t.Fatalf("migrateLegacyKeysInPlace() error = %v", err)
	}

	cfg, err := Load(path, "/unused")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Database.Cache.SyncInterval != "1m" {
		t.Fatalf("sync_interval = %q, want preserved 1m", cfg.Server.Database.Cache.SyncInterval)
	}
}

func TestLoadParsesNumericServerPortAsString(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8090\n"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/unused")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Port != "8090" {
		t.Errorf("Port = %q, want decimal string 8090", cfg.Server.Port)
	}
}

func TestMigrateAreaFilesPreservesValuesAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  address: 127.0.0.1\n  port: '9000'\n  branding:\n    title: Example\n  logs:\n    level: debug\ndatabase:\n  type: libsql\n  primary:\n    url: https://db.example\nweb:\n  ui:\n    theme: light\n  robots:\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "address: 127.0.0.1") || !strings.Contains(string(data), "title: Example") {
		t.Fatalf("server.yml = %q, err %v; expected settings to remain in place", data, err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(serverData), "driver: libsql") || !strings.Contains(string(serverData), "url: https://db.example") {
		t.Fatalf("server.yml database migration = %q, err %v", serverData, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("migration unexpectedly created server.d: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil || string(first) != string(second) {
		t.Fatalf("second migration changed server.yml: err %v", err)
	}
}

func TestMigrateAreaFilesKeepsDropInPathPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  branding:\n    title: Base title\n    description: Base description\n"
	override := "server:\n  branding:\n    title: Drop-in title\n"
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyDropIn := filepath.Join(dir, "yaml.d", "50-custom.yml")
	if err := os.WriteFile(legacyDropIn, []byte(override), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dir, "server.d", "50-custom.yml")
	currentOverride, err := os.ReadFile(dropIn)
	if err != nil || !strings.Contains(string(currentOverride), "branding:\n  title: Drop-in title") {
		t.Fatalf("migration did not move the overriding drop-in to the canonical path: %s", currentOverride)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d", "50-custom.yml")); err != nil {
		t.Fatalf("legacy drop-in directory was not renamed: %v", err)
	}
	cfg, err := Load(path, "/unused")
	if err != nil || cfg.Server.Branding.Title != "Drop-in title" || cfg.Server.Branding.Description != "Base description" {
		t.Fatal("configuration precedence changed after area migration")
	}
}

func TestMigrateTopLevelCLISettingsToMaintenanceArea(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("cli:\n  binary_download:\n    dir: /srv/qurvynex/cli\n    require_auth: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "cli:") || !strings.Contains(string(data), "require_auth: true") {
		t.Fatalf("server.yml = %q, err %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("migration unexpectedly created server.d: %v", err)
	}
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CLI.BinaryDownload.Dir != "/srv/qurvynex/cli" || !cfg.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI config = %+v", cfg.CLI.BinaryDownload)
	}
}

func TestMigrateAreaFilesRenamesLegacyKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  title: Legacy title\n  pages:\n    about:\n      content: Legacy about\n  logging:\n    level: debug\n  schedule:\n    geoip_update: '@daily'\nweb:\n  ui:\n    favicon: old.ico\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(migrated), "branding:") || !strings.Contains(string(migrated), "geoip_update:") || !strings.Contains(string(migrated), "@daily") {
		t.Fatalf("in-place migration = %q, err %v", migrated, err)
	}
}

func TestMigrateLegacyEmailSettingsToNotify(t *testing.T) {
	document, err := parseConfigDocument([]byte(`notify:
  email:
    smtp_host: canonical.example
server:
  email:
    smtp:
      host: legacy.example
      port: 587
      username: legacy-user
      tls: required
      password: legacy-secret
    from_name: Legacy sender
    from_email: legacy@example.test
  notifications:
    email:
      smtp:
        host: notification.example
        password: notification-secret
      from_name: Notification sender
      from_email: notification@example.test
`))
	if err != nil {
		t.Fatal(err)
	}
	if !migrateLegacyConfig(document.Content[0]) {
		t.Fatal("legacy email settings were not normalized")
	}
	root := document.Content[0]
	for path, want := range map[string]string{
		"notify.email.smtp_host":     "canonical.example",
		"notify.email.smtp_port":     "587",
		"notify.email.smtp_username": "legacy-user",
		"notify.email.smtp_tls":      "required",
		"notify.email.smtp_password": "notification-secret",
		"notify.email.from_name":     "Notification sender",
		"notify.email.from_email":    "notification@example.test",
	} {
		if got := yamlPathValue(root, path); got == nil || got.Value != want {
			t.Errorf("%s = %v, want %q", path, got, want)
		}
	}
	for _, path := range []string{
		"server.email.smtp.host", "server.email.smtp.password", "server.email.from_name",
		"server.notifications.email.smtp.host", "server.notifications.email.smtp.password",
		"server.notifications.email.from_name",
	} {
		if got := yamlPathValue(root, path); got != nil {
			t.Errorf("legacy path %s remains: %#v", path, got)
		}
	}
}

func TestMigrateAreaFilesPreservesRemovedAuthLimitsInBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("rate_limit:\n  auth:\n    login: 3\nlimits:\n  auth:\n    password_reset: 2\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if !bytes.Equal(backup, original) {
		t.Fatalf("migration backup = %q, want original %q", backup, original)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "auth:") {
		t.Fatalf("removed auth limits remain in canonical configuration: %s", migrated)
	}
}

func TestMigrateCanonicalDatabaseKeysPreservesValidSettings(t *testing.T) {
	document, err := parseConfigDocument([]byte("db:\n  type: sqlite\n  driver: libsql\n  primary:\n    url: https://legacy.example\n    pool: 7\n  url: https://canonical.example\n  sqlite: ignored.db\n  cache:\n    enabled: false\n    offline_mode: true\n    url: https://cache.example\n    ttl: 30s\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !migrateLegacyConfig(document.Content[0]) {
		t.Fatal("legacy database keys were not normalized")
	}
	database := yamlPathValue(document.Content[0], "db")
	for path, want := range map[string]string{
		"driver":    "libsql",
		"url":       "https://canonical.example",
		"pool":      "7",
		"cache.url": "https://cache.example",
		"cache.ttl": "30s",
	} {
		if got := yamlPathValue(database, path); got == nil || got.Value != want {
			t.Errorf("db.%s = %v, want %q", path, got, want)
		}
	}
	for _, path := range []string{"type", "primary", "sqlite", "cache.enabled", "cache.offline_mode"} {
		if got := yamlPathValue(database, path); got != nil {
			t.Errorf("legacy db.%s remains: %#v", path, got)
		}
	}
}

func TestCanonicalSchedulerMigrationKeepsTimeoutAndRemovesRetention(t *testing.T) {
	document, err := parseConfigDocument([]byte("scheduler:\n  backup_daily:\n    enabled: true\n    schedule: '@daily'\n    timeout: 2h\n    retention: 7d\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !migrateLegacyConfig(document.Content[0]) {
		t.Fatal("scheduler task schema was not normalized")
	}
	if got := yamlPathValue(document.Content[0], "scheduler.backup_daily.timeout"); got == nil || got.Value != "2h" {
		t.Errorf("scheduler.backup_daily.timeout = %v, want 2h", got)
	}
	if got := yamlPathValue(document.Content[0], "scheduler.backup_daily.retention"); got != nil {
		t.Errorf("scheduler.backup_daily.retention remains: %#v", got)
	}
}

func TestLoadUsesCanonicalTopLevelConfigSections(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	content := "server:\n  port: '8091'\nssl:\n  enabled: true\ndb:\n  driver: sqlite\nscheduler:\n  backup_hourly:\n    schedule: '@hourly'\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.Server.TLS.Enabled || cfg.Server.Database.Driver != "sqlite" {
		t.Fatalf("canonical sections did not load: ssl=%+v db=%+v", cfg.Server.TLS, cfg.Server.Database)
	}
	if task := cfg.Server.Scheduler.Tasks["backup_hourly"]; !task.Enabled || task.Schedule != "@hourly" {
		t.Fatalf("canonical scheduler task = %+v", task)
	}
}

func TestLegacyDNSProviderConflictIsPreservedAndDegrades(t *testing.T) {
	resetLegacyDNSProviderConflict()
	document, err := parseConfigDocument([]byte("server:\n  ssl:\n    dns01:\n      provider: cloudflare\n    letsencrypt:\n      provider: route53\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !migrateLegacyConfig(document.Content[0]) {
		t.Fatal("legacy sections were not normalized")
	}
	for _, path := range []string{"ssl.dns01.provider", "ssl.letsencrypt.provider"} {
		if got := yamlPathValue(document.Content[0], path); got == nil {
			t.Errorf("conflicting alias %s was removed", path)
		}
	}
	if yamlPathValue(document.Content[0], "ssl.letsencrypt.dns_provider") != nil {
		t.Fatal("conflicting aliases created a canonical provider")
	}
	if !DNSMigrationDegraded() {
		t.Fatal("DNS provider conflict did not degrade configuration health")
	}
	if got := strings.Join((&Config{}).HealthDegradedReasons(), ","); got != "config_conflict" {
		t.Fatalf("health degraded reasons = %q, want config_conflict", got)
	}
}

func TestLegacyDNSProviderConflictCreatesBackupWithoutRewritingSource(t *testing.T) {
	resetLegacyDNSProviderConflict()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("ssl:\n  dns01:\n    provider: cloudflare\n  letsencrypt:\n    provider: route53\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.yml", "server.yml.bak"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(data, original) {
			t.Errorf("%s changed despite the conflicting provider aliases", name)
		}
	}
	info, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("backup permissions = %04o, want 0600", info.Mode().Perm())
	}
	if !DNSMigrationDegraded() {
		t.Fatal("conflicting aliases did not degrade configuration health")
	}
}

func TestReadOnlyLegacyMigrationUsesCanonicalInMemoryValues(t *testing.T) {
	resetLegacyDNSProviderConflict()
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  title: Legacy title\n  ssl:\n    letsencrypt:\n      provider: cloudflare\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyAreaMigrationWriteFailed.Store(true)
	legacyAreaFallbackWarningLogged.Store(false)
	t.Cleanup(func() {
		legacyAreaMigrationWriteFailed.Store(false)
		legacyAreaFallbackWarningLogged.Store(false)
		resetLegacyDNSProviderConflict()
	})
	merged, _, err := readMergedConfigWithLocations(path)
	if err != nil {
		t.Fatal(err)
	}
	document, err := parseConfigDocument(merged)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"branding.title":               "Legacy title",
		"ssl.letsencrypt.dns_provider": "cloudflare",
	} {
		if got := yamlPathValue(document.Content[0], path); got == nil || got.Value != want {
			t.Errorf("in-memory %s = %v, want %q", path, got, want)
		}
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(unchanged), "server:\n  title: Legacy title") {
		t.Fatalf("read-only fallback modified source file: %q, err %v", unchanged, err)
	}
}

func TestCORSUsesWebPolicyAndMigratesLegacyOrigins(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("web:\n  cors: 'remote,https://client.example'\n"), &cfg); err != nil {
		t.Fatalf("unmarshal web.cors policy: %v", err)
	}
	if cfg.Web.CORS.Policy != "remote,https://client.example" || len(cfg.Web.CORS.AllowedOrigins) != 1 || cfg.Web.CORS.AllowedOrigins[0] != "https://client.example" {
		t.Fatalf("CORS policy = %+v", cfg.Web.CORS)
	}
	if err := yaml.Unmarshal([]byte("web:\n  cors: 'https://client.example/path'\n"), &cfg); err == nil {
		t.Fatal("accepted an explicit CORS origin with a path")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  cors:\n    allowed_origins:\n      - https://client.example\n      - https://admin.example\n    allow_credentials: true\n    max_age: 600\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatalf("MigrateAreaFiles(): %v", err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), `cors: https://client.example,https://admin.example`) || strings.Contains(string(migrated), "server:\n  cors:") {
		t.Fatalf("legacy CORS was not migrated to the policy string: %s", migrated)
	}
}

func TestMigrateRemovedConfigurationKeysInPlace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  backup:\n    disk_threshold: 80\n  compliance:\n    enabled: true\n  contact:\n    antispam:\n      strikes: 5\n  csrf:\n    enabled: false\n    secure: auto\n    cookie_name: old_csrf\n    header_name: X-Old-CSRF\n    token_length: 16\n  restore:\n    max_file_size: 1G\n    max_ratio: 20\nweb:\n  well_known:\n    webfinger:\n      enabled: true\n  llms:\n    enabled: true\nprivacy:\n  content:\n    custom: ignored\nmcp:\n  enabled: true\nlimit:\n  enabled: true\n  requests: 10\n  window: 1m\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(migrated)
	for _, removed := range []string{"llms:", "content:", "mcp:", "requests: 10", "window: 1m"} {
		if strings.Contains(text, removed) {
			t.Errorf("legacy key %q remains after migration: %s", removed, text)
		}
	}
	for _, preserved := range []string{"disk_threshold: 80", "antispam:", "strikes: 5", "cookie_name: old_csrf", "header_name: X-Old-CSRF", "token_length: 16", "max_file_size: 1G", "max_ratio: 20", "well_known:"} {
		if !strings.Contains(text, preserved) {
			t.Errorf("unlisted key %q was deleted instead of preserved: %s", preserved, text)
		}
	}
	if !strings.Contains(text, "web:") || !strings.Contains(text, "csrf:") || !strings.Contains(text, "enabled: false") || strings.Contains(text, "server:\n  csrf:") {
		t.Errorf("CSRF configuration was not moved to web.csrf: %s", text)
	}
}

func TestLegacyScheduleUnknownAndMalformedValuesRemainBackedUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  schedule:\n    invented_task: '@daily'\n    geoip_update: 'not a schedule'\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || string(backup) != legacy {
		t.Fatal("unknown legacy schedules were not preserved in the migration backup")
	}
	current, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(current), "invented_task") || !strings.Contains(string(current), "not a schedule") {
		t.Fatal("unknown or malformed legacy schedules were removed from server.yml")
	}
}

func TestLegacyAppSecretMigrationIsLossless(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  security:\n    installation_secret: old-installation-secret\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	secrets, err := ReadLegacyAppSecrets(path)
	if err != nil || secrets["installation_secret"] != "old-installation-secret" {
		t.Fatalf("ReadLegacyAppSecrets() = %v, err %v", secrets, err)
	}
	if err := RemoveLegacyAppSecrets(path); err != nil {
		t.Fatal(err)
	}
	remaining, err := ReadLegacyAppSecrets(path)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("legacy secrets remain: %v, err %v", remaining, err)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("migration backup missing: %v", err)
	}
}

func TestLoadMergesDropInsInFilenameOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("server.yml", "server:\n  address: 127.0.0.1\n  limits:\n    max_body_size: 100\n")
	if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("yaml.d/10-first.yml", "server:\n  limits:\n    max_body_size: 200\n    read_timeout: 300s\n")
	write("yaml.d/20-last.yaml", "server:\n  port: '9000'\n  limits:\n    max_body_size: 400\n")
	write("yaml.d/30-ignore.bak", "not: [valid")
	if err := os.Mkdir(filepath.Join(dir, "yaml.d", "40-directory.yml"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1" || cfg.Server.Port != "9000" || cfg.Server.Limits.MaxBodySize != "400" || cfg.Server.Limits.ReadTimeout != "300s" {
		t.Fatalf("merged config = address %q port %q limits %+v", cfg.Server.Listen, cfg.Server.Port, cfg.Server.Limits)
	}
}

func TestLoadFallsBackToLowerLayerForInvalidDropInValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: '9000'\n  ssl:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	invalid := "server:\n  port: 'not-a-port'\n  ssl:\n    enabled: invalid\n"
	if err := os.WriteFile(filepath.Join(dropDir, "10-invalid.yml"), []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Port != "9000" || !cfg.Server.TLS.Enabled {
		t.Fatalf("configuration after invalid drop-in = port %q, TLS enabled %t; want lower-layer values", cfg.Server.Port, cfg.Server.TLS.Enabled)
	}
}

func TestLoadOutputEmojiFallsBackForInvalidAndNullDropInValues(t *testing.T) {
	for name, value := range map[string]string{"invalid": "maybe", "null": "null"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			if err := os.WriteFile(path, []byte("output:\n  emoji: true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dropDir := filepath.Join(dir, "server.d")
			if err := os.Mkdir(dropDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dropDir, "10-output.yml"), []byte("output:\n  emoji: "+value+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path, filepath.Join(dir, "server.db"))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.Output.Emoji == nil || !*cfg.Output.Emoji {
				t.Fatalf("output.emoji = %v, want lower-layer true", cfg.Output.Emoji)
			}
		})
	}
}

func TestValidateConfigReloadFilesDistinguishesInvalidScalarsFromContainers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if keys, err := ValidateConfigReloadFiles(path); err != nil || len(keys) != 0 {
		t.Fatalf("invalid scalar reload validation = keys %v, error %v; want fallthrough", keys, err)
	}
	if err := os.WriteFile(path, []byte("web:\n  ui: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := ValidateConfigReloadFiles(path)
	if err == nil || !slices.Contains(keys, "web.ui") {
		t.Fatalf("wrong container reload validation = keys %v, error %v; want web.ui rejection", keys, err)
	}
	if err := os.WriteFile(path, []byte("server: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if keys, err := ValidateConfigReloadFiles(path); err == nil || len(keys) != 0 {
		t.Fatalf("malformed reload validation = keys %v, error %v; want parse rejection", keys, err)
	}
}

func TestCheckPrivateConfigPermissionsRepairsWatchedPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dropDir, "10-extra.yml")
	if err := os.WriteFile(dropIn, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateConfigPermissions(path); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]os.FileMode{path: 0o600, dropDir: 0o700, dropIn: 0o600} {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("mode for %s = %04o, want %04o", target, info.Mode().Perm(), want)
		}
	}
}

func TestValidateContactCaptchaFallsBackToSimple(t *testing.T) {
	cfg := Default("")
	cfg.Server.Pages.Contact.Captcha = "recaptcha"
	warnings := Validate(cfg)
	if cfg.Server.Pages.Contact.Captcha != "simple" {
		t.Fatalf("contact CAPTCHA = %q, want simple", cfg.Server.Pages.Contact.Captcha)
	}
	if !anyContains(warnings, "captcha_site_key") {
		t.Fatalf("warnings = %v, want missing site key warning", warnings)
	}
}

func TestChangedConfigKeysReturnsCanonicalPathsOnly(t *testing.T) {
	previous := Default("")
	next := Default("")
	next.Server.Port = "8099"
	next.Server.TLS.Enabled = true
	keys := ChangedConfigKeys(previous, next)
	if !slices.Contains(keys, "server.port") || !slices.Contains(keys, "ssl.enabled") {
		t.Fatalf("changed keys = %v, want server.port and ssl.enabled", keys)
	}
	if strings.Contains(strings.Join(keys, " "), "8099") {
		t.Fatalf("changed keys contain a config value: %v", keys)
	}
}

func TestLoadIgnoresDuplicateAndNullDropInValues(t *testing.T) {
	for name, content := range map[string]string{
		"duplicate": "server:\n  port: '1'\n  port: '2'\n",
		"null":      "server:\n  port: null\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "server.yml")
			if err := os.WriteFile(path, []byte("server:\n  port: '9000'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "yaml.d", "10-invalid.yml"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path, "/db")
			if err != nil {
				t.Fatalf("Load() error = %v, want invalid drop-in ignored", err)
			}
			if cfg.Server.Port != "9000" {
				t.Fatalf("port = %q, want server.yml value after invalid drop-in was ignored", cfg.Server.Port)
			}
		})
	}
}

func TestLoadUsesDropInsWhenServerFileIsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "yaml.d", "10-port.yml"), []byte("server:\n  port: '9123'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Port != "9123" {
		t.Fatalf("port = %q, want 9123", cfg.Server.Port)
	}
}

func TestLoadMigratesDropInCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  address: 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "yaml.d", "10-token.yml"), []byte("server:\n  token: dropin-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Token != "dropin-token" {
		t.Fatalf("token = %q, want drop-in value", cfg.Server.Token)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretData), "dropin-token") {
		t.Fatalf("secrets.yml = %q, err %v; want migrated token", secretData, err)
	}
	dropInData, err := os.ReadFile(filepath.Join(dir, "yaml.d", "10-token.yml"))
	if err != nil || strings.Contains(string(dropInData), "dropin-token") {
		t.Fatalf("drop-in still contains secret: %q, err %v", dropInData, err)
	}
	backupData, err := os.ReadFile(filepath.Join(dir, "yaml.d", "10-token.yml.bak"))
	if err != nil || !strings.Contains(string(backupData), "dropin-token") {
		t.Fatal("credential migration did not preserve the changed drop-in source")
	}
}

func TestMigrateConnectionStringCredentialsIntoSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	urlValue := "libsql://qurvynex.example.test?authToken=very-secret-token"
	if err := os.WriteFile(path, []byte("server:\n  database:\n    driver: libsql\n    url: "+urlValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(serverData), "very-secret-token") {
		t.Fatalf("server.yml contains DB credential: %q, err %v", serverData, err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretData), "very-secret-token") {
		t.Fatalf("secrets.yml missing DB credential: %q, err %v", secretData, err)
	}
	cfg, err := Load(path, "/tmp/server.db")
	if err != nil || cfg.Server.Database.URL != urlValue || cfg.Server.Database.Driver != "libsql" {
		t.Fatalf("Load() database = %#v, err %v", cfg.Server.Database, err)
	}
}

func TestPeekServerPortReadsOnlyPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	content := "server:\n  address: 127.0.0.1\n  port: \"443,8443\"\n  token: test-token\nweb:\n  unknown_setting: ignored\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	address, got, err := PeekServerSettings(path)
	if err != nil || got != "443,8443" || address != "127.0.0.1" {
		t.Fatalf("PeekServerSettings() = %q, %q, %v", address, got, err)
	}
	missingAddress, missingPort, err := PeekServerSettings(filepath.Join(t.TempDir(), "missing.yml"))
	if err != nil || missingAddress != "" || missingPort != "" {
		t.Fatalf("PeekServerSettings(missing) = %q, %q, %v", missingAddress, missingPort, err)
	}
}

func TestPeekServerTLSEnabledLoadsCanonicalSSLSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8443\nssl:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !PeekServerTLSEnabled(path) {
		t.Fatal("PeekServerTLSEnabled() = false for canonical ssl.enabled")
	}
}

func TestPeekServerStartupSettingsMergesDaemonizeDropIns(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: \"8090\"\n  daemonize: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(root, "yaml.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-runtime.yml"), []byte("server:\n  daemonize: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	address, port, daemonize, err := PeekServerStartupSettings(path)
	if err != nil || address != "" || port != "8090" || !daemonize {
		t.Fatalf("PeekServerStartupSettings() = (%q, %q, %t, %v)", address, port, daemonize, err)
	}
}

func TestPeekDirectorySettingsMergesDropIns(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("data:\n  dir: /base/data\nlog:\n  dir: /base/log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(root, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-directories.yml"), []byte("data:\n  dir: /drop/data\ncache:\n  dir: /drop/cache\nbackup:\n  dir: /drop/backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataDir, logDir, cacheDir, backupDir := PeekDirectorySettings(path)
	if dataDir != "/drop/data" || logDir != "/base/log" || cacheDir != "/drop/cache" || backupDir != "/drop/backup" {
		t.Fatalf("PeekDirectorySettings() = (%q, %q, %q, %q)", dataDir, logDir, cacheDir, backupDir)
	}
}

func TestPeekServerDefaultLanguageMergesDropInsWithoutMigratingConfig(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  i18n:\n    default_language: en\n  token: plain-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(root, "yaml.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-language.yml"), []byte("server:\n  i18n:\n    default_language: es\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := PeekServerDefaultLanguage(path); got != "es" {
		t.Fatalf("PeekServerDefaultLanguage() = %q, want es", got)
	}
	if _, err := os.Stat(filepath.Join(root, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("language peek created or touched secrets.yml: %v", err)
	}
}

func TestLoadSupportsLegacyListenKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  listen: 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "unused")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != "127.0.0.1" {
		t.Fatalf("legacy server.listen = %q, want 127.0.0.1", cfg.Server.Listen)
	}
}

func TestValidServerAddress(t *testing.T) {
	for _, address := range []string{"0.0.0.0", "127.0.0.1", "[::]", "localhost", "server.example.org"} {
		if !ValidServerAddress(address) {
			t.Errorf("ValidServerAddress(%q) = false", address)
		}
	}
	for _, address := range []string{"", "bad address", "127.0.0.1:8080", "http://example.org", "-invalid.example"} {
		if ValidServerAddress(address) {
			t.Errorf("ValidServerAddress(%q) = true", address)
		}
	}
}

// TestLoadPartialSchedulerOverridePreservesOtherDefaults confirms that an
// operator server.yml overriding one AI.md PART 18 task keeps every other
// built-in task (schedule/enabled) intact.
func TestLoadPartialSchedulerOverridePreservesOtherDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	yamlContent := "scheduler:\n  backup_hourly:\n    schedule: \"@hourly\"\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/unused")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if got := cfg.Server.Scheduler.Tasks["backup_hourly"]; !got.Enabled {
		t.Errorf("backup_hourly.Enabled = %v, want true (operator override)", got.Enabled)
	}
	want := Default("/unused").Server.Scheduler.Tasks
	for id, def := range want {
		if id == "backup_hourly" {
			continue
		}
		got, ok := cfg.Server.Scheduler.Tasks[id]
		if !ok {
			t.Errorf("task %q missing after partial override — default was silently dropped", id)
			continue
		}
		if got.Schedule != def.Schedule || got.Enabled != def.Enabled {
			t.Errorf("task %q = %+v, want default %+v", id, got, def)
		}
	}
	if len(cfg.Server.Scheduler.Tasks) != len(want) {
		t.Errorf("len(Tasks) = %d, want %d (all built-in tasks present)", len(cfg.Server.Scheduler.Tasks), len(want))
	}
}

func TestValidateSchedulerKeepsRequiredTasksEnabled(t *testing.T) {
	cfg := Default("/unused")
	task := cfg.Server.Scheduler.Tasks["health_probe"]
	task.Enabled = false
	cfg.Server.Scheduler.Tasks["health_probe"] = task
	warnings := validateScheduler(cfg, Default("/unused"))
	if !cfg.Server.Scheduler.Tasks["health_probe"].Enabled {
		t.Fatal("health_probe.Enabled = false after validation, want required task enabled")
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "health_probe.enabled cannot be disabled") {
		t.Fatalf("warnings = %v, want non-disableable task warning", warnings)
	}
}

func TestLoadInvalidYAMLFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: [this is not valid: yaml"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/db")
	if err != nil || cfg.Server.Port != Default("/db").Server.Port {
		t.Fatalf("Load() = %+v, %v; want default configuration", cfg, err)
	}
}

func TestApplyConnectionEnvironmentPrecedenceAndSchemes(t *testing.T) {
	t.Setenv("DATABASE_URL", "libsql://user:secret@db.example.test?authToken=token")
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("CACHE_URL", "rediss://:secret@cache.example.test:6379/0")
	cfg := Default("/tmp/server.db")
	cfg.firstRun = true
	warnings := ApplyConnectionEnvironment(cfg)
	if cfg.Server.Database.URL != "libsql://user:secret@db.example.test?authToken=token" || cfg.Server.Database.Driver != "libsql" {
		t.Fatalf("database env override = %#v", cfg.Server.Database)
	}
	if cfg.Server.Cache.Type != "redis" || !cfg.Server.Cache.TLS || !cfg.Server.Cache.TLSSkipVerify {
		t.Fatalf("cache URL mapping = %#v", cfg.Server.Cache)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "DATABASE_DRIVER") || strings.Contains(warnings[0], "secret") {
		t.Fatalf("connection warnings = %q", warnings)
	}
}

func TestCacheTLSFilesEnableVerifiedTLS(t *testing.T) {
	for name, set := range map[string]func(*CacheConfig){
		"private CA":         func(cache *CacheConfig) { cache.TLSCA = "cache-ca.pem" },
		"client certificate": func(cache *CacheConfig) { cache.TLSCert, cache.TLSKey = "cache-client.pem", "cache-client-key.pem" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Default("")
			cfg.Server.Cache.URL = "redis://cache.example.test:6379/0"
			set(&cfg.Server.Cache)
			ApplyConnectionEnvironment(cfg)
			if !cfg.Server.Cache.TLS {
				t.Fatal("cache TLS files did not enable TLS")
			}
			if cfg.Server.Cache.TLSCA != "" && cfg.Server.Cache.TLSSkipVerify {
				t.Fatal("private CA did not enable certificate verification")
			}
		})
	}
}

func TestDatabaseConnectionURLMapsMariaDBAndMySQLTLS(t *testing.T) {
	tests := []struct {
		name       string
		database   Database
		wantScheme string
		wantTLS    string
	}{
		{
			name:       "MariaDB URL and prefer mode",
			database:   Database{URL: "mariadb://user:pass@db.example.test/app?ssl=optional"},
			wantScheme: "mysql",
			wantTLS:    "preferred",
		},
		{
			name:       "separate require mode",
			database:   Database{Driver: "mysql", Host: "db.example.test", SSLMode: "require"},
			wantScheme: "mysql",
			wantTLS:    "skip-verify",
		},
		{
			name:       "URL TLS mode overrides separate mode",
			database:   Database{URL: "mysql://user:pass@db.example.test/app?tls=preferred", SSLMode: "verify-full"},
			wantScheme: "mysql",
			wantTLS:    "preferred",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := test.database.ConnectionURL()
			if !strings.HasPrefix(got, test.wantScheme+"://") || !strings.Contains(got, "tls="+test.wantTLS) {
				t.Fatalf("ConnectionURL() = %q, want scheme %q and tls=%q", got, test.wantScheme, test.wantTLS)
			}
		})
	}
}

func TestDatabaseConnectionURLAddsClientTLSFiles(t *testing.T) {
	configDir := t.TempDir()
	database := Database{
		Driver: "postgres", URL: "postgres://db.example.test/app", configDir: configDir,
		SSLCert: "client.pem", SSLKey: "client-key.pem",
	}
	connectionURL, err := url.Parse(database.ConnectionURL())
	if err != nil {
		t.Fatal(err)
	}
	query := connectionURL.Query()
	if got, want := query.Get("sslmode"), "require"; got != want {
		t.Errorf("sslmode = %q, want %q", got, want)
	}
	for key, name := range map[string]string{"sslcert": "client.pem", "sslkey": "client-key.pem"} {
		if got, want := query.Get(key), filepath.Join(configDir, "ssl", name); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestDatabaseConnectionURLAddsTLSFilesToNativeStrings(t *testing.T) {
	configDir := t.TempDir()
	postgres := Database{
		Driver: "postgres", URL: "host=db.example.test dbname=app", configDir: configDir,
		SSLCert: "client.pem", SSLKey: "client-key.pem",
	}
	if got := postgres.ConnectionURL(); !strings.Contains(got, "sslmode='require'") || !strings.Contains(got, "sslcert='") || !strings.Contains(got, filepath.Join(configDir, "ssl", "client.pem")) {
		t.Errorf("PostgreSQL native connection string omitted TLS settings: %q", got)
	}
	sqlServer := Database{
		Driver: "mssql", URL: "Server=db.example.test;Database=app;Encrypt=True", configDir: configDir,
		SSLCert: "client.pem", SSLKey: "client-key.pem",
	}
	if got := sqlServer.ConnectionURL(); !strings.Contains(got, "QurvynexSSLMode={require}") || !strings.Contains(got, "QurvynexSSLCert={") || !strings.Contains(got, filepath.Join(configDir, "ssl", "client.pem")) {
		t.Errorf("SQL Server native connection string omitted TLS settings: %q", got)
	}
}

func TestDatabaseConnectionURLRejectsSSLPathOutsideConfigDirectory(t *testing.T) {
	database := Database{Driver: "postgres", Host: "db.example.test", SSLCert: filepath.Join(t.TempDir(), "outside.pem"), SSLKey: "client-key.pem", configDir: t.TempDir()}
	connectionURL, err := url.Parse(database.ConnectionURL())
	if err != nil {
		t.Fatal(err)
	}
	if got := connectionURL.Query().Get("sslcert"); got != "\x00" {
		t.Fatalf("out-of-tree sslcert = %q, want rejected path sentinel", got)
	}
}

func TestDatabaseConnectionURLSupportsUnixSocketHosts(t *testing.T) {
	postgres := Database{
		Driver: "postgres", Host: "unix:///run/postgresql", Name: "qurvynex",
		Username: "dbuser", Password: "secret", SSLMode: "require",
	}
	if got, want := postgres.ConnectionURL(), "host='/run/postgresql' dbname='qurvynex' user='dbuser' password='secret' sslmode='require'"; got != want {
		t.Errorf("PostgreSQL socket URL = %q, want %q", got, want)
	}
	mysql := Database{
		Driver: "mysql", Host: "unix:///run/mysqld/mysqld.sock", Name: "qurvynex",
		Username: "dbuser", Password: "secret", SSLMode: "prefer",
	}
	if got, want := mysql.ConnectionURL(), "dbuser:secret@unix(/run/mysqld/mysqld.sock)/qurvynex?tls=preferred"; got != want {
		t.Errorf("MySQL socket URL = %q, want %q", got, want)
	}
}

func TestApplyConnectionEnvironmentPreservesExplicitDatabaseConnection(t *testing.T) {
	for _, test := range []struct {
		name   string
		driver string
		value  string
	}{
		{name: "URL in secrets", driver: "libsql", value: "libsql://db.example.test"},
		{name: "PostgreSQL native form", driver: "postgres", value: "host=db.example.test dbname=qurvynex"},
		{name: "SQL Server native form", driver: "mssql", value: "Server=db.example.test;Database=qurvynex"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default("/tmp/server.db")
			cfg.Server.Database.Driver = test.driver
			cfg.Server.Database.Host = "localhost"
			cfg.Server.Database.URL = test.value
			cfg.firstRun = false
			ApplyConnectionEnvironment(cfg)
			if cfg.Server.Database.URL != test.value {
				t.Fatalf("database URL = %q, want %q", cfg.Server.Database.URL, test.value)
			}
		})
	}
}

func TestConnectionEnvironmentSeedsOnlyUnsetConnections(t *testing.T) {
	t.Setenv("DATABASE_URL", "libsql://first.example.test?authToken=secret")
	t.Setenv("CACHE_URL", "valkey://cache.example.test:6379/0")
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")

	cfg, err := Load(path, filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	warnings := ApplyConnectionEnvironment(cfg)
	if cfg.Server.Database.URL != "libsql://first.example.test?authToken=secret" {
		t.Fatalf("first-run database URL was not seeded: %q", cfg.Server.Database.URL)
	}
	if cfg.Server.Cache.URL != "valkey://cache.example.test:6379/0" || !HasSeededConnection(cfg) {
		t.Fatalf("first-run cache URL was not seeded: %#v", cfg.Server.Cache)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %q", warnings)
	}

	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "first.example.test") || !strings.Contains(string(saved), "cache.example.test") {
		t.Fatalf("saved config contains wrong seeded URL state: %s", saved)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "first.example.test") || !strings.Contains(string(secrets), "authToken=secret") {
		t.Fatalf("database URL secret was not migrated safely: %s", secrets)
	}

	if err := os.Remove(filepath.Join(dir, "secrets.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server:\n  database:\n    url: libsql://saved.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path, filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	warnings = ApplyConnectionEnvironment(cfg)
	if cfg.Server.Database.URL != "libsql://saved.example.test" || len(warnings) != 2 || warnings[0] != "DATABASE_URL differs from the saved database connection and was ignored" || warnings[1] != "CACHE_URL differs from the saved cache connection and was ignored" {
		t.Fatalf("saved database URL precedence = %q, warnings %q", cfg.Server.Database.URL, warnings)
	}
}

func TestSeparateRemoteDatabaseEnvironmentSeedsFieldsAndSecrets(t *testing.T) {
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_PORT", "5433")
	t.Setenv("DB_NAME", "qurvynex_data")
	t.Setenv("DB_USER", "qurvynex_user")
	t.Setenv("DB_PASSWORD", "secret-pass")
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	cfg, err := Load(path, filepath.Join(dir, "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	connectionURL, err := url.Parse(cfg.Server.Database.ConnectionURL())
	if err != nil {
		t.Fatal(err)
	}
	password, hasPassword := connectionURL.User.Password()
	if cfg.Server.Database.Driver != "postgres" || connectionURL.Scheme != "postgres" || connectionURL.User.Username() != "qurvynex_user" || !hasPassword || password != "secret-pass" || connectionURL.Host != "db.example.test:5433" || connectionURL.Path != "/qurvynex_data" {
		t.Fatalf("remote database seed has unexpected driver or connection fields: %+v", cfg.Server.Database)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	configData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configData), "secret-pass") {
		t.Fatal("database password was written to server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "secret-pass") {
		t.Fatal("database password was not written to secrets.yml")
	}
}

func TestConnectionEnvironmentExpansionAndValidation(t *testing.T) {
	t.Setenv("DB_HOST", "db.internal")
	t.Setenv("DB_PASSWORD", "p@ss")
	cfg := Default("/tmp/server.db")
	cfg.Server.Database.URL = "libsql://${DB_HOST}?authToken=${DB_PASSWORD}"
	ApplyConnectionEnvironment(cfg)
	if cfg.Server.Database.URL != "libsql://db.internal?authToken=p@ss" {
		t.Fatalf("expanded database URL = %q", cfg.Server.Database.URL)
	}
	if !connectionHasCredentials(cfg.Server.Database.URL) {
		t.Fatal("database credential URL was not recognized as secret")
	}
	if connectionScheme(`C:\\data\\server.db`) != "" {
		t.Fatalf("Windows path parsed as a URL scheme: %q", connectionScheme(`C:\\data\\server.db`))
	}
	cfg.Server.Database.URL = "jd" + "bc:mysql://db.example.test"
	warnings := ValidateConnectionSettings(cfg)
	if len(warnings) == 0 || !strings.Contains(warnings[0], "server.database.url") || strings.Contains(warnings[0], "jdbc:") {
		t.Fatalf("invalid URL warning = %q", warnings)
	}
}

func TestLoadUnreadableFileFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	// A path whose parent segment is a file (not a directory) always fails
	// os.ReadFile with something other than IsNotExist.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}
	path := filepath.Join(blocker, "server.yml")

	cfg, err := Load(path, "/db")
	if err != nil || cfg.Server.Port != Default("/db").Server.Port {
		t.Fatalf("Load() = %+v, %v; want default configuration", cfg, err)
	}
}

func TestLoadInvalidTypedValueFallsBackWithoutFailing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  address: 127.0.0.1\n  port: [invalid]\n"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v; invalid values must fall back", err)
	}
	if cfg.Server.Listen != "127.0.0.1" {
		t.Errorf("server.address = %q, want valid value preserved", cfg.Server.Listen)
	}
	if cfg.Server.Port != Default("/db").Server.Port {
		t.Errorf("server.port = %q, want default %q", cfg.Server.Port, Default("/db").Server.Port)
	}
}

func TestLoadUnparseableFileFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}

	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v; unparseable configuration must fall back", err)
	}
	if cfg.Server.Port != Default("/db").Server.Port {
		t.Errorf("server.port = %q, want default %q", cfg.Server.Port, Default("/db").Server.Port)
	}
}

func TestSaveAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "server.yml")

	cfg := Default("/db")
	cfg.Server.Token = "config-token"
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file perm = %v, want 0600", info.Mode().Perm())
	}

	reloaded, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if reloaded.Server.Token != "config-token" {
		t.Errorf("Token = %q, want config-token", reloaded.Server.Token)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "\n") || strings.HasSuffix(string(data), "\n\n") || !strings.Contains(string(data), "\ndb:\n  driver:") {
		t.Fatalf("saved YAML must have one trailing newline and two-space nesting; got suffix %q", string(data[len(data)-min(len(data), 100):]))
	}
	if strings.Contains(string(data), "config-token") {
		t.Fatal("server.yml contains the operator token")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "nested", "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "config-token") {
		t.Fatal("secrets.yml does not contain the operator token")
	}
}

func TestSaveI2PEnabledPrecedence(t *testing.T) {
	tests := []struct {
		name         string
		enabled      bool
		explicit     bool
		wantReloaded bool
		wantExplicit bool
	}{
		{name: "computed container default is not persisted", enabled: true, wantReloaded: false},
		{name: "explicitly disabled remains disabled", explicit: true, wantExplicit: true},
		{name: "explicitly enabled remains enabled", enabled: true, explicit: true, wantReloaded: true, wantExplicit: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "server.yml")
			cfg := Default("/db")
			cfg.Server.I2P.Enabled = tt.enabled
			cfg.Server.I2P.EnabledExplicit = tt.explicit
			if err := Save(path, cfg); err != nil {
				t.Fatalf("Save() error = %v", err)
			}
			reloaded, err := Load(path, "/db")
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if reloaded.Server.I2P.Enabled != tt.wantReloaded {
				t.Errorf("reloaded enabled = %v, want %v", reloaded.Server.I2P.Enabled, tt.wantReloaded)
			}
			if reloaded.Server.I2P.EnabledExplicit != tt.wantExplicit {
				t.Errorf("reloaded explicit = %v, want %v", reloaded.Server.I2P.EnabledExplicit, tt.wantExplicit)
			}
		})
	}
}

func TestSaveKeepsSettingsInBaseAndDropInWins(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	cfg := Default("/db")
	cfg.Server.Branding.Title = "saved in server.yml"
	cfg.Server.SEO.Keywords = []string{"short links", "privacy"}
	cfg.Server.SEO.Sitemap.MaxURLs = 123
	cfg.Web.UI.Theme = "light"
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"branding:", "keywords:", "theme: light", "max_urls: 123"} {
		if !strings.Contains(string(serverData), expected) {
			t.Errorf("server.yml is missing setting %q", expected)
		}
	}
	branding := "server:\n  branding:\n    title: Operator Title\n    description: Operator description\n  seo:\n    keywords: [short links]\n    sitemap:\n      max_urls: 123\nweb:\n  ui:\n    theme: light\n"
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.d", "branding.yml"), []byte(branding), 0o600); err != nil {
		t.Fatal(err)
	}
	brandingData, err := os.ReadFile(filepath.Join(dir, "server.d", "branding.yml"))
	if err != nil || !strings.Contains(string(brandingData), "max_urls: 123") {
		t.Fatalf("drop-in = %q, err %v; want SEO endpoint settings", brandingData, err)
	}
	reloaded, err := Load(path, "/db")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if reloaded.Server.Branding.Title != "Operator Title" || reloaded.Server.Branding.Description != "Operator description" {
		t.Errorf("loaded branding = %+v", reloaded.Server.Branding)
	}
	if strings.Join(reloaded.Server.SEO.Keywords, ",") != "short links" || reloaded.Server.SEO.Sitemap.MaxURLs != 123 {
		t.Errorf("loaded seo = %+v", reloaded.Server.SEO)
	}
	if reloaded.Web.UI.Theme != "light" {
		t.Errorf("loaded web.ui.theme = %q, want light", reloaded.Web.UI.Theme)
	}
}

func TestLoadMigratesLegacyCredentialsToSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  token: legacy-token\n  security:\n    encryption_key: legacy-key\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "/db")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Token != "legacy-token" || cfg.Server.Security.EncryptionKey != "legacy-key" {
		t.Fatalf("loaded credentials = token %q, key %q", cfg.Server.Token, cfg.Server.Security.EncryptionKey)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "legacy-token") || strings.Contains(string(serverData), "legacy-key") {
		t.Fatalf("legacy credentials remain in server.yml after migration: %s", serverData)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "legacy-token") || !strings.Contains(string(secretData), "legacy-key") {
		t.Fatal("migrated credentials are missing from secrets.yml")
	}
}

func TestEnforcePrivatePaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.MkdirAll(filepath.Join(dir, "html"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "html", "about.html"), []byte("<p>about</p>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnforcePrivatePaths(dir); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		dir:                                      0o700,
		filepath.Join(dir, "server.yml"):         0o600,
		filepath.Join(dir, "html"):               0o700,
		filepath.Join(dir, "html", "about.html"): 0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %s = %o, want %o", path, got, want)
		}
	}
}

func TestSaveInvalidPathReturnsError(t *testing.T) {
	dir := t.TempDir()
	// Make the intended parent directory a file so MkdirAll fails.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("setup: WriteFile: %v", err)
	}
	path := filepath.Join(blocker, "sub", "server.yml")

	if err := Save(path, Default("/db")); err == nil {
		t.Fatal("Save() error = nil, want mkdir error")
	}
}

func TestEnsureToken(t *testing.T) {
	t.Run("generates when empty", func(t *testing.T) {
		cfg := Default("/db")
		generated, err := EnsureToken(cfg)
		if err != nil {
			t.Fatalf("EnsureToken() error = %v", err)
		}
		if !generated {
			t.Error("generated = false, want true")
		}
		if !strings.HasPrefix(cfg.Server.Token, "adm_") {
			t.Errorf("Token = %q, want adm_ prefix", cfg.Server.Token)
		}
		if len(cfg.Server.Token) != len("adm_")+32 {
			t.Errorf("Token length = %d, want %d", len(cfg.Server.Token), len("adm_")+32)
		}
	})

	t.Run("leaves existing token alone", func(t *testing.T) {
		cfg := Default("/db")
		cfg.Server.Token = "adm_" + strings.Repeat("A", 32)
		generated, err := EnsureToken(cfg)
		if err != nil {
			t.Fatalf("EnsureToken() error = %v", err)
		}
		if generated {
			t.Error("generated = true, want false")
		}
		if cfg.Server.Token != "adm_"+strings.Repeat("A", 32) {
			t.Errorf("Token = %q, want unchanged", cfg.Server.Token)
		}
	})

	t.Run("preserves nonempty malformed token and marks it invalid", func(t *testing.T) {
		cfg := Default("/db")
		cfg.Server.Token = "legacy-token"
		generated, err := EnsureToken(cfg)
		if err != nil || generated || cfg.Server.Token != "legacy-token" || !cfg.ServerTokenInvalid() {
			t.Fatalf("EnsureToken() = (%v, %v), token unchanged=%t, invalid=%t; want preserved malformed token without error", generated, err, cfg.Server.Token == "legacy-token", cfg.ServerTokenInvalid())
		}
	})

	t.Run("tokens are unique across calls", func(t *testing.T) {
		a := Default("/db")
		b := Default("/db")
		if _, err := EnsureToken(a); err != nil {
			t.Fatalf("EnsureToken() error = %v", err)
		}
		if _, err := EnsureToken(b); err != nil {
			t.Fatalf("EnsureToken() error = %v", err)
		}
		if a.Server.Token == b.Server.Token {
			t.Errorf("expected unique tokens, both = %q", a.Server.Token)
		}
	})
}

func TestLoadMalformedSecretsFileFailsClosedWithoutReplacingIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8090\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []byte("server:\n  token: [unterminated\n")
	if err := os.WriteFile(secretsPath, secrets, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.SecretsUnreadable() || cfg.Server.Token != "" {
		t.Fatalf("Load() unreadable=%t token=%q; want unavailable secrets and no generated token", cfg.SecretsUnreadable(), cfg.Server.Token)
	}
	if generated, err := EnsureToken(cfg); err != nil || generated || cfg.Server.Token != "" {
		t.Fatalf("EnsureToken() = (%t, %v), token=%q; want no generation", generated, err, cfg.Server.Token)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	stored, err := os.ReadFile(secretsPath)
	if err != nil || string(stored) != string(secrets) {
		t.Fatalf("secrets.yml was changed: contents=%q error=%v", stored, err)
	}
}

func TestEnsureMetricsTokensAndSaveSecrets(t *testing.T) {
	cfg := Default("")
	generated, err := EnsureMetricsTokens(cfg)
	if err != nil || !generated {
		t.Fatalf("EnsureMetricsTokens() = %v, %v; want generated", generated, err)
	}
	values := []string{cfg.Server.Metrics.Auth.Tokens.Prometheus, cfg.Server.Metrics.Auth.Tokens.Grafana, cfg.Server.Metrics.Auth.Tokens.Loki}
	for _, value := range values {
		if !strings.HasPrefix(value, "mtr_") || len(value) != 36 {
			t.Errorf("generated token %q does not use the required token format", value)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		if !strings.Contains(string(secretData), value) {
			t.Errorf("secrets.yml does not contain generated token %q", value)
		}
		if strings.Contains(string(serverData), value) {
			t.Errorf("server.yml contains generated token %q", value)
		}
	}
}

func TestRemoteLokiCredentialsAreStoredOnlyInSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	cfg := Default("")
	cfg.Server.Logs.Remote.Loki.Enabled = true
	cfg.Server.Logs.Remote.Loki.PushURL = "https://logs.example.test/loki/api/v1/push"
	cfg.Server.Logs.Remote.Loki.Auth = RemoteLokiAuth{Type: "basic", Username: "loki-user", Password: "loki-password"}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secretsData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "loki-user") || strings.Contains(string(serverData), "loki-password") {
		t.Fatal("server.yml contains remote Loki credentials")
	}
	for _, value := range []string{"loki-user", "loki-password"} {
		if !strings.Contains(string(secretsData), value) {
			t.Errorf("secrets.yml does not contain expected remote Loki credential %q", value)
		}
	}
	loaded, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Server.Logs.Remote.Loki.Auth.Type != "basic" || loaded.Server.Logs.Remote.Loki.Auth.Username != "loki-user" || loaded.Server.Logs.Remote.Loki.Auth.Password != "loki-password" {
		t.Fatalf("loaded Basic auth type or credentials did not match the saved configuration")
	}
	loaded.Server.Logs.Remote.Loki.Auth.Username = ""
	loaded.Server.Logs.Remote.Loki.Auth.Password = ""
	if err := Save(path, loaded); err != nil {
		t.Fatalf("Save() after clearing credentials: %v", err)
	}
	secretsData, err = os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsData), "loki-user") || strings.Contains(string(secretsData), "loki-password") {
		t.Fatal("cleared remote Loki credentials remain in secrets.yml")
	}
	loaded, err = Load(path, "")
	if err != nil {
		t.Fatalf("Load() after clearing credentials: %v", err)
	}
	if loaded.Server.Logs.Remote.Loki.Auth.Type != "basic" || loaded.Server.Logs.Remote.Loki.Auth.Username != "" || loaded.Server.Logs.Remote.Loki.Auth.Password != "" {
		t.Fatalf("cleared Basic auth did not preserve its type and remove credentials")
	}
}

func TestMigrateSecretsFilesPreservesLokiStatusTokenAsSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        loki: obsolete-token\n    loki:\n      max_entries: 1000\n      max_age: 1h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  metrics:\n    auth:\n      tokens:\n        loki: old-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatalf("MigrateSecretsFiles() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "obsolete-token") || strings.Contains(string(data), "loki:") {
		t.Fatal("Loki service token was not moved out of server.yml")
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("legacy config backup: %v", err)
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "old-secret-token") || strings.Contains(string(secretData), "obsolete-token") {
		t.Fatal("Loki status service token was not preserved in secrets.yml")
	}
}

func TestMalformedSecretsFileLeavesNoCredentialsFromServerConfigAvailable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	serverConfig := "server:\n  database:\n    driver: libsql\n    url: libsql://alice:db-secret@db.example/app\n  cache:\n    url: redis://cache-user:cache-secret@cache.example:6379/0\n  pages:\n    contact:\n      captcha_secret_key: captcha-secret\n  contact:\n    admin:\n      webhooks:\n        notify_url: https://hooks.example/webhook-secret\n"
	if err := os.WriteFile(path, []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.SecretsUnreadable() {
		t.Fatal("malformed secrets file was not reported")
	}
	if cfg.Server.Database.URL != "" || cfg.Server.Cache.URL != "" || cfg.Server.Pages.Contact.CaptchaSecretKey != "" || len(cfg.Server.Contact.Admin.Webhooks) != 0 {
		t.Fatalf("credentials remained available after secrets parse failure: database=%q cache=%q captcha=%q webhooks=%v", cfg.Server.Database.URL, cfg.Server.Cache.URL, cfg.Server.Pages.Contact.CaptchaSecretKey, cfg.Server.Contact.Admin.Webhooks)
	}
}

func TestMigrateSecretsFilesDoesNotRewriteConfigWhenSecretsFileIsMalformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  metrics:\n    loki:\n      max_entries: 1000\n      max_age: 1h\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	malformed := []byte("server: [")
	if err := os.WriteFile(secretsPath, malformed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err == nil {
		t.Fatal("MigrateSecretsFiles() succeeded with a malformed secrets file")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("server.yml changed while secrets.yml was malformed: %s", got)
	}
	got, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(malformed) {
		t.Fatalf("secrets.yml changed while malformed: %s", got)
	}
}

func TestMigrateLegacyLokiMetricsConfigWithoutAuth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  metrics:\n    loki:\n      max_entries: 1000\n      max_age: 1h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSecretsFiles(path); err != nil {
		t.Fatalf("MigrateSecretsFiles() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "loki:") || strings.Contains(string(data), "max_entries") {
		t.Fatalf("obsolete Loki metrics config remains: %s", data)
	}
}

func TestCVEAPIKeyIsSavedOnlyInSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	cfg := Default("")
	cfg.Data.CVE.APIKey = "nvd-secret-key"
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "nvd-secret-key") {
		t.Fatal("server.yml contains the NVD API key")
	}
	if !strings.Contains(string(secretData), "nvd-secret-key") {
		t.Fatal("secrets.yml does not contain the NVD API key")
	}
	loaded, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Data.CVE.APIKey != "nvd-secret-key" {
		t.Fatalf("loaded API key = %q, want secret value", loaded.Data.CVE.APIKey)
	}
}

func TestLoadRemovesLegacyCVEKeyWhenSecretAlreadyExists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("data:\n  cve:\n    api_key: plaintext-old-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("data:\n  cve:\n    api_key: secret-file-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Data.CVE.APIKey != "secret-file-key" {
		t.Fatalf("loaded API key = %q, want secrets.yml value", loaded.Data.CVE.APIKey)
	}
	serverData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "plaintext-old-key") || strings.Contains(string(serverData), "api_key") {
		t.Fatalf("server.yml retained plaintext CVE key: %s", serverData)
	}
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		defaultVal bool
		want       bool
		wantErr    bool
	}{
		{"1", "1", false, true, false},
		{"true", "true", false, true, false},
		{"t", "t", false, true, false},
		{"yes", "yes", false, true, false},
		{"y", "y", false, true, false},
		{"on", "on", false, true, false},
		{"enable", "enable", false, true, false},
		{"enabled", "enabled", false, true, false},
		{"uppercase TRUE", "TRUE", false, true, false},
		{"whitespace padded", "  yes  ", false, true, false},
		{"0", "0", true, false, false},
		{"false", "false", true, false, false},
		{"f", "f", true, false, false},
		{"no", "no", true, false, false},
		{"n", "n", true, false, false},
		{"off", "off", true, false, false},
		{"disable", "disable", true, false, false},
		{"disabled", "disabled", true, false, false},
		{"empty string uses default true", "", true, true, false},
		{"empty string uses default false", "", false, false, false},
		{"invalid value errors", "maybe", false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseBool(tt.in, tt.defaultVal)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseBool(%q, %v) error = %v, wantErr %v", tt.in, tt.defaultVal, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("ParseBool(%q, %v) = %v, want %v", tt.in, tt.defaultVal, got, tt.want)
			}
		})
	}
}

func TestMustParseBool(t *testing.T) {
	if got := MustParseBool("yes", false); got != true {
		t.Errorf("MustParseBool(%q) = %v, want true", "yes", got)
	}
	if got := MustParseBool("", true); got != true {
		t.Errorf("MustParseBool(empty, true) = %v, want true", got)
	}

	defer func() {
		if r := recover(); r == nil {
			t.Error("MustParseBool(invalid) did not panic")
		}
	}()
	MustParseBool("maybe", false)
}

func TestIsTruthy(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"true", true},
		{"yes", true},
		{"1", true},
		{"false", false},
		{"", false},
		{"garbage", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := IsTruthy(tt.in); got != tt.want {
				t.Errorf("IsTruthy(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsFalsy(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"false", true},
		{"no", true},
		{"0", true},
		{"true", false},
		{"", false},
		{"garbage", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := IsFalsy(tt.in); got != tt.want {
				t.Errorf("IsFalsy(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestDefaultPrivacyDisclosureMatchesSpec(t *testing.T) {
	privacy := Default("").Server.Privacy
	if !privacy.Consent.ShowUntilAcknowledged || !privacy.Consent.ShowPreferences || privacy.Consent.PolicyVersion != "1" {
		t.Fatal("privacy consent defaults do not match the specification")
	}
	if !privacy.Cookies.PreferencesEnabled || !privacy.Cookies.AnalyticsEnabled || privacy.Retention.Period.Resolve("en") != "" {
		t.Fatal("privacy category or retention defaults do not match the specification")
	}
	if !privacy.Data.StoredOnServer {
		t.Fatal("stored_on_server default = false, want true")
	}
	if len(privacy.Data.Sharing) != 3 {
		t.Fatalf("sharing defaults = %d entries, want analytics, email, user_initiated", len(privacy.Data.Sharing))
	}
	if got := privacy.Data.Sharing[0].When; got != "Tracking configured (tracking.type set) AND user consents" {
		t.Errorf("analytics sharing condition = %q, want tracking.type-based condition", got)
	}
	if got := privacy.Data.Sharing[0].Data; !strings.Contains(got, "visitor's IP address") || !strings.Contains(got, "visitor's browser contacts it") {
		t.Errorf("analytics sharing disclosure omits provider IP collection: %q", got)
	}
	if !privacy.Retention.ExportAvailable || !privacy.Retention.DeletionAvailable {
		t.Fatal("privacy export and deletion availability must default to true")
	}
}

func TestValidatePrivacyDefaultsInvalidValues(t *testing.T) {
	cfg := Default("")
	cfg.Server.Privacy.Consent.PolicyURL = "//evil.example/policy"
	cfg.Server.Privacy.Consent.ShowUntilAcknowledged = false
	cfg.Server.Privacy.Consent.ButtonsAccept = strings.Repeat("a", 41)
	cfg.Server.Privacy.Retention.Period = PrivacyPeriod{LocalizedPageBody: LocalizedPageBody{Plain: strings.Repeat("x", 2001), Has: true}}
	warnings := validatePrivacy(cfg)
	if len(warnings) != 4 {
		t.Fatalf("validatePrivacy() warnings = %v, want 4 invalid-setting warnings", warnings)
	}
	warningText := strings.Join(warnings, "\n")
	for _, key := range []string{"privacy.consent.policy_url", "privacy.consent.show_until_acknowledged", "privacy.consent.buttons_accept", "privacy.retention.period"} {
		if !strings.Contains(warningText, key) {
			t.Errorf("privacy validation warnings missing canonical key %q: %s", key, warningText)
		}
	}
	if strings.Contains(warningText, "server.privacy.") {
		t.Errorf("privacy validation warnings used runtime paths instead of config keys: %s", warningText)
	}
	if cfg.Server.Privacy.Consent.PolicyURL != "/server/privacy" || !cfg.Server.Privacy.Consent.ShowUntilAcknowledged || cfg.Server.Privacy.Consent.ButtonsAccept != "I Agree" || cfg.Server.Privacy.Retention.Period.Resolve("en") != "" {
		t.Fatalf("privacy values after validation = %+v", cfg.Server.Privacy)
	}
}

func TestValidateURLDetectionDefaultsAndInvalidValues(t *testing.T) {
	cfg := Default("")
	if cfg.Server.URLDetection != (URLDetection{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true}) {
		t.Fatalf("URL detection defaults = %#v", cfg.Server.URLDetection)
	}
	cfg.Server.URLDetection.MinSamples = 0
	cfg.Server.URLDetection.SampleWindow = "invalid"
	warnings := strings.Join(Validate(cfg), "\n")
	if cfg.Server.URLDetection.MinSamples != 3 || cfg.Server.URLDetection.SampleWindow != "5m" {
		t.Fatalf("invalid URL detection settings were not reset: %#v", cfg.Server.URLDetection)
	}
	for _, key := range []string{"server.url_detection.min_samples", "server.url_detection.sample_window"} {
		if !strings.Contains(warnings, key) {
			t.Errorf("validation warning missing %q: %s", key, warnings)
		}
	}
}

func TestSavePersistsOptionalCookieCategorySettings(t *testing.T) {
	cfg := Default("")
	cfg.Server.Privacy.Cookies.PreferencesEnabled = false
	cfg.Server.Privacy.Cookies.AnalyticsEnabled = false
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"preferences_enabled: false", "analytics_enabled: false"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("saved config missing %q", want)
		}
	}
}

func TestLoadPrivacyBooleanSettings(t *testing.T) {
	for _, test := range []struct {
		name  string
		key   string
		value string
		want  bool
	}{
		{name: "invalid analytics boolean uses default", key: "cookies.analytics_enabled", value: `"false"`, want: true},
		{name: "preferences category can be disabled", key: "cookies.preferences_enabled", value: "false", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(test.key, ".")
			privacy := "server:\n  privacy:\n"
			for index, part := range parts {
				if index == len(parts)-1 {
					privacy += strings.Repeat("  ", index+2) + part + ": " + test.value + "\n"
				} else {
					privacy += strings.Repeat("  ", index+2) + part + ":\n"
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "yaml.d", "privacy.yml"), []byte(privacy), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(filepath.Join(dir, "server.yml"), filepath.Join(dir, "qurvynex.db"))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			got := cfg.Server.Privacy.Cookies.AnalyticsEnabled
			if test.key == "cookies.preferences_enabled" {
				got = cfg.Server.Privacy.Cookies.PreferencesEnabled
			}
			if got != test.want {
				t.Errorf("setting = %v, want %v", got, test.want)
			}
		})
	}
}

func TestMigrateLegacyInboundWebhookSecretRemovesAndBacksUpValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	legacy := "server:\n  security:\n    webhook_secret: legacy-inbound-secret\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAreaFiles(path); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "webhook_secret") || strings.Contains(string(updated), "legacy-inbound-secret") {
		t.Fatalf("legacy webhook secret remains in active config: %s", updated)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != legacy {
		t.Fatalf("legacy backup = %q, want original config", backup)
	}
	if !LegacyWebhookSecretMigrated() {
		t.Fatal("legacy webhook secret migration was not recorded")
	}
}
