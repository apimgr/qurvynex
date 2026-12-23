package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/server"
	"github.com/apimgr/qurvynex/src/ssl"
	"github.com/apimgr/qurvynex/src/svcmgr"
)

func TestInitializeRemoteDatabaseResumesEncryptionRotationStages(t *testing.T) {
	for _, stage := range []string{"staged_before_database", "staged_after_database", "active_before_reencryption"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "server.yml")
			dbPath := filepath.Join(dir, "server.db")
			oldKey := bytes.Repeat([]byte{1}, 32)
			newKey := bytes.Repeat([]byte{2}, 32)
			oldEncoded := base64.StdEncoding.EncodeToString(oldKey)
			newEncoded := base64.StdEncoding.EncodeToString(newKey)
			cfg := config.Default(configPath)
			cfg.Server.Security.EncryptionKey = oldEncoded
			if err := config.Save(configPath, cfg); err != nil {
				t.Fatalf("save initial config: %v", err)
			}
			cfg.Server.TLS.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "rotation-test-value"}
			if _, err := config.SealDNSCredentials(cfg); err != nil {
				t.Fatalf("seal DNS credentials: %v", err)
			}
			store, err := db.Open(dbPath, db.DefaultPool(), nil)
			if err != nil {
				t.Fatalf("open database: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()
			ownerID, err := db.CreateOwner(ctx, store)
			if err != nil {
				t.Fatalf("create owner: %v", err)
			}
			rawToken, token, err := db.CreatePrimaryToken(ctx, store, ownerID, oldKey)
			if err != nil {
				t.Fatalf("create primary token: %v", err)
			}

			staged := *cfg
			staged.Server.Security.EncryptionKey = newEncoded
			if stage != "active_before_reencryption" {
				if err := config.StageSecrets(configPath, &staged); err != nil {
					t.Fatalf("stage secrets: %v", err)
				}
			}
			if stage != "staged_before_database" {
				if err := db.SetGraceSecret(ctx, store, "encryption_key", oldEncoded, time.Now().UTC().Add(30*24*time.Hour), newKey); err != nil {
					t.Fatalf("persist wrapped previous key: %v", err)
				}
			}
			if stage == "active_before_reencryption" {
				if err := config.StageSecrets(configPath, &staged); err != nil {
					t.Fatalf("stage secrets: %v", err)
				}
				if err := config.ActivateStagedSecrets(configPath); err != nil {
					t.Fatalf("activate staged secrets: %v", err)
				}
				cfg.Server.Security.EncryptionKey = newEncoded
			}

			tokenKey := oldKey
			if stage == "active_before_reencryption" {
				tokenKey = newKey
			}
			if err := initializeRemoteDatabase(ctx, store, &tokenKey, cfg, configPath, filepath.Join(dir, "logs"), "qurvynex"); err != nil {
				t.Fatalf("initialize staged rotation: %v", err)
			}
			if !bytes.Equal(tokenKey, newKey) || cfg.Server.Security.EncryptionKey != newEncoded {
				t.Fatalf("active key not adopted: cfg=%q key_matches=%t", cfg.Server.Security.EncryptionKey, bytes.Equal(tokenKey, newKey))
			}
			stored, err := db.GetTokenByID(ctx, store, token.ID)
			if err != nil {
				t.Fatalf("read rotated token: %v", err)
			}
			if got, err := db.RevealToken(stored, newKey); err != nil || got != rawToken {
				t.Fatalf("token decrypt after recovery = (%q, %v)", got, err)
			}
			if previous, err := db.GetPreviousSecret(ctx, store, "encryption_key", newKey); err != nil || previous != oldEncoded {
				t.Fatalf("previous key after recovery = (%q, %v)", previous, err)
			}
			if _, exists, err := config.StagedEncryptionKey(configPath); err != nil || exists {
				t.Fatalf("staged key after recovery = (%t, %v), want absent", exists, err)
			}
		})
	}
}

func TestRotateCookieSigningKeyUsesGracePeriodAndRefreshesKeyring(t *testing.T) {
	ctx := context.Background()
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, cookieEncoded, _, err := db.EnsureCoreSecrets(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	oldCookie, err := base64.RawStdEncoding.DecodeString(cookieEncoded)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := loadProjectSecretKeys(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldUpdated := now.Add(-100 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := store.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name=?`, oldUpdated, db.SecretCookieSigning); err != nil {
		t.Fatal(err)
	}
	if err := rotateCookieSigningKey(ctx, store, nil, keyring, now); err != nil {
		t.Fatalf("rotateCookieSigningKey() error = %v", err)
	}
	current, previous := keyring.CookieKeys()
	if len(current) != 32 || string(current) == string(oldCookie) {
		t.Fatal("keyring current cookie key was not rotated")
	}
	if string(previous) != string(oldCookie) {
		t.Fatal("keyring previous cookie key does not match the old key")
	}
	storedPrevious, err := db.GetPreviousSecret(ctx, store, db.SecretCookieSigning, nil)
	if err != nil {
		t.Fatal(err)
	}
	decodedPrevious, err := base64.RawStdEncoding.DecodeString(storedPrevious)
	if err != nil || string(decodedPrevious) != string(oldCookie) {
		t.Fatalf("stored previous cookie key = valid:%t, matches old:%t", err == nil, string(decodedPrevious) == string(oldCookie))
	}
	currentEncoded, err := db.GetSecret(ctx, store, db.SecretCookieSigning)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExecContext(ctx, `UPDATE app_secrets SET updated_at=? WHERE name=?`, oldUpdated, db.SecretCookieSigning); err != nil {
		t.Fatal(err)
	}
	rotated, err := db.RotateSecretDue(ctx, store, db.SecretCookieSigning, 90*24*time.Hour, 7*24*time.Hour, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rotated {
		t.Fatal("cookie key rotated again while the previous key grace period was active")
	}
	currentAfterGraceCheck, err := db.GetSecret(ctx, store, db.SecretCookieSigning)
	if err != nil || currentAfterGraceCheck != currentEncoded {
		t.Fatal("cookie key changed while its previous value was still in grace")
	}
}

func TestRotateEncryptionKeyRecoversEveryFileAndDatabaseBoundary(t *testing.T) {
	for _, failure := range []string{"stage", "previous", "activate", "reencrypt"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "server.yml")
			dbPath := filepath.Join(dir, "server.db")
			oldKey := bytes.Repeat([]byte{3}, 32)
			oldEncoded := base64.StdEncoding.EncodeToString(oldKey)
			cfg := config.Default(configPath)
			cfg.Server.Security.EncryptionKey = oldEncoded
			cfg.Server.TLS.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "rotation-test-value"}
			if changed, err := config.SealDNSCredentials(cfg); err != nil || !changed {
				t.Fatalf("seal DNS credentials: changed=%t err=%v", changed, err)
			}
			if err := config.Save(configPath, cfg); err != nil {
				t.Fatalf("save initial config: %v", err)
			}
			store, err := db.Open(dbPath, db.DefaultPool(), nil)
			if err != nil {
				t.Fatalf("open database: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()
			ownerID, err := db.CreateOwner(ctx, store)
			if err != nil {
				t.Fatalf("create owner: %v", err)
			}
			rawToken, token, err := db.CreatePrimaryToken(ctx, store, ownerID, oldKey)
			if err != nil {
				t.Fatalf("create primary token: %v", err)
			}

			ops := encryptionRotationOps{
				stageSecrets:    config.StageSecrets,
				persistPrevious: db.SetGraceSecret,
				activateSecrets: config.ActivateStagedSecrets,
				reencryptData:   db.ReencryptStoredData,
			}
			injected := errors.New("injected rotation failure")
			switch failure {
			case "stage":
				ops.stageSecrets = func(string, *config.Config) error { return injected }
			case "previous":
				ops.persistPrevious = func(context.Context, db.Handle, string, string, time.Time, ...[]byte) error { return injected }
			case "activate":
				ops.activateSecrets = func(string) error { return injected }
			case "reencrypt":
				ops.reencryptData = func(context.Context, db.Handle, []byte, []byte) error { return injected }
			}
			if err := rotateEncryptionKeyWithOps(store, configPath, cfg, nil, ops); !errors.Is(err, injected) {
				t.Fatalf("rotation error = %v, want injected failure", err)
			}

			activeConfig := filepath.Join(dir, "secrets.yml")
			tokenKey, err := config.DecodeEncryptionKey(cfg)
			if err != nil {
				t.Fatalf("decode current key: %v", err)
			}
			stagedEncoded, stagedExists, err := config.StagedEncryptionKey(configPath)
			if err != nil {
				t.Fatalf("read staged key: %v", err)
			}
			if failure == "stage" || failure == "previous" {
				if stagedExists || cfg.Server.Security.EncryptionKey != oldEncoded {
					t.Fatalf("pre-commit failure left active/staged state: active=%q staged=%t", cfg.Server.Security.EncryptionKey, stagedExists)
				}
				if has, err := db.HasPreviousSecret(ctx, store, "encryption_key"); err != nil || has {
					t.Fatalf("pre-commit previous key state = (%t, %v), want absent", has, err)
				}
				return
			}

			if failure == "activate" {
				if !stagedExists || stagedEncoded == oldEncoded || !bytes.Equal(tokenKey, oldKey) {
					t.Fatalf("activation failure state: staged=%q exists=%t current_key_matches_old=%t", stagedEncoded, stagedExists, bytes.Equal(tokenKey, oldKey))
				}
			} else if stagedExists || cfg.Server.Security.EncryptionKey == oldEncoded || bytes.Equal(tokenKey, oldKey) {
				t.Fatalf("post-commit failure state: active=%q staged=%t current_key_matches_old=%t", cfg.Server.Security.EncryptionKey, stagedExists, bytes.Equal(tokenKey, oldKey))
			}
			credentials, err := config.DNSCredentialValues(cfg)
			if err != nil || credentials["CF_DNS_API_TOKEN"] != "rotation-test-value" {
				t.Fatalf("DNS credentials after %s failure = (%v, %v)", failure, credentials, err)
			}
			if err := initializeRemoteDatabase(ctx, store, &tokenKey, cfg, configPath, filepath.Join(dir, "logs"), "qurvynex"); err != nil {
				t.Fatalf("recover committed rotation: %v", err)
			}
			stored, err := db.GetTokenByID(ctx, store, token.ID)
			if err != nil {
				t.Fatalf("read token after recovery: %v", err)
			}
			if got, err := db.RevealToken(stored, tokenKey); err != nil || got != rawToken {
				t.Fatalf("token decrypt after recovery = (%q, %v)", got, err)
			}
			if _, err := os.Stat(activeConfig); err != nil {
				t.Fatalf("active secrets missing after recovery: %v", err)
			}
		})
	}
}

// captureOutput redirects both os.Stdout and os.Stderr for the duration of
// fn (run() writes to both, directly and via fmt.Fprintln(os.Stderr, ...)).
func captureOutput(t *testing.T, fn func() int) (stdout, stderr string, code int) {
	t.Helper()

	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		_ = wOut.Close()
		_ = rOut.Close()
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() {
		if err := rOut.Close(); err != nil {
			t.Errorf("close stdout pipe: %v", err)
		}
	}()
	defer func() {
		if err := rErr.Close(); err != nil {
			t.Errorf("close stderr pipe: %v", err)
		}
	}()
	os.Stdout, os.Stderr = wOut, wErr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	code = fn()

	if err := wOut.Close(); err != nil {
		t.Errorf("close stdout writer: %v", err)
	}
	if err := wErr.Close(); err != nil {
		t.Errorf("close stderr writer: %v", err)
	}
	var bufOut, bufErr bytes.Buffer
	if _, err := io.Copy(&bufOut, rOut); err != nil {
		t.Errorf("read stdout pipe: %v", err)
	}
	if _, err := io.Copy(&bufErr, rErr); err != nil {
		t.Errorf("read stderr pipe: %v", err)
	}
	return bufOut.String(), bufErr.String(), code
}

func TestManualCertificateDoesNotEnableTLSOnHTTPPort(t *testing.T) {
	cfg := config.Default("")
	cfg.Server.Port = "8090"
	cfg.Server.TLS.Cert = "cert.pem"
	cfg.Server.TLS.Key = "key.pem"
	tlsConfig, challenge, err := ssl.BuildTLSConfig(ssl.Options{Config: cfg, ConfigDir: t.TempDir(), InternalName: internalName})
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig != nil || challenge != nil {
		t.Fatalf("buildTLSConfig() returned TLS=%t challenge-handler=%t; want neither on a disabled HTTP listener", tlsConfig != nil, challenge != nil)
	}
}

func TestFlagParseDiagnosticsUseStderr(t *testing.T) {
	for _, argument := range []string{"--not-a-server-flag", "--i2p", "--scheduler", "--mode=staging"} {
		stdout, stderr, code := captureOutput(t, func() int { return run([]string{argument}) })
		if code != 2 {
			t.Errorf("run(%q) exit code = %d, want usage code 2", argument, code)
		}
		if stdout != "" {
			t.Errorf("run(%q) stdout = %q, want no parse diagnostics", argument, stdout)
		}
		if stderr == "" {
			t.Errorf("run(%q) produced no stderr diagnostic", argument)
		}
	}
}

func TestValidAppMode(t *testing.T) {
	for _, value := range []string{"production", "prod", "development", "dev", "devel", "debug"} {
		if !validAppMode(value) {
			t.Errorf("validAppMode(%q) = false", value)
		}
	}
	for _, value := range []string{"staging", "", "invalid"} {
		if validAppMode(value) {
			t.Errorf("validAppMode(%q) = true", value)
		}
	}
}

func TestFirstRunAdminToken(t *testing.T) {
	tests := []struct {
		name      string
		firstRun  bool
		generated bool
		token     string
		want      string
	}{
		{name: "new token on first run", firstRun: true, generated: true, token: "adm_first-run", want: "adm_first-run"},
		{name: "regenerated token on later start", firstRun: false, generated: true, token: "adm_later-run"},
		{name: "existing token on first run", firstRun: true, token: "adm_existing"},
		{name: "no token", firstRun: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := firstRunAdminToken(tt.firstRun, tt.generated, tt.token); got != tt.want {
				t.Fatalf("firstRunAdminToken() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRootMaintenancePreparesOwnershipBeforeDroppingPrivileges(t *testing.T) {
	var events []string
	p := paths.Paths{
		Config: "/config/qurvynex", Data: "/data/qurvynex", Cache: "/cache/qurvynex",
		Logs: "/logs/qurvynex", Backup: "/backup/qurvynex", DB: "/data/qurvynex/db",
		PIDFile: "/run/qurvynex/qurvynex.pid",
	}
	hooks := rootMaintenanceHooks{
		createAccount: func(params svcmgr.Params) (int, error) {
			if params.InternalName != paths.InternalName {
				t.Fatalf("service identity = %q, want %q", params.InternalName, paths.InternalName)
			}
			events = append(events, "account")
			return 1234, nil
		},
		ensureDir: func(path string) error {
			events = append(events, "directory:"+path)
			return nil
		},
		ensurePIDFile: func(path string) error {
			events = append(events, "pid-directory:"+path)
			return nil
		},
		setOwnership: func(_ svcmgr.Params, uid int) error {
			if uid != 1234 {
				t.Fatalf("ownership uid = %d, want 1234", uid)
			}
			events = append(events, "ownership")
			return nil
		},
		dropPrivileges: func(uid int) error {
			if uid != 1234 {
				t.Fatalf("drop uid = %d, want 1234", uid)
			}
			events = append(events, "drop")
			return nil
		},
		isRoot: func() bool { return false },
	}
	if err := prepareRootMaintenanceRuntimeWithHooks(p, true, hooks); err != nil {
		t.Fatalf("prepareRootMaintenanceRuntimeWithHooks() error = %v", err)
	}
	if len(events) < 5 || events[0] != "account" || events[len(events)-2] != "ownership" || events[len(events)-1] != "drop" {
		t.Fatalf("maintenance setup order = %v, want account, directories, ownership, drop", events)
	}
	for _, directory := range []string{p.Config, filepath.Join(p.Config, "ssl"), filepath.Join(p.Config, "tor"), p.Data, filepath.Join(p.Data, "db"), filepath.Join(p.Data, "security"), filepath.Join(p.Data, "tor"), filepath.Join(p.Data, "tor", "site"), p.Cache, p.Logs, p.Backup, p.DB} {
		found := false
		for _, event := range events {
			if event == "directory:"+directory {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("maintenance setup did not create %s", directory)
		}
	}
}

func TestUpdateCommandUsesServiceIdentity(t *testing.T) {
	for command, want := range map[string]bool{
		"check":  true,
		"branch": true,
		"":       false,
		"yes":    false,
		"help":   false,
	} {
		if got := updateCommandUsesServiceIdentity(command); got != want {
			t.Errorf("updateCommandUsesServiceIdentity(%q) = %t, want %t", command, got, want)
		}
	}
}

func isolateRuntimePrivilegeHooks(t *testing.T) {
	t.Helper()
	oldCreate, oldOwnership, oldDrop, oldBind := createServiceAccount, setRuntimeOwnership, dropPrivileges, bindPrivilegedPorts
	oldGeoIPDownload := downloadGeoIP
	createServiceAccount = func(svcmgr.Params) (int, error) { return os.Getuid(), nil }
	setRuntimeOwnership = func(svcmgr.Params, int) error { return nil }
	dropPrivileges = func(int) error { return nil }
	bindPrivilegedPorts = func(string, string) (map[string]net.Listener, error) { return nil, nil }
	downloadGeoIP = func(context.Context, string, config.GeoIPDatabases) error { return nil }
	t.Cleanup(func() {
		createServiceAccount, setRuntimeOwnership, dropPrivileges, bindPrivilegedPorts = oldCreate, oldOwnership, oldDrop, oldBind
		downloadGeoIP = oldGeoIPDownload
	})
}

func TestFlagWasSet(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	shell := fs.String("shell", "", "")
	other := fs.Bool("other", false, "")
	_ = other

	if err := fs.Parse([]string{"--shell", "help"}); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if !flagWasSet(fs, "shell") {
		t.Error("flagWasSet(shell) = false, want true (explicitly passed)")
	}
	if flagWasSet(fs, "other") {
		t.Error("flagWasSet(other) = true, want false (never passed)")
	}
	if flagWasSet(fs, "nonexistent") {
		t.Error("flagWasSet(nonexistent) = true, want false")
	}
	_ = shell
}

func TestIsAffirmativeUsesLocalizedPromptShortcut(t *testing.T) {
	setCLILanguage("en", "")
	t.Cleanup(func() { setCLILanguage("en", "") })
	tests := []struct {
		lang   string
		answer string
	}{
		{lang: "es", answer: "s"},
		{lang: "fr", answer: "o"},
		{lang: "de", answer: "j"},
		{lang: "it", answer: "s"},
		{lang: "ja", answer: "y"},
		{lang: "ar", answer: "y"},
		{lang: "zh", answer: "y"},
	}
	for _, test := range tests {
		t.Run(test.lang, func(t *testing.T) {
			setCLILanguage(test.lang, "")
			if !isAffirmative(test.answer) {
				t.Errorf("isAffirmative(%q) with language %s = false, want true", test.answer, test.lang)
			}
			if isAffirmative("no") {
				t.Errorf("isAffirmative(%q) with language %s = true, want false", "no", test.lang)
			}
		})
	}
}

func TestSetCLILanguageFromServerConfig(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  i18n:\n    default_language: es\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setCLILanguageFromServerConfig("", path)
	if cliLang != "es" {
		t.Fatalf("config language = %q, want es", cliLang)
	}
	setCLILanguageFromServerConfig("unsupported", path)
	if cliLang != "en" {
		t.Fatalf("unsupported flag language = %q, want en", cliLang)
	}
}

func TestCLIEnvironmentWarningsAreLocalized(t *testing.T) {
	setCLILanguage("en", "")
	t.Cleanup(func() { setCLILanguage("en", "") })
	for _, lang := range []string{"ar", "de", "es", "fr", "it", "ja", "zh"} {
		t.Run(lang, func(t *testing.T) {
			setCLILanguage(lang, "")
			warnings := []string{
				"DATABASE_URL differs from the saved database connection and was ignored",
				"CACHE_URL differs from the saved cache connection and was ignored",
				"DATABASE_DRIVER disagrees with DATABASE_URL scheme; the URL scheme selects the database driver",
				"DATABASE_DRIVER differs from the saved database driver and was ignored",
			}
			for _, warning := range warnings {
				got := cliConnectionEnvironmentWarning("qurvynex", warning)
				variable := strings.Fields(warning)[0]
				if !strings.Contains(got, variable) || strings.Contains(got, "differs from the saved") || strings.Contains(got, "disagrees with DATABASE_URL scheme") {
					t.Errorf("connection environment warning = %q, want translated text", got)
				}
			}
			got := cliI2PEnvironmentWarning("qurvynex", "invalid I2P_ENABLED value; using server.i2p.enabled")
			if strings.Contains(got, "invalid I2P_ENABLED value") || !strings.Contains(got, "I2P_ENABLED") {
				t.Errorf("I2P environment warning = %q, want translated text with the variable name", got)
			}
		})
	}
}

func TestCLIConfigurationWarningsAreLocalized(t *testing.T) {
	setCLILanguage("en", "")
	t.Cleanup(func() { setCLILanguage("en", "") })
	tests := []struct {
		name, warning, englishText string
	}{
		{"fallback", "invalid server.port, using default", "invalid or unsupported setting"},
		{"ignored", "invalid server.geoip.content_restrictions entry, removing it", "ignored or omitted"},
		{"attention", "server.tor.safe_logging: disabled — Tor's own log may record client data", "review configuration setting"},
	}
	for _, lang := range []string{"ar", "de", "es", "fr", "it", "ja", "zh"} {
		t.Run(lang, func(t *testing.T) {
			setCLILanguage(lang, "")
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got := cliConfigWarning("qurvynex", tt.warning)
					if !strings.Contains(got, "server.") || strings.Contains(got, tt.englishText) {
						t.Errorf("cliConfigWarning() = %q, want localized warning retaining setting", got)
					}
				})
			}
		})
	}
}

func TestCLIConfigurationWarningsIncludeLocalizedSourceLocation(t *testing.T) {
	setCLILanguage("en", "")
	t.Cleanup(func() { setCLILanguage("en", "") })
	location := config.SettingLocation{File: filepath.Join("yaml.d", "limits.yml"), Line: 7}
	for _, lang := range []string{"ar", "de", "es", "fr", "it", "ja", "zh"} {
		t.Run(lang, func(t *testing.T) {
			setCLILanguage(lang, "")
			got := cliConfigWarning("qurvynex", "invalid limit.max_active_requests, using CPU-scaled default", location)
			if !strings.Contains(got, "limits.yml") || !strings.Contains(got, "7") || !strings.Contains(got, "limit.max_active_requests") {
				t.Errorf("cliConfigWarning() = %q, want localized source location and setting", got)
			}
			if strings.Contains(got, "safe fallback") || strings.Contains(got, "setting {setting}") {
				t.Errorf("cliConfigWarning() = %q, contains untranslated or unresolved text", got)
			}
		})
	}
}

func TestFirstArg(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{"empty", nil, ""},
		{"one", []string{"bash"}, "bash"},
		{"multiple returns first", []string{"bash", "extra"}, "bash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := firstArg(tt.in); got != tt.want {
				t.Errorf("firstArg(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSelectListenAddressPrecedence(t *testing.T) {
	tests := []struct {
		name, flagAddress, envAddress, configAddress, defaultAddress, want string
	}{
		{"flag wins", " 192.0.2.1 ", "127.0.0.1", "::1", "[::]", "192.0.2.1"},
		{"environment wins over config", "", " 127.0.0.1 ", "::1", "[::]", "127.0.0.1"},
		{"config wins over default", "", "", " :: ", "[::]", "::"},
		{"default applies when others are empty", "", "", "", "[::]", "[::]"},
		{"default fallback if all empty", "", "", "", "", defaultListenAddress},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := selectListenAddress(tt.flagAddress, tt.envAddress, tt.configAddress, tt.defaultAddress)
			if got != tt.want {
				t.Errorf("selectListenAddress() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInjectDefaultUpdateValue(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		// AI.md PART 22 "Commands": a bare --update is --update yes.
		{"bare trailing --update gets yes appended", []string{"--update"}, []string{"--update", "yes"}},
		{"--update with value untouched", []string{"--update", "yes"}, []string{"--update", "yes"}},
		{"--update not last untouched", []string{"--update", "--debug"}, []string{"--update", "--debug"}},
		{"no --update untouched", []string{"--debug"}, []string{"--debug"}},
		{"empty args untouched", []string{}, []string{}},
		{"other flag trailing untouched", []string{"--debug"}, []string{"--debug"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := injectDefaultUpdateValue(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("injectDefaultUpdateValue(%v) = %v, want %v", tt.in, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("injectDefaultUpdateValue(%v) = %v, want %v", tt.in, got, tt.want)
				}
			}
		})
	}
}

func TestRunHelpAndVersion(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"--help", []string{"--help"}, "Usage:"},
		{"-h", []string{"-h"}, "Usage:"},
		{"--version", []string{"--version"}, "devel"},
		{"-v", []string{"-v"}, "devel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, code := captureOutput(t, func() int { return run(tt.args) })
			if code != 0 {
				t.Errorf("run(%v) code = %d, want 0", tt.args, code)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("run(%v) stdout = %q, want to contain %q", tt.args, out, tt.want)
			}
		})
	}
}

func TestRunUnknownFlagReturns2(t *testing.T) {
	_, _, code := captureOutput(t, func() int { return run([]string{"--not-a-real-flag"}) })
	if code != 2 {
		t.Errorf("run() code = %d, want 2 for parse error", code)
	}
}

func TestRunInvalidColorReturns2(t *testing.T) {
	_, stderr, code := captureOutput(t, func() int { return run([]string{"--color=bogus"}) })
	if code != 2 {
		t.Errorf("run() code = %d, want 2", code)
	}
	if !strings.Contains(stderr, "invalid --color value") {
		t.Errorf("stderr = %q, want to contain color error", stderr)
	}
}

func TestRunDispatchesShell(t *testing.T) {
	out, _, code := captureOutput(t, func() int { return run([]string{"--shell", "help"}) })
	if code != 0 {
		t.Errorf("run(--shell help) code = %d, want 0", code)
	}
	if !strings.Contains(out, "Shell integration") {
		t.Errorf("stdout = %q, want shell help text", out)
	}
}

func TestRunDispatchesService(t *testing.T) {
	out, _, code := captureOutput(t, func() int { return run([]string{"--service", "help"}) })
	if code != 0 {
		t.Errorf("run(--service help) code = %d, want 0", code)
	}
	if !strings.Contains(out, "Service management commands:") {
		t.Errorf("stdout = %q, want service help text", out)
	}
}

func TestRunDispatchesMaintenance(t *testing.T) {
	out, _, code := captureOutput(t, func() int { return run([]string{"--maintenance", "help"}) })
	if code != 0 {
		t.Errorf("run(--maintenance help) code = %d, want 0", code)
	}
	if !strings.Contains(out, "maintenance operations") {
		t.Errorf("stdout = %q, want maintenance help text", out)
	}
}

func TestRunStatusDoesNotMutatePrivatePaths(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	for _, dir := range []string{configDir, dataDir} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod(%s): %v", dir, err)
		}
	}

	_, _, code := captureOutput(t, func() int {
		return run([]string{"--status", "--config", configDir, "--data", dataDir, "--pid", filepath.Join(t.TempDir(), "qurvynex.pid")})
	})
	if code != 1 {
		t.Fatalf("run(--status) code = %d, want 1 for a stopped server", code)
	}
	for _, path := range []string{
		filepath.Join(configDir, "yaml.d"), filepath.Join(configDir, "ssl"),
		filepath.Join(configDir, "secrets.yml"), filepath.Join(dataDir, "security"),
		filepath.Join(dataDir, "tor"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("immediate --status created or touched %s: err = %v", path, err)
		}
	}
	for _, dir := range []string{configDir, dataDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("Stat(%s): %v", dir, err)
		}
		if got := info.Mode().Perm(); got != 0o755 {
			t.Errorf("immediate --status changed %s mode to %04o, want 0755", dir, got)
		}
	}
}

// A bare trailing `--update` is covered by TestInjectDefaultUpdateValue
// rather than by dispatching it here: `--update` means `--update yes`
// (AI.md PART 22), which would download and replace this binary.
func TestRunDispatchesUpdateHelp(t *testing.T) {
	out, _, code := captureOutput(t, func() int { return run([]string{"--update", "--help"}) })
	if code != 0 {
		t.Errorf("run(--update --help) code = %d, want 0", code)
	}
	if !strings.Contains(out, "Update management") {
		t.Errorf("stdout = %q, want update help text", out)
	}
}

// TestRunFullStartupPathWithIsolatedDirs exercises run()'s full startup
// sequence end to end (directory creation, config load/save, token
// generation, PID file lifecycle, banner) while keeping every filesystem
// write confined to a per-test temp directory via explicit --config/--data
// /--cache/--log/--backup/--pid overrides, so it never touches real system
// paths regardless of the privilege level or container status of the test
// runner.
func TestRunFullStartupPathWithIsolatedDirs(t *testing.T) {
	isolateRuntimePrivilegeHooks(t)
	old := startHTTPServer
	startHTTPServer = func(*server.Server) error { return nil }
	defer func() { startHTTPServer = old }()

	base := t.TempDir()
	databaseDir := filepath.Join(base, "db")
	t.Setenv("DATABASE_DIR", databaseDir)
	configDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")
	cacheDir := filepath.Join(base, "cache")
	logDir := filepath.Join(base, "logs")
	backupDir := filepath.Join(base, "backup")
	pidFile := filepath.Join(base, "run", "qurvynex.pid")

	args := []string{
		"--config", configDir,
		"--data", dataDir,
		"--cache", cacheDir,
		"--log", logDir,
		"--backup", backupDir,
		"--pid", pidFile,
		"--mode", "development",
		"--color", "off",
	}

	out, _, code := captureOutput(t, func() int { return run(args) })
	if code != 0 {
		t.Fatalf("run() code = %d, want 0; stdout = %q", code, out)
	}

	cfgPath := filepath.Join(configDir, "server.yml")
	if _, err := os.Stat(cfgPath); err != nil {
		t.Errorf("expected server.yml to be created at %s: %v", cfgPath, err)
	}
	if !strings.Contains(out, "development") {
		t.Errorf("stdout = %q, want to mention development mode", out)
	}
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Errorf("expected directory %s to exist: %v", dir, err)
		}
	}
	if info, err := os.Stat(filepath.Join(databaseDir, "server.db")); err != nil || !info.Mode().IsRegular() {
		t.Errorf("expected server database inside test temp directory: %v", err)
	}
}

func TestRunAppliesAddressPortBaseURLOverrides(t *testing.T) {
	isolateRuntimePrivilegeHooks(t)
	old := startHTTPServer
	startHTTPServer = func(*server.Server) error { return nil }
	defer func() { startHTTPServer = old }()

	base := t.TempDir()
	t.Setenv("DATABASE_DIR", filepath.Join(base, "db"))
	args := []string{
		"--config", filepath.Join(base, "config"),
		"--data", filepath.Join(base, "data"),
		"--cache", filepath.Join(base, "cache"),
		"--log", filepath.Join(base, "logs"),
		"--backup", filepath.Join(base, "backup"),
		"--pid", filepath.Join(base, "run", "qurvynex.pid"),
		"--address", "127.0.0.1",
		"--port", "9999",
		"--baseurl", "/s/",
	}

	out, _, code := captureOutput(t, func() int { return run(args) })
	if code != 0 {
		t.Fatalf("run() code = %d, want 0", code)
	}
	if !strings.Contains(out, ":9999/s/") {
		t.Errorf("stdout = %q, want to contain overridden port and baseurl", out)
	}
}

func TestValidateUnprivilegedPortSetting(t *testing.T) {
	for _, tc := range []struct {
		setting string
		wantErr bool
	}{
		{"1024", false},
		{"1023", true},
		{"1024,8443", false},
		{"80,443", true},
		{"invalid", true},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			err := validateUnprivilegedPortSetting(tc.setting)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateUnprivilegedPortSetting(%q) error = %v", tc.setting, err)
			}
		})
	}
}

func TestLogLevelFromConfigUsesModeDefaultsAndExplicitValues(t *testing.T) {
	previousMode := mode.GetCurrentAppMode().String()
	t.Cleanup(func() { mode.SetAppMode(previousMode) })
	mode.SetAppMode("production")
	if got := logLevelFromConfig(""); got != applog.LevelInfo {
		t.Errorf("production empty log level = %v, want info", got)
	}
	mode.SetAppMode("development")
	if got := logLevelFromConfig(""); got != applog.LevelDebug {
		t.Errorf("development empty log level = %v, want debug", got)
	}
	if got := logLevelFromConfig("warn"); got != applog.LevelWarn {
		t.Errorf("explicit warn log level = %v, want warn", got)
	}
}

type failingOutputWriter struct{}

func (failingOutputWriter) Write([]byte) (int, error) { return 0, errors.New("closed pipe") }

func TestWriteCommandOutputFailureUsesIOExitCode(t *testing.T) {
	var stderr bytes.Buffer
	code := writeCommandOutputTo(failingOutputWriter{}, &stderr, "requested output")
	if code != 74 {
		t.Fatalf("writeCommandOutputTo() = %d, want 74", code)
	}
	if !strings.Contains(stderr.String(), "Error: cannot write to standard output: closed pipe") {
		t.Fatalf("stderr = %q, want the standard-output failure message", stderr.String())
	}
}
