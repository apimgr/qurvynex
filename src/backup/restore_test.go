package backup

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAuthorizeMatrix(t *testing.T) {
	// AI.md PART 21 "Restore Authorization", row for row.
	cases := []struct {
		name string
		env  AuthEnv
		want Authorization
	}{
		{"empty database", AuthEnv{DatabaseEmpty: true}, AuthAllowed},
		{"empty database as root", AuthEnv{DatabaseEmpty: true, IsRoot: true}, AuthAllowed},
		{"root", AuthEnv{IsRoot: true}, AuthConfirm},
		{"root with readable config", AuthEnv{IsRoot: true, ConfigReadable: true}, AuthConfirm},
		{"service user", AuthEnv{ConfigReadable: true}, AuthToken},
		{"random user", AuthEnv{}, AuthDenied},
	}
	for _, c := range cases {
		if got := Authorize(c.env); got != c.want {
			t.Errorf("%s: Authorize = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestApplyRestoreFilesRollsBackEarlierWritesOnFailure(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(root, "config.yml")
	if err := os.WriteFile(live, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(stage, "config.yml")
	if err := os.WriteFile(source, []byte("restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blocked, []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := applyRestoreFiles(stage, []restoreFileOperation{
		{name: "config.yml", source: source, dest: live},
		{name: "nested/file", source: source, dest: filepath.Join(blocked, "file")},
	}, nil)
	if err == nil {
		t.Fatal("applyRestoreFiles succeeded despite an invalid destination")
	}
	got, readErr := os.ReadFile(live)
	if readErr != nil {
		t.Fatalf("read restored config after rollback: %v", readErr)
	}
	if string(got) != "original" {
		t.Fatalf("config after rollback = %q, want original", got)
	}
}

func TestApplyRestoreFilesRollsBackWhenRemoteFinalizationFails(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(root, "config.yml")
	if err := os.WriteFile(live, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(stage, "config.yml")
	if err := os.WriteFile(source, []byte("restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := applyRestoreFiles(stage, []restoreFileOperation{{name: "config.yml", source: source, dest: live}}, func() error {
		return errors.New("remote database restore failed")
	})
	if err == nil {
		t.Fatal("applyRestoreFiles succeeded despite remote finalization failure")
	}
	got, readErr := os.ReadFile(live)
	if readErr != nil {
		t.Fatalf("read config after finalization rollback: %v", readErr)
	}
	if string(got) != "original" {
		t.Fatalf("config after finalization rollback = %q, want original", got)
	}
}

func TestDatabaseEmpty(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "absent.db")
	if !DatabaseEmpty(missing) {
		t.Error("a missing database should count as empty")
	}

	zero := filepath.Join(dir, "zero.db")
	if err := os.WriteFile(zero, nil, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !DatabaseEmpty(zero) {
		t.Error("a zero-length database should count as empty")
	}

	populated := filepath.Join(dir, "full.db")
	handle, err := sql.Open("sqlite", "file:"+populated)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for _, statement := range []string{
		"CREATE TABLE links (id INTEGER PRIMARY KEY)",
		"CREATE TABLE owners (id TEXT PRIMARY KEY)",
		"CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
		"CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL)",
		"CREATE TABLE audit_log (id INTEGER PRIMARY KEY, event TEXT NOT NULL)",
		"INSERT INTO owners(id) VALUES ('system')",
		"INSERT INTO app_secrets(name, value) VALUES ('installation_secret', 'generated')",
		"INSERT INTO rate_limits(key, count) VALUES ('ip:127.0.0.1', 1)",
		"INSERT INTO audit_log(id, event) VALUES (1, 'startup')",
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatalf("execute %q: %v", statement, err)
		}
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close populated database: %v", err)
	}
	if !DatabaseEmpty(populated) {
		t.Error("server-owned rows and the seeded system owner must not prevent an empty-database restore")
	}

	handle, err = sql.Open("sqlite", "file:"+populated)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := handle.Exec("INSERT INTO links(id) VALUES (1)"); err != nil {
		t.Fatalf("insert link row: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close populated database: %v", err)
	}
	if DatabaseEmpty(populated) {
		t.Error("a project resource row must make the database non-empty")
	}

	prefixed := filepath.Join(dir, "prefixed.db")
	handle, err = sql.Open("sqlite", "file:"+prefixed)
	if err != nil {
		t.Fatalf("open prefixed database: %v", err)
	}
	for _, statement := range []string{
		"CREATE TABLE srv_owners (id TEXT PRIMARY KEY)",
		"CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
		"CREATE TABLE srv_links (id INTEGER PRIMARY KEY)",
		"INSERT INTO srv_owners(id) VALUES ('system')",
		"INSERT INTO srv_app_secrets(name, value) VALUES ('installation_secret', 'generated')",
	} {
		if _, err := handle.Exec(statement); err != nil {
			t.Fatalf("execute %q: %v", statement, err)
		}
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close prefixed database: %v", err)
	}
	if !DatabaseEmpty(prefixed) {
		t.Fatal("prefixed server-owned rows and the seeded system owner must not prevent restore")
	}
	handle, err = sql.Open("sqlite", "file:"+prefixed)
	if err != nil {
		t.Fatalf("reopen prefixed database: %v", err)
	}
	if _, err := handle.Exec("INSERT INTO srv_links(id) VALUES (1)"); err != nil {
		t.Fatalf("insert prefixed link row: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close prefixed database after link insert: %v", err)
	}
	if DatabaseEmpty(prefixed) {
		t.Fatal("a prefixed project resource row must make the database non-empty")
	}

	remoteHandle, err := sql.Open("sqlite", "file:"+populated)
	if err != nil {
		t.Fatalf("open handle: %v", err)
	}
	if DatabaseEmptyHandle(remoteHandle) {
		t.Error("DatabaseEmptyHandle accepted a project resource row")
	}
	if err := remoteHandle.Close(); err != nil {
		t.Fatalf("close handle: %v", err)
	}

	// An unreadable/corrupt database must NOT be treated as disposable.
	corrupt := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not sqlite at all"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if DatabaseEmpty(corrupt) {
		t.Error("an unreadable database must not be reported as empty")
	}
}

func TestConfigReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !ConfigReadable(path) {
		t.Error("ConfigReadable = false for a readable file")
	}
	if ConfigReadable(filepath.Join(dir, "absent.yml")) {
		t.Error("ConfigReadable = true for a missing file")
	}
}

func TestRestoreRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.IncludeSSL = true
	opts.IncludeData = true

	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Destroy the live state the backup captured.
	writeFile(t, env.configFile, "server:\n  port: 9999\n")
	if err := os.Remove(filepath.Join(env.configDir, "theme", "dark.css")); err != nil {
		t.Fatalf("remove theme: %v", err)
	}
	if err := os.Remove(filepath.Join(env.dataDir, "notes.txt")); err != nil {
		t.Fatalf("remove data: %v", err)
	}

	restored, err := Restore(RestoreOptions{
		Path:       res.Path,
		ConfigFile: env.configFile,
		DBPath:     env.dbPath,
		ConfigDir:  env.configDir,
		DataDir:    env.dataDir,
		AppVersion: "1.2.3",
	})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(restored.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", restored.Warnings)
	}
	wantRestored := len(res.Manifest.Files)
	for _, archived := range res.Manifest.Files {
		if archived.Path == "app_secrets.json" {
			wantRestored--
		}
	}
	if len(restored.Restored) != wantRestored {
		t.Errorf("restored %d file(s), want %d", len(restored.Restored), wantRestored)
	}

	got, err := os.ReadFile(env.configFile)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if string(got) != "server:\n  port: 8080\n" {
		t.Errorf("config = %q, want the backed-up contents", got)
	}
	for _, path := range []string{
		filepath.Join(env.configDir, "theme", "dark.css"),
		filepath.Join(env.configDir, "ssl", "cert.pem"),
		filepath.Join(env.dataDir, "notes.txt"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s was not restored: %v", path, err)
		}
	}

	// The restored database must still be a working SQLite file.
	handle, err := sql.Open("sqlite", "file:"+env.dbPath+"?mode=ro")
	if err != nil {
		t.Fatalf("open restored db: %v", err)
	}
	t.Cleanup(func() {
		if err := handle.Close(); err != nil {
			t.Errorf("close restored database: %v", err)
		}
	})
	var slug string
	if err := handle.QueryRow("SELECT slug FROM links LIMIT 1").Scan(&slug); err != nil {
		t.Fatalf("query restored db: %v", err)
	}
	if slug != "abc" {
		t.Errorf("slug = %q, want abc", slug)
	}
}

func TestPreserveRestoredOperatorToken(t *testing.T) {
	stage := t.TempDir()
	secretFile := filepath.Join(stage, "secrets.yml")
	if err := os.WriteFile(secretFile, []byte("server:\n  token: \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preserveRestoredOperatorToken(stage, "test-token-value"); err != nil {
		t.Fatal("preserve target token failed")
	}
	data, err := os.ReadFile(secretFile)
	if err != nil {
		t.Fatal(err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal("parse restored secrets file failed")
	}
	if got := yamlMapValue(yamlMapValue(document.Content[0], "server"), "token"); got == nil || got.Value != "test-token-value" {
		t.Fatal("target token was not preserved")
	}
}

func TestRestoreEncrypted(t *testing.T) {
	env := newTestEnv(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	writeFile(t, filepath.Join(env.configDir, "secrets.yml"), "server:\n  security:\n    encryption_key: "+key+"\n")
	opts := env.options()
	opts.Encrypt = true
	opts.Password = "a-very-good-password"

	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	writeFile(t, env.configFile, "broken\n")

	if _, err := Restore(RestoreOptions{
		Path:       res.Path,
		Password:   "wrong",
		ConfigFile: env.configFile,
		DBPath:     env.dbPath,
		ConfigDir:  env.configDir,
		DataDir:    env.dataDir,
	}); err == nil {
		t.Fatal("Restore succeeded with the wrong password")
	}
	if got, _ := os.ReadFile(env.configFile); string(got) != "broken\n" {
		t.Error("a failed restore modified the live config")
	}

	if _, err := Restore(RestoreOptions{
		Path:              res.Path,
		Password:          "a-very-good-password",
		NewBackupPassword: "future-backup-password",
		ConfigFile:        env.configFile,
		DBPath:            env.dbPath,
		ConfigDir:         env.configDir,
		DataDir:           env.dataDir,
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(env.configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var restoredSecrets yaml.Node
	if err := yaml.Unmarshal(secrets, &restoredSecrets); err != nil {
		t.Fatal(err)
	}
	passwordNode := yamlMapValue(yamlMapValue(yamlMapValue(restoredSecrets.Content[0], "server"), "backup"), "encryption_password")
	if passwordNode == nil || !strings.HasPrefix(passwordNode.Value, "enc:v1:") {
		t.Fatal("new scheduled-backup password was not encrypted in restored secrets.yml")
	}
	if got, _ := os.ReadFile(env.configFile); string(got) != "server:\n  port: 8080\n" {
		t.Errorf("config = %q, want the backed-up contents", got)
	}
}

func TestRestoreIncrementalAppliesChangesAndDeletions(t *testing.T) {
	env := newTestEnv(t)
	fullOpts := env.options()
	fullOpts.IncludeData = true
	full, err := Create(fullOpts)
	if err != nil {
		t.Fatalf("Create full: %v", err)
	}
	writeFile(t, filepath.Join(env.configDir, "theme", "dark.css"), "changed\n")
	if err := os.Remove(filepath.Join(env.dataDir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	incOpts := env.options()
	incOpts.Kind, incOpts.Base, incOpts.BaseName, incOpts.IncludeData = KindDaily, &full.Manifest, full.Name, true
	inc, err := Create(incOpts)
	if err != nil {
		t.Fatalf("Create incremental: %v", err)
	}
	writeFile(t, env.configFile, "overwritten\n")
	if err := os.MkdirAll(env.dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(env.dataDir, "notes.txt"), "stale\n")

	if _, err := Restore(RestoreOptions{Path: inc.Path, ConfigFile: env.configFile, DBPath: env.dbPath, ConfigDir: env.configDir, DataDir: env.dataDir}); err != nil {
		t.Fatalf("Restore incremental: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(env.configDir, "theme", "dark.css"))
	if err != nil || string(got) != "changed\n" {
		t.Errorf("restored theme = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(env.dataDir, "notes.txt")); !os.IsNotExist(err) {
		t.Errorf("deleted path still exists: %v", err)
	}
}

func TestRestoreExternalTLSFilesAndRewritesPaths(t *testing.T) {
	env := newTestEnv(t)
	cert := filepath.Join(env.root, "provided", "cert.pem")
	key := filepath.Join(env.root, "provided", "private.pem")
	writeFile(t, cert, "certificate bytes\n")
	writeFile(t, key, "private key bytes\n")
	writeFile(t, env.configFile, "server:\n  ssl:\n    cert: "+cert+"\n    key: "+key+"\n")
	opts := env.options()
	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{Path: res.Path, ConfigFile: env.configFile, DBPath: env.dbPath, ConfigDir: env.configDir, DataDir: env.dataDir}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restoredCert := filepath.Join(env.configDir, "ssl", "cert", "cert.pem")
	restoredKey := filepath.Join(env.configDir, "ssl", "key", "private.pem")
	if got, err := os.ReadFile(restoredCert); err != nil || string(got) != "certificate bytes\n" {
		t.Fatalf("restored certificate = %q, %v", got, err)
	}
	if got, err := os.ReadFile(restoredKey); err != nil || string(got) != "private key bytes\n" {
		t.Fatalf("restored key = %q, %v", got, err)
	}
	info, err := os.Stat(restoredKey)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("restored key mode = %v, want 0600", info.Mode().Perm())
	}
	configData, err := os.ReadFile(env.configFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{restoredCert, restoredKey} {
		if !strings.Contains(string(configData), path) {
			t.Errorf("restored config does not reference %s: %s", path, configData)
		}
	}
}

func TestRestoreRemoteSyslogTLSFilesPreservesPathsAndPrivateKeyMode(t *testing.T) {
	env := newTestEnv(t)
	files := map[string]string{"remote-ca.pem": "ca bytes\n", "remote-cert.pem": "client certificate\n", "remote-key.pem": "private client key\n"}
	for name, contents := range files {
		writeFile(t, filepath.Join(env.configDir, "ssl", name), contents)
	}
	keyPath := filepath.Join(env.configDir, "ssl", "remote-key.pem")
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	writeFile(t, env.configFile, "server:\n  logs:\n    remote:\n      syslog:\n        tls:\n          ca_file: remote-ca.pem\n          client_cert_file: remote-cert.pem\n          client_key_file: remote-key.pem\n")
	backup, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	for name := range files {
		if err := os.Remove(filepath.Join(env.configDir, "ssl", name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Restore(RestoreOptions{Path: backup.Path, ConfigFile: env.configFile, DBPath: env.dbPath, ConfigDir: env.configDir, DataDir: env.dataDir}); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	for name, contents := range files {
		got, err := os.ReadFile(filepath.Join(env.configDir, "ssl", name))
		if err != nil || string(got) != contents {
			t.Errorf("restored %s = %q, %v", name, got, err)
		}
	}
	info, err := os.Stat(filepath.Join(env.configDir, "ssl", "remote-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("remote client key mode = %o, want 600", info.Mode().Perm())
	}
}

func TestRestoreDropInRemoteSyslogKeyHasPrivateMode(t *testing.T) {
	env := newTestEnv(t)
	keyPath := filepath.Join(env.configDir, "ssl", "dropin-key.pem")
	writeFile(t, keyPath, "private client key\n")
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(env.configDir, "server.d", "logs.yml"), "server:\n  logs:\n    remote:\n      syslog:\n        tls:\n          client_key_file: dropin-key.pem\n")
	backup, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{Path: backup.Path, ConfigFile: env.configFile, DBPath: env.dbPath, ConfigDir: env.configDir, DataDir: env.dataDir}); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("restored drop-in key mode = %04o, want 0600", got)
	}
}

func TestDestinationFor(t *testing.T) {
	opts := RestoreOptions{
		ConfigFile: "/etc/app/server.yml",
		DBPath:     "/var/lib/app/db/server.db",
		ConfigDir:  "/etc/app",
		DataDir:    "/var/lib/app",
	}
	cases := map[string]string{
		"server.yml":            "/etc/app/server.yml",
		"server.db":             "/var/lib/app/db/server.db",
		"template/welcome.tmpl": "/etc/app/template/welcome.tmpl",
		"theme/dark.css":        "/etc/app/theme/dark.css",
		"ssl/cert.pem":          "/etc/app/ssl/cert.pem",
		"data/notes.txt":        "/var/lib/app/notes.txt",
		// Unknown top-level entries are skipped, never guessed at.
		"manifest.json": "",
		"mystery/x":     "",
	}
	for name, want := range cases {
		got, err := opts.destinationFor(name)
		if err != nil {
			t.Errorf("destinationFor(%q): %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("destinationFor(%q) = %q, want %q", name, got, want)
		}
	}

	// Path traversal must be rejected outright.
	if _, err := opts.destinationFor("../../etc/passwd"); err == nil {
		t.Error("destinationFor accepted a traversal path")
	}
}

func TestRestoreMissingFile(t *testing.T) {
	env := newTestEnv(t)
	if _, err := Restore(RestoreOptions{
		Path:       filepath.Join(env.backupDir, "absent.tar.gz"),
		ConfigFile: env.configFile,
		DBPath:     env.dbPath,
		ConfigDir:  env.configDir,
		DataDir:    env.dataDir,
	}); err == nil {
		t.Fatal("Restore succeeded for a missing archive")
	}
}
