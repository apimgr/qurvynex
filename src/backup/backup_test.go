package backup

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/db"
	_ "modernc.org/sqlite"
)

// testEnv is a throwaway server layout: a config file, a real SQLite
// database, a custom template, a theme, an SSL cert, and a data file.
type testEnv struct {
	root       string
	configDir  string
	dataDir    string
	backupDir  string
	configFile string
	dbPath     string
}

func newTestEnv(t *testing.T) testEnv {
	t.Helper()
	root := t.TempDir()

	env := testEnv{
		root:      root,
		configDir: filepath.Join(root, "config"),
		dataDir:   filepath.Join(root, "data"),
		backupDir: filepath.Join(root, "backups"),
	}
	env.configFile = filepath.Join(env.configDir, "server.yml")
	env.dbPath = filepath.Join(root, "db", "server.db")

	for _, dir := range []string{
		env.configDir,
		env.dataDir,
		env.backupDir,
		filepath.Dir(env.dbPath),
		filepath.Join(env.configDir, "template"),
		filepath.Join(env.configDir, "theme"),
		filepath.Join(env.configDir, "ssl"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	writeFile(t, env.configFile, "server:\n  port: 8080\n")
	writeFile(t, filepath.Join(env.configDir, "template", "welcome.tmpl"), "hello\n")
	writeFile(t, filepath.Join(env.configDir, "theme", "dark.css"), ":root{}\n")
	writeFile(t, filepath.Join(env.configDir, "ssl", "cert.pem"), "-----BEGIN CERTIFICATE-----\n")
	writeFile(t, filepath.Join(env.dataDir, "notes.txt"), "some data\n")

	handle, err := sql.Open("sqlite", "file:"+env.dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if _, err := handle.Exec("CREATE TABLE links (id INTEGER PRIMARY KEY, slug TEXT)"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := handle.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create app_secrets table: %v", err)
	}
	if _, err := handle.Exec("INSERT INTO links (slug) VALUES ('abc')"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	return env
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestRedactOperatorTokenLeavesSourceAndBlanksBackupCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	original := "server:\n  token: adm_sensitive-value\n  backup:\n    encryption_password: backup-sensitive-value\n  security:\n    encryption_key: retained-secret\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	copy, err := redactOperatorToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(copy), "adm_sensitive-value") || !strings.Contains(string(copy), "token:") {
		t.Fatalf("backup copy did not blank server.token: %s", copy)
	}
	if strings.Contains(string(copy), "backup-sensitive-value") || !strings.Contains(string(copy), "encryption_password:") {
		t.Fatalf("backup copy did not blank server.backup.encryption_password: %s", copy)
	}
	if !strings.Contains(string(copy), "retained-secret") {
		t.Fatalf("backup copy unexpectedly changed another secret: %s", copy)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != original {
		t.Fatalf("source secrets changed: %s, %v", got, err)
	}
}

func (e testEnv) options() Options {
	return Options{
		Dir:        e.backupDir,
		Prefix:     "shortner",
		Kind:       KindFull,
		ConfigFile: e.configFile,
		DBPath:     e.dbPath,
		ConfigDir:  e.configDir,
		DataDir:    e.dataDir,
		AppVersion: "1.2.3",
		Now:        time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC),
	}
}

func TestCreateAndVerifyRoundTrip(t *testing.T) {
	env := newTestEnv(t)

	res, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.Name != "shortner_backup_2025-01-15.tar.gz" {
		t.Errorf("Name = %q, want the dated full-backup name", res.Name)
	}
	if res.Size == 0 {
		t.Error("Size = 0, want a non-empty archive")
	}
	if res.Encrypted {
		t.Error("Encrypted = true, want false for an unencrypted backup")
	}
	if res.Manifest.Version != ManifestVersion {
		t.Errorf("manifest version = %q, want %q", res.Manifest.Version, ManifestVersion)
	}
	if res.Manifest.AppVersion != "1.2.3" {
		t.Errorf("manifest app_version = %q, want 1.2.3", res.Manifest.AppVersion)
	}
	if res.Manifest.SourceDriver != "sqlite" {
		t.Errorf("manifest source_driver = %q, want sqlite", res.Manifest.SourceDriver)
	}

	// PART 21 "Backup Contents": server.yml, server.db, template/ and
	// theme/ are always included; ssl/ and data/ only with their flags.
	for _, want := range []string{"server.yml", "server.db", "template/welcome.tmpl", "theme/dark.css"} {
		if !res.Manifest.HasFile(want) {
			t.Errorf("manifest is missing %q", want)
		}
	}
	for _, unwanted := range []string{"ssl/cert.pem", "data/notes.txt"} {
		if res.Manifest.HasFile(unwanted) {
			t.Errorf("manifest contains %q without its opt-in flag", unwanted)
		}
	}

	// Create already verifies; verifying again must still pass.
	if err := Verify(res.Path, ""); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	metadataDB, err := sql.Open("sqlite", "file:"+env.dbPath)
	if err != nil {
		t.Fatalf("open metadata database: %v", err)
	}
	t.Cleanup(func() {
		if err := metadataDB.Close(); err != nil {
			t.Errorf("close metadata database: %v", err)
		}
	})
	var filename, storedPath, kind, checksum string
	var size int64
	if err := metadataDB.QueryRow(`SELECT filename, filepath, size_bytes, type, checksum FROM backups WHERE filename = ?`, res.Name).
		Scan(&filename, &storedPath, &size, &kind, &checksum); err != nil {
		t.Fatalf("read backup metadata: %v", err)
	}
	if filename != res.Name || storedPath != res.Path || size != res.Size || kind != "auto" || !strings.HasPrefix(checksum, "sha256:") {
		t.Errorf("backup metadata = %q, %q, %d, %q, %q", filename, storedPath, size, kind, checksum)
	}
}

func TestBackupIncludesAppSecretsAndOmitsRemoteDatabase(t *testing.T) {
	env := newTestEnv(t)
	local, err := sql.Open("sqlite", "file:"+env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "installation_secret", "test-secret-value", 3, "2026-12-06T00:00:00Z"); err != nil {
		_ = local.Close()
		t.Fatal(err)
	}
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}

	localResult, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create(local): %v", err)
	}
	if !contains(localResult.Manifest.Contents, "server.db") || !contains(localResult.Manifest.Contents, "app_secrets.json") {
		t.Fatalf("local backup contents = %v", localResult.Manifest.Contents)
	}
	payload, err := readBackupPayload(localResult.Path, "")
	if err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	if _, _, err := extractArchive(payload, stage); err != nil {
		t.Fatal(err)
	}
	secretArchive, err := os.ReadFile(filepath.Join(stage, "app_secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretArchive), "test-secret-value") {
		t.Fatal("app_secrets.json omitted the stored secret value")
	}

	remotePath := filepath.Join(env.root, "remote.db")
	remote, err := db.OpenSQLite(remotePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Exec(`CREATE TABLE app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL,updated_at TEXT NOT NULL)`); err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	if _, err := remote.Exec(`CREATE TABLE backups(id INTEGER PRIMARY KEY AUTOINCREMENT,filename TEXT NOT NULL UNIQUE,filepath TEXT NOT NULL,size_bytes INTEGER NOT NULL,type TEXT NOT NULL,created_at INTEGER NOT NULL,checksum TEXT,notes TEXT)`); err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	if _, err := remote.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "cookie_signing_key", "remote-test-secret", 2, "2026-12-06T00:00:00Z"); err != nil {
		_ = remote.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote database: %v", err)
		}
	})
	remoteOptions := env.options()
	remoteOptions.Dir = filepath.Join(env.root, "remote-backups")
	remoteOptions.SourceDriver = "libsql"
	remoteOptions.Database = remote
	remoteResult, err := Create(remoteOptions)
	if err != nil {
		t.Fatalf("Create(remote): %v", err)
	}
	if contains(remoteResult.Manifest.Contents, "server.db") || !contains(remoteResult.Manifest.Contents, "app_secrets.json") {
		t.Fatalf("remote backup contents = %v", remoteResult.Manifest.Contents)
	}

	restoreDB, err := db.OpenSQLite(filepath.Join(env.root, "restore-remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := restoreDB.Close(); err != nil {
			t.Errorf("close restore database: %v", err)
		}
	})
	if _, err := restoreDB.Exec(`CREATE TABLE app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL,version INTEGER NOT NULL,updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(RestoreOptions{
		Path: remoteResult.Path, ConfigFile: env.configFile, DBPath: env.dbPath,
		ConfigDir: env.configDir, DataDir: env.dataDir, Database: restoreDB,
		DatabaseDriver: "libsql", AppVersion: "1.2.3",
	}); err != nil {
		t.Fatalf("Restore(remote): %v", err)
	}
	var restoredSecret string
	if err := restoreDB.QueryRow(`SELECT value FROM app_secrets WHERE name=?`, "cookie_signing_key").Scan(&restoredSecret); err != nil {
		t.Fatal(err)
	}
	if restoredSecret != "remote-test-secret" {
		t.Fatal("remote restore did not import archived app_secrets")
	}
}

func TestCreateWithOptionalContents(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.IncludeSSL = true
	opts.IncludeData = true

	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, want := range []string{"ssl/cert.pem", "data/notes.txt"} {
		if !res.Manifest.HasFile(want) {
			t.Errorf("manifest is missing opt-in content %q", want)
		}
	}
}

func TestCreateIncludesReferencedRemoteSyslogTLSFiles(t *testing.T) {
	env := newTestEnv(t)
	for name, contents := range map[string]string{
		"remote-ca.pem":         "ca-data\n",
		"remote-client.pem":     "client-data\n",
		"remote-client-key.pem": "private-key-data\n",
	} {
		writeFile(t, filepath.Join(env.configDir, "ssl", name), contents)
	}
	writeFile(t, env.configFile, "server:\n  logs:\n    remote:\n      syslog:\n        tls:\n          ca_file: remote-ca.pem\n          client_cert_file: remote-client.pem\n          client_key_file: remote-client-key.pem\n")
	result, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	for _, name := range []string{"ssl/remote-ca.pem", "ssl/remote-client.pem", "ssl/remote-client-key.pem"} {
		if !result.Manifest.HasFile(name) {
			t.Errorf("backup manifest missing referenced TLS file %q", name)
		}
	}
}

func TestCreateIncludesReferencedDatabaseTLSFiles(t *testing.T) {
	env := newTestEnv(t)
	for name, contents := range map[string]string{
		"database-ca.pem":         "ca-data\n",
		"database-client.pem":     "client-data\n",
		"database-client-key.pem": "private-key-data\n",
	} {
		writeFile(t, filepath.Join(env.configDir, "ssl", name), contents)
	}
	writeFile(t, env.configFile, "server:\n  database:\n    ssl_ca: database-ca.pem\n    ssl_cert: database-client.pem\n    ssl_key: database-client-key.pem\n")
	result, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	for _, name := range []string{"ssl/database-ca.pem", "ssl/database-client.pem", "ssl/database-client-key.pem"} {
		if !result.Manifest.HasFile(name) {
			t.Errorf("backup manifest missing referenced database TLS file %q", name)
		}
	}
}

func TestCreateIncludesRemoteSyslogTLSFilesFromDropIn(t *testing.T) {
	env := newTestEnv(t)
	for name, contents := range map[string]string{
		"dropin-ca.pem":  "ca-data\n",
		"dropin-key.pem": "private-key-data\n",
	} {
		writeFile(t, filepath.Join(env.configDir, "ssl", name), contents)
	}
	writeFile(t, filepath.Join(env.configDir, "yaml.d", "logs.yml"), "server:\n  logs:\n    remote:\n      syslog:\n        tls:\n          ca_file: dropin-ca.pem\n          client_key_file: dropin-key.pem\n")
	result, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	for _, name := range []string{"ssl/dropin-ca.pem", "ssl/dropin-key.pem"} {
		if !result.Manifest.HasFile(name) {
			t.Errorf("backup manifest missing drop-in referenced TLS file %q", name)
		}
	}
}

func TestCreateEncryptedRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.Encrypt = true
	opts.Password = "hunter2hunter2"

	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.HasSuffix(res.Name, ".tar.gz.enc") {
		t.Errorf("Name = %q, want a .tar.gz.enc suffix", res.Name)
	}
	if res.Manifest.EncryptionMethod != EncryptionMethod {
		t.Errorf("encryption_method = %q, want %q", res.Manifest.EncryptionMethod, EncryptionMethod)
	}
	if err := Verify(res.Path, "hunter2hunter2"); err != nil {
		t.Fatalf("Verify with the right password: %v", err)
	}

	var verr *VerificationError
	err = Verify(res.Path, "wrong-password")
	if !errors.As(err, &verr) || verr.Check != CheckDecrypt {
		t.Fatalf("Verify with the wrong password = %v, want a decrypt-test failure", err)
	}
}

func TestCreateComplianceRequiresEncryption(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.Compliance = true

	if _, err := Create(opts); !errors.Is(err, ErrComplianceEncryptionRequired) {
		t.Fatalf("Create in compliance mode without encryption = %v, want ErrComplianceEncryptionRequired", err)
	}
}

func TestCreateEncryptRequiresPassword(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.Encrypt = true

	if _, err := Create(opts); !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("Create with encryption and no password = %v, want ErrPasswordRequired", err)
	}
}

func TestCreateDeletesArchiveWhenVerificationFails(t *testing.T) {
	env := newTestEnv(t)
	// A truncated database file is structurally invalid, so the mandatory
	// database-integrity check must fail and the archive must be deleted.
	writeFile(t, env.dbPath, "this is not a sqlite database")

	opts := env.options()
	_, err := Create(opts)
	if err == nil {
		t.Fatal("Create succeeded with a corrupt database")
	}
	var verr *VerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("Create error = %v, want a VerificationError", err)
	}

	entries, readErr := os.ReadDir(env.backupDir)
	if readErr != nil {
		t.Fatalf("read backup dir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("backup dir holds %d file(s), want the failed backup deleted", len(entries))
	}
}

func TestCreateIncrementalCarriesOnlyChanges(t *testing.T) {
	env := newTestEnv(t)

	full, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create full: %v", err)
	}

	writeFile(t, filepath.Join(env.configDir, "theme", "dark.css"), ":root{--fg:#fff}\n")

	incOpts := env.options()
	incOpts.Kind = KindDaily
	incOpts.Base = &full.Manifest
	incOpts.BaseName = full.Name
	inc, err := Create(incOpts)
	if err != nil {
		t.Fatalf("Create incremental: %v", err)
	}
	if inc.Name != "shortner-daily.tar.gz" {
		t.Errorf("incremental name = %q, want shortner-daily.tar.gz", inc.Name)
	}
	if !inc.Manifest.HasFile("theme/dark.css") {
		t.Error("incremental is missing the changed theme file")
	}
	if inc.Manifest.HasFile("template/welcome.tmpl") {
		t.Error("incremental contains an unchanged file")
	}
	if inc.Manifest.BaseChecksum != full.Manifest.Checksum {
		t.Errorf("base_checksum = %q, want the full backup's checksum", inc.Manifest.BaseChecksum)
	}
}

func TestCreateNamedBackup(t *testing.T) {
	env := newTestEnv(t)
	opts := env.options()
	opts.Kind = KindManual
	opts.Name = "nightly"

	res, err := Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.Name != "nightly.tar.gz" {
		t.Errorf("Name = %q, want nightly.tar.gz", res.Name)
	}
	if filepath.Dir(res.Path) != env.backupDir {
		t.Errorf("Path = %q, want it inside the backup dir", res.Path)
	}
}

func TestFileName(t *testing.T) {
	when := time.Date(2025, 1, 15, 10, 30, 45, 0, time.UTC)
	cases := []struct {
		kind      Kind
		encrypted bool
		want      string
	}{
		{KindFull, false, "shortner_backup_2025-01-15.tar.gz"},
		{KindFull, true, "shortner_backup_2025-01-15.tar.gz.enc"},
		{KindManual, false, "shortner_backup_2025-01-15_103045.tar.gz"},
		{KindDaily, false, "shortner-daily.tar.gz"},
		{KindHourly, true, "shortner-hourly.tar.gz.enc"},
	}
	for _, c := range cases {
		if got := FileName("shortner", c.kind, when, c.encrypted); got != c.want {
			t.Errorf("FileName(%s, enc=%t) = %q, want %q", c.kind, c.encrypted, got, c.want)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	cases := []struct {
		in        string
		encrypted bool
		want      string
	}{
		{"nightly", false, "nightly.tar.gz"},
		{"nightly", true, "nightly.tar.gz.enc"},
		{"nightly.tar.gz", true, "nightly.tar.gz.enc"},
		{"nightly.tar.gz.enc", false, "nightly.tar.gz"},
		{"nightly.tgz", false, "nightly.tar.gz"},
	}
	for _, c := range cases {
		if got := NormalizeName(c.in, c.encrypted); got != c.want {
			t.Errorf("NormalizeName(%q, %t) = %q, want %q", c.in, c.encrypted, got, c.want)
		}
	}
}

func TestVerifyMissingFile(t *testing.T) {
	var verr *VerificationError
	err := Verify(filepath.Join(t.TempDir(), "nope.tar.gz"), "")
	if !errors.As(err, &verr) || verr.Check != CheckFileExists {
		t.Fatalf("Verify of a missing file = %v, want a file-exists failure", err)
	}
}

func TestVerifyEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.tar.gz")
	writeFile(t, path, "")

	var verr *VerificationError
	err := Verify(path, "")
	if !errors.As(err, &verr) || verr.Check != CheckSizeNonZero {
		t.Fatalf("Verify of an empty file = %v, want a size failure", err)
	}
}

func TestVerifyGarbageIsAFormatFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "junk.tar.gz")
	writeFile(t, path, "definitely not gzip")

	var verr *VerificationError
	err := Verify(path, "")
	if !errors.As(err, &verr) || verr.Check != CheckFormat {
		t.Fatalf("Verify of garbage = %v, want a format failure", err)
	}
}

func TestLoadManifest(t *testing.T) {
	env := newTestEnv(t)
	res, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	m, err := LoadManifest(res.Path, "")
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if m.Checksum != res.Manifest.Checksum {
		t.Errorf("checksum = %q, want %q", m.Checksum, res.Manifest.Checksum)
	}
	if m.CreatedBy != "operator" {
		t.Errorf("created_by = %q, want operator", m.CreatedBy)
	}
}

func TestVerifyForRestoreWarnsOnVersionMismatch(t *testing.T) {
	env := newTestEnv(t)
	res, err := Create(env.options())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	_, warnings, err := VerifyForRestore(res.Path, "", "9.9.9")
	if err != nil {
		t.Fatalf("VerifyForRestore: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "1.2.3") {
		t.Fatalf("warnings = %v, want one version-mismatch warning", warnings)
	}

	_, warnings, err = VerifyForRestore(res.Path, "", "1.2.3")
	if err != nil {
		t.Fatalf("VerifyForRestore (matching version): %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none for a matching version", warnings)
	}
}
