package backup

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/pgp"
	"gopkg.in/yaml.v3"
)

// Authorization is the outcome of AI.md PART 21 "Restore Authorization".
type Authorization string

// Restore authorization outcomes.
const (
	// AuthAllowed: the database is empty (first run) — nothing to protect.
	AuthAllowed Authorization = "allowed"
	// AuthConfirm: running as root — allowed after an explicit
	// confirmation.
	AuthConfirm Authorization = "confirm"
	// AuthToken: running as the service user — the operator token
	// (server.token) must be supplied.
	AuthToken Authorization = "token"
	// AuthDenied: any other user.
	AuthDenied Authorization = "denied"
)

// ErrRestoreDenied is returned when the caller is not permitted to
// restore, per AI.md PART 21 "Restore Authorization" -> "Random user:
// Denied".
var ErrRestoreDenied = errors.New("backup: restore denied — run as root or as the service user with the operator token")

// AuthEnv is the observable state AI.md PART 21's authorization table
// branches on.
type AuthEnv struct {
	// DatabaseEmpty is true on a first-run server with nothing to protect.
	DatabaseEmpty bool
	// IsRoot is true when the process holds administrative privilege.
	IsRoot bool
	// ConfigReadable is true when this account can read server.yml. That
	// is the portable stand-in for "running as the service user": the
	// service account is precisely the one the config file is readable by,
	// and a random user cannot read it.
	ConfigReadable bool
}

// Authorize implements AI.md PART 21 "Restore Authorization" in table
// order: empty database wins, then root, then the service user, then
// denial.
func Authorize(env AuthEnv) Authorization {
	switch {
	case env.DatabaseEmpty:
		return AuthAllowed
	case env.IsRoot:
		return AuthConfirm
	case env.ConfigReadable:
		return AuthToken
	default:
		return AuthDenied
	}
}

// DatabaseEmpty reports whether the database contains protected application
// data. Server-owned bookkeeping rows do not prevent first-run restore.
func DatabaseEmpty(dbPath string) bool {
	info, err := os.Stat(dbPath)
	if err != nil {
		return os.IsNotExist(err)
	}
	if info.Size() == 0 {
		return true
	}

	handle, err := db.OpenReadOnlySQLite(dbPath, 1)
	if err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	empty := databaseRowsEmpty(ctx, handle.Read(ctx))
	closeErr := handle.Close()
	if closeErr != nil {
		return false
	}
	return empty
}

// DatabaseEmptyHandle applies the same protected-data check to a configured
// SQLite or libSQL database. Query failures fail closed.
func DatabaseEmptyHandle(handle db.Handle) bool {
	if handle == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return databaseRowsEmpty(ctx, handle)
}

type databaseQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func databaseRowsEmpty(ctx context.Context, handle databaseQuery) bool {
	rows, err := handle.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return false
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil || !safeDatabaseIdentifier(name) {
			_ = rows.Close()
			return false
		}
		tables = append(tables, name)
	}
	if rows.Err() != nil || rows.Close() != nil {
		return false
	}
	for _, table := range tables {
		canonical := strings.TrimPrefix(table, "srv_")
		if serverOwnedRestoreTable(canonical) {
			continue
		}
		var count int
		query := `SELECT COUNT(*) FROM "` + table + `"`
		if canonical == "owners" {
			query += ` WHERE id <> 'system'`
		}
		if canonical == "ip_blocks" {
			query += ` WHERE auto_blocked = 0`
		}
		if err := handle.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 0 {
			return false
		}
	}
	return true
}

func serverOwnedRestoreTable(table string) bool {
	switch table {
	case "app_secrets", "audit_log", "backups", "captcha_challenges", "pgp_keys", "rate_limits",
		"scheduler_history", "scheduler_tasks", "server_state", "server_stats", "server_stats_hourly",
		"token_view_nonces", "update_check_state":
		return true
	default:
		return false
	}
}

func safeDatabaseIdentifier(name string) bool {
	if name == "" {
		return false
	}
	first := name[0]
	if first != '_' && (first < 'A' || first > 'Z') && (first < 'a' || first > 'z') {
		return false
	}
	for _, r := range name[1:] {
		if r != '_' && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func hasContent(contents []string, name string) bool {
	for _, content := range contents {
		if content == name {
			return true
		}
	}
	return false
}

// ConfigReadable reports whether the current process can read the config
// file — see AuthEnv.ConfigReadable.
func ConfigReadable(configFile string) bool {
	f, err := os.Open(configFile)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// RestoreOptions describes one restore.
type RestoreOptions struct {
	// Path is the backup archive to restore.
	Path string
	// Password is required when Path names an encrypted archive.
	Password string
	// NewBackupPassword is the password to use for future scheduled backups
	// after restoring an encrypted archive.
	NewBackupPassword string

	ConfigFile     string
	DBPath         string
	Database       db.Handle
	DatabaseDriver string
	ConfigDir      string
	DataDir        string
	PreserveToken  string

	AppVersion string
	Limits     ArchiveLimits
}

// RestoreResult reports what a completed restore did.
type RestoreResult struct {
	Manifest Manifest
	// Warnings carries non-fatal findings, currently the PART 21 version-
	// mismatch warning.
	Warnings []string
	// Restored lists the archive-relative names written to disk.
	Restored []string
}

// Restore verifies and then applies a backup archive, per AI.md PART 21
// "Restore Command". Every verification check must pass before anything is
// written ("Only proceed with restore if ALL verification checks pass");
// each destination file is then replaced atomically so a failure part-way
// through cannot leave a truncated server.yml or a torn database.
//
// Authorization is the caller's responsibility — see Authorize — because
// only the caller knows whether the operator confirmed or supplied a
// valid token.
func Restore(opts RestoreOptions) (result *RestoreResult, resultErr error) {
	limits := defaultRestoreLimits(opts.Limits)
	info, statErr := os.Stat(opts.Path)
	if statErr != nil {
		return nil, statErr
	}
	if info.Size() > limits.MaxArchiveSize {
		return nil, fmt.Errorf("backup: archive exceeds maximum size %d", limits.MaxArchiveSize)
	}
	if IsEncryptedName(opts.Path) && opts.NewBackupPassword == "" {
		return nil, errors.New("backup: a new scheduled-backup password is required for encrypted restores")
	}
	return restoreVerified(opts, limits)
}

func defaultRestoreLimits(limits ArchiveLimits) ArchiveLimits {
	if limits.MaxArchiveSize == 0 {
		limits.MaxArchiveSize = 20 << 30
	}
	if limits.MaxExpandedSize == 0 {
		limits.MaxExpandedSize = 50 << 30
	}
	if limits.MaxFiles == 0 {
		limits.MaxFiles = 1000000
	}
	if limits.MaxPathLength == 0 {
		limits.MaxPathLength = 4096
	}
	return limits
}

func restoreVerified(opts RestoreOptions, limits ArchiveLimits) (result *RestoreResult, resultErr error) {
	manifest, warnings, err := VerifyForRestoreWithLimits(opts.Path, opts.Password, opts.AppVersion, limits)
	if err != nil {
		return nil, err
	}
	raw, err := readBackupPayload(opts.Path, opts.Password)
	if err != nil {
		return nil, err
	}

	stage, err := os.MkdirTemp(filepath.Dir(opts.ConfigFile), ".restore-")
	if err != nil {
		return nil, fmt.Errorf("backup: create staging dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("backup: remove restore staging dir: %w", err))
		}
	}()

	usage := &expansionUsage{}
	if manifest.Kind.Incremental() {
		basePath := filepath.Join(filepath.Dir(opts.Path), filepath.Base(manifest.BaseBackup))
		baseInfo, statErr := os.Stat(basePath)
		if statErr != nil {
			return nil, fmt.Errorf("backup: incremental base missing: %w", statErr)
		}
		if baseInfo.Size() > limits.MaxArchiveSize {
			return nil, fmt.Errorf("backup: base archive exceeds maximum size %d", limits.MaxArchiveSize)
		}
		if err := verifyWithLimits(basePath, opts.Password, limits); err != nil {
			return nil, fmt.Errorf("backup: invalid incremental base: %w", err)
		}
		baseRaw, err := readBackupPayload(basePath, opts.Password)
		if err != nil {
			return nil, err
		}
		if _, _, err := extractArchiveLimited(baseRaw, stage, limits, usage); err != nil {
			return nil, err
		}
	}
	if _, _, err := extractArchiveLimited(raw, stage, limits, usage); err != nil {
		return nil, err
	}
	if err := rewriteExternalTLSPaths(stage, opts.ConfigDir); err != nil {
		return nil, err
	}
	if IsEncryptedName(opts.Path) {
		if err := setRestoredBackupPassword(stage, opts.NewBackupPassword); err != nil {
			return nil, err
		}
	}
	if opts.PreserveToken != "" {
		if err := preserveRestoredOperatorToken(stage, opts.PreserveToken); err != nil {
			return nil, err
		}
	}

	var names []string
	deletedSet := make(map[string]bool, len(manifest.Deleted))
	for _, name := range manifest.Deleted {
		deletedSet[name] = true
	}
	if err := filepath.WalkDir(stage, func(filePath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Clean(filePath) == filepath.Clean(stage) {
			return nil
		}
		rel, err := filepath.Rel(stage, filePath)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if name != ManifestName && !deletedSet[name] {
			names = append(names, name)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("backup: enumerate staged restore: %w", err)
	}
	sort.Strings(names)
	keepLiveKeys := false
	remotePlan := remoteRestorePlan{}
	if opts.DatabaseDriver != "" && opts.DatabaseDriver != "sqlite" {
		if opts.Database == nil {
			return nil, errors.New("backup: active database handle is required to restore remote app_secrets")
		}
		remotePlan.handle = opts.Database
		remotePlan.empty = DatabaseEmptyHandle(opts.Database)
		remotePlan.importSecrets = remotePlan.empty
		archiveIsSQLite := manifest.SourceDriver == "sqlite" || manifest.SourceDriver == "" && hasContent(manifest.Contents, "server.db")
		if remotePlan.empty && archiveIsSQLite {
			remotePlan.sqlitePath = filepath.Join(stage, "server.db")
			if _, statErr := os.Stat(remotePlan.sqlitePath); errors.Is(statErr, os.ErrNotExist) {
				remotePlan.sqlitePath = ""
			} else if statErr != nil {
				return nil, fmt.Errorf("backup: inspect archived SQLite database: %w", statErr)
			}
		}
		remotePlan.importSecrets = remotePlan.empty && remotePlan.sqlitePath == ""
		data, readErr := os.ReadFile(filepath.Join(stage, "app_secrets.json"))
		if readErr != nil {
			return nil, errors.New("backup: remote restore requires app_secrets.json")
		}
		if err := json.Unmarshal(data, &remotePlan.secrets); err != nil {
			return nil, errors.New("backup: app_secrets.json is invalid")
		}
		if !remotePlan.empty {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			keepLiveKeys, err = archivedKeyMaterialDiffers(ctx, stage, opts.Database, remotePlan.secrets)
			cancel()
			if err != nil {
				return nil, err
			}
			if keepLiveKeys {
				warnings = append(warnings, "restore.key_material_kept: live remote key material differs from the archive; archived secrets and PGP files were not installed")
			}
		}
	}

	var operations []restoreFileOperation
	deleted := append([]string(nil), manifest.Deleted...)
	sort.Strings(deleted)
	for _, name := range deleted {
		dest, err := opts.destinationFor(name)
		if err != nil {
			return nil, err
		}
		if dest == "" {
			continue
		}
		if keepLiveKeys && (name == "secrets.yml" || strings.HasPrefix(name, "security/")) {
			continue
		}
		operations = append(operations, restoreFileOperation{name: name, dest: dest, remove: true})
	}
	for _, name := range names {
		dest, err := opts.destinationFor(name)
		if err != nil {
			return nil, err
		}
		if dest == "" {
			continue
		}
		mode := os.FileMode(0)
		if strings.HasPrefix(name, "ssl-external/key/") || isRemoteSyslogClientKey(stage, name) {
			mode = 0o600
		}
		operations = append(operations, restoreFileOperation{name: name, source: filepath.Join(stage, filepath.FromSlash(name)), dest: dest, mode: mode})
	}
	if err := applyRestoreFiles(stage, operations, func() error { return remotePlan.apply() }); err != nil {
		return nil, err
	}
	var restored []string
	for _, operation := range operations {
		if !operation.remove {
			restored = append(restored, operation.name)
		}
	}

	return &RestoreResult{Manifest: *manifest, Warnings: warnings, Restored: restored}, nil
}

type restoreFileOperation struct {
	name   string
	source string
	dest   string
	mode   os.FileMode
	remove bool
}

type restoreFileSnapshot struct {
	dest    string
	backup  string
	mode    os.FileMode
	existed bool
}

type remoteRestorePlan struct {
	handle        db.Handle
	sqlitePath    string
	secrets       []db.AppSecretRecord
	empty         bool
	importSecrets bool
}

func (p remoteRestorePlan) apply() error {
	if p.handle == nil {
		return nil
	}
	if p.sqlitePath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		_, err := db.SeedEmptyFromSQLite(ctx, p.handle, p.sqlitePath, p.secrets)
		cancel()
		if err != nil {
			return fmt.Errorf("backup: seed remote database from SQLite archive: %w", err)
		}
	}
	if p.importSecrets {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := db.ImportAppSecretsIfEmpty(ctx, p.handle, p.secrets)
		cancel()
		if err != nil {
			return fmt.Errorf("backup: restore remote app_secrets: %w", err)
		}
	}
	return nil
}

func applyRestoreFiles(stage string, operations []restoreFileOperation, finalize func() error) error {
	rollbackDir := filepath.Join(stage, ".restore-rollback")
	if err := os.Mkdir(rollbackDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("backup: create restore rollback directory: %w", err)
	}
	snapshots := make(map[string]restoreFileSnapshot, len(operations))
	createdDirs := make(map[string]bool)
	var applied []restoreFileSnapshot
	rollback := func(cause error) error {
		var rollbackErr error
		for i := len(applied) - 1; i >= 0; i-- {
			snapshot := applied[i]
			if snapshot.existed {
				if err := placeFile(snapshot.backup, snapshot.dest, snapshot.mode); err != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore rollback %s: %w", snapshot.dest, err))
				}
			} else if err := os.Remove(snapshot.dest); err != nil && !errors.Is(err, os.ErrNotExist) {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore rollback remove %s: %w", snapshot.dest, err))
			}
		}
		dirs := make([]string, 0, len(createdDirs))
		for dir := range createdDirs {
			dirs = append(dirs, dir)
		}
		sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
		for _, dir := range dirs {
			if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrExist) {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore rollback remove directory %s: %w", dir, err))
			}
		}
		return errors.Join(cause, rollbackErr)
	}
	for _, operation := range operations {
		for parent := filepath.Dir(operation.dest); ; parent = filepath.Dir(parent) {
			info, err := os.Stat(parent)
			if err == nil {
				if !info.IsDir() {
					return rollback(fmt.Errorf("backup: restore parent is not a directory: %s", parent))
				}
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				return rollback(fmt.Errorf("backup: inspect restore parent %s: %w", parent, err))
			}
			createdDirs[parent] = true
			next := filepath.Dir(parent)
			if next == parent {
				return rollback(fmt.Errorf("backup: no existing parent for restore destination %s", operation.dest))
			}
		}
		snapshot, exists := snapshots[operation.dest]
		if !exists {
			info, err := os.Lstat(operation.dest)
			if err == nil {
				if !info.Mode().IsRegular() {
					return rollback(fmt.Errorf("backup: restore destination is not a regular file: %s", operation.dest))
				}
				backupPath := filepath.Join(rollbackDir, fmt.Sprintf("%d", len(snapshots)))
				if err := copyRestoreSnapshot(operation.dest, backupPath, info.Mode().Perm()); err != nil {
					return rollback(fmt.Errorf("backup: snapshot restore destination %s: %w", operation.dest, err))
				}
				snapshot = restoreFileSnapshot{dest: operation.dest, backup: backupPath, mode: info.Mode().Perm(), existed: true}
			} else if !errors.Is(err, os.ErrNotExist) {
				return rollback(fmt.Errorf("backup: inspect restore destination %s: %w", operation.dest, err))
			} else {
				snapshot = restoreFileSnapshot{dest: operation.dest}
			}
			snapshots[operation.dest] = snapshot
		}
		applied = append(applied, snapshot)
		if operation.remove {
			if err := os.Remove(operation.dest); err != nil && !errors.Is(err, os.ErrNotExist) {
				return rollback(fmt.Errorf("backup: delete restored path %s: %w", operation.name, err))
			}
		} else if err := placeFile(operation.source, operation.dest, operation.mode); err != nil {
			return rollback(err)
		}
	}
	if finalize != nil {
		if err := finalize(); err != nil {
			return rollback(err)
		}
	}
	return nil
}

func copyRestoreSnapshot(source, destination string, mode os.FileMode) (resultErr error) {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() {
		if err := in.Close(); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err := out.Chmod(mode); err != nil {
		return errors.Join(err, out.Close())
	}
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Sync(); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Close(); err != nil {
		return err
	}
	return nil
}

func archivedKeyMaterialDiffers(ctx context.Context, stage string, handle db.Handle, secrets []db.AppSecretRecord) (bool, error) {
	archiveInstallation := ""
	for _, secret := range secrets {
		if secret.Name == db.SecretInstallation {
			archiveInstallation = secret.Value
			break
		}
	}
	remoteInstallation, err := db.GetSecret(ctx, handle, db.SecretInstallation)
	if errors.Is(err, db.ErrNotFound) {
		remoteInstallation = ""
	} else if err != nil {
		return false, fmt.Errorf("backup: read remote installation secret: %w", err)
	}
	installationDiffers := subtle.ConstantTimeCompare([]byte(archiveInstallation), []byte(remoteInstallation)) != 1
	archiveFingerprint := ""
	publicPath := filepath.Join(stage, "security", pgp.PublicKeyName)
	if armored, readErr := os.ReadFile(publicPath); readErr == nil {
		entities, parseErr := pgp.ParsePublic(string(armored))
		if parseErr != nil || len(entities) == 0 {
			return false, errors.New("backup: archived PGP public key is invalid")
		}
		archiveFingerprint = pgp.FingerprintOf(entities[0])
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return false, fmt.Errorf("backup: read archived PGP public key: %w", readErr)
	}
	remoteFingerprint := ""
	remoteKey, err := db.LatestPGPKey(ctx, handle)
	if err == nil {
		remoteFingerprint = remoteKey.Fingerprint
	} else if !errors.Is(err, db.ErrNotFound) {
		return false, fmt.Errorf("backup: read remote PGP fingerprint: %w", err)
	}
	return installationDiffers || !strings.EqualFold(archiveFingerprint, remoteFingerprint), nil
}

func setRestoredBackupPassword(stage, password string) error {
	pathname := filepath.Join(stage, "secrets.yml")
	data, err := os.ReadFile(pathname)
	if err != nil {
		return fmt.Errorf("backup: encrypted restore requires secrets.yml with the encryption key")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		return errors.New("backup: restored secrets.yml is invalid")
	}
	root := document.Content[0]
	server := yamlMapValue(root, "server")
	security := yamlMapValue(server, "security")
	keyNode := yamlMapValue(security, "encryption_key")
	if keyNode == nil || keyNode.Kind != yaml.ScalarNode {
		return errors.New("backup: restored secrets.yml has no encryption key")
	}
	key, err := base64.StdEncoding.DecodeString(keyNode.Value)
	if err != nil || len(key) != 32 {
		return errors.New("backup: restored encryption key is invalid")
	}
	sealed, err := sealBackupPassword(key, password)
	if err != nil {
		return errors.New("backup: could not protect the new scheduled-backup password")
	}
	backupNode := yamlMapValue(server, "backup")
	if backupNode == nil {
		backupNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLMapValue(server, "backup", backupNode)
	}
	setYAMLMapValue(backupNode, "encryption_password", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: sealed})
	var output strings.Builder
	if err := yaml.NewEncoder(&output).Encode(root); err != nil {
		return errors.New("backup: could not encode restored secrets.yml")
	}
	return os.WriteFile(pathname, []byte(output.String()), 0o600)
}

func sealBackupPassword(key []byte, password string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := aead.Seal(nonce, nonce, []byte(password), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

func isRemoteSyslogClientKey(stage, archiveName string) bool {
	if !strings.HasPrefix(archiveName, "ssl/") {
		return false
	}
	data, err := config.ReadMergedYAML(filepath.Join(stage, "server.yml"))
	if err != nil {
		return false
	}
	var cfg config.Config
	if yaml.Unmarshal(data, &cfg) != nil {
		return false
	}
	configured := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(cfg.Server.Logs.Remote.Syslog.TLS.ClientKeyFile)), "./")
	return configured != "" && archiveName == path.Join("ssl", configured)
}

func preserveRestoredOperatorToken(stage, token string) error {
	pathname := filepath.Join(stage, "secrets.yml")
	data, err := os.ReadFile(pathname)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if err == nil {
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("backup: parse restored secrets.yml")
		}
		if len(document.Content) > 0 && document.Content[0].Kind == yaml.MappingNode {
			root = document.Content[0]
		}
	}
	server := yamlMapValue(root, "server")
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	setYAMLMapValue(server, "token", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	var output strings.Builder
	if err := yaml.NewEncoder(&output).Encode(root); err != nil {
		return err
	}
	if err := os.WriteFile(pathname, []byte(output.String()), 0o600); err != nil {
		return fmt.Errorf("backup: preserve target operator token")
	}
	return nil
}

func setYAMLMapValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func rewriteExternalTLSPaths(stage, configDir string) error {
	if configDir == "" {
		return nil
	}
	serverPath := filepath.Join(stage, "server.yml")
	data, err := os.ReadFile(serverPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("backup: parse restored server.yml: %w", err)
	}
	if len(root.Content) == 0 {
		return nil
	}
	server := yamlMapValue(root.Content[0], "server")
	ssl := yamlMapValue(server, "ssl")
	changed := false
	for _, field := range []string{"cert", "key"} {
		node := yamlMapValue(ssl, field)
		if node == nil || node.Kind != yaml.ScalarNode || strings.TrimSpace(node.Value) == "" {
			continue
		}
		archiveName := path.Join("ssl-external", field, filepath.Base(node.Value))
		if _, err := os.Stat(filepath.Join(stage, filepath.FromSlash(archiveName))); err == nil {
			node.Value = filepath.Join(configDir, "ssl", field, filepath.Base(node.Value))
			changed = true
		}
	}
	if !changed {
		return nil
	}
	var output strings.Builder
	if err := yaml.NewEncoder(&output).Encode(&root); err != nil {
		return err
	}
	return os.WriteFile(serverPath, []byte(output.String()), 0o600)
}

func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// destinationFor maps an archive-relative name back to the live path it
// was captured from, mirroring collectSources. Unknown top-level entries
// are skipped rather than guessed at.
func (o RestoreOptions) destinationFor(name string) (string, error) {
	clean, err := safeArchiveName(name)
	if err != nil {
		return "", err
	}

	switch clean {
	case "server.yml":
		return o.ConfigFile, nil
	case "secrets.yml":
		if o.ConfigDir == "" {
			return "", nil
		}
		return filepath.Join(o.ConfigDir, "secrets.yml"), nil
	case "server.db":
		if o.DatabaseDriver != "" && o.DatabaseDriver != "sqlite" {
			return "", nil
		}
		return o.DBPath, nil
	case "app_secrets.json":
		return "", nil
	}

	top, rest, found := strings.Cut(clean, "/")
	if !found || rest == "" {
		return "", nil
	}
	rel := filepath.FromSlash(path.Clean(rest))

	switch top {
	case "template", "theme", "ssl", "ssl-external", "server.d", "html":
		if o.ConfigDir == "" {
			return "", nil
		}
		if top == "ssl-external" {
			return filepath.Join(o.ConfigDir, "ssl", rel), nil
		}
		return filepath.Join(o.ConfigDir, top, rel), nil
	case "security":
		if o.ConfigDir == "" {
			return "", nil
		}
		return filepath.Join(o.ConfigDir, "security", rel), nil
	case "data", "assets":
		if o.DataDir == "" {
			return "", nil
		}
		if top == "assets" {
			return filepath.Join(o.DataDir, "assets", rel), nil
		}
		return filepath.Join(o.DataDir, rel), nil
	default:
		return "", nil
	}
}

// placeFile moves src over dest atomically, preserving src's permissions
// and creating dest's parent directories.
func placeFile(src, dest string, requiredMode os.FileMode) (resultErr error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return fmt.Errorf("backup: create dir for %s: %w", dest, err)
	}

	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("backup: open staged %s: %w", filepath.Base(src), err)
	}
	defer func() {
		if err := in.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("backup: close staged %s: %w", filepath.Base(src), err))
		}
	}()

	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("backup: stat staged %s: %w", filepath.Base(src), err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dest), filepath.Base(dest)+".restore-*")
	if err != nil {
		return fmt.Errorf("backup: create temp file for %s: %w", dest, err)
	}
	tmpName := tmp.Name()
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			tmpClosed = true
			resultErr = errors.Join(resultErr, tmp.Close())
		}
		if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("backup: remove temporary restore file: %w", err))
		}
	}()

	mode := info.Mode().Perm()
	if requiredMode != 0 {
		mode = requiredMode
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("backup: chmod %s: %w", tmpName, err)
	}
	if _, err := io.Copy(tmp, in); err != nil {
		return fmt.Errorf("backup: write %s: %w", dest, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("backup: sync %s: %w", dest, err)
	}
	tmpClosed = true
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("backup: close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("backup: replace %s: %w", dest, err)
	}
	return nil
}
