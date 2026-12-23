// --maintenance backup / --maintenance restore handling. See AI.md PART 21
// "BACKUP & RESTORE": archive creation with optional AES-256-GCM
// encryption, the mandatory verification suite, retention, and the
// authorization/password rules a CLI restore must satisfy.
package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/backup"
	"github.com/apimgr/qurvynex/src/common/version"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/scheduler"
	"github.com/apimgr/qurvynex/src/svcmgr"
)

// backupEnv is the resolved state both backup subcommands need: paths from
// the startup resolution and the loaded configuration.
type backupEnv struct {
	paths    paths.Paths
	cfg      *config.Config
	audit    backup.Auditor
	dbPath   string
	database db.Handle
	dbStore  *db.Store
}

func (e *backupEnv) openDatabase() error {
	if e.database != nil {
		return nil
	}
	store, err := db.OpenAt(e.cfg.Server.Database.ConnectionURL(), e.paths.DB, db.DefaultPool(), nil, e.cfg.Server.Database.Token)
	if err != nil {
		return err
	}
	e.dbStore = store
	e.database = store
	return nil
}

func requireStoppedService(manager interface{ Status() svcmgr.Status }) error {
	if manager == nil {
		return nil
	}
	status := manager.Status()
	if status.Installed && status.State == "running" {
		return errors.New("service is running; stop it before restoring the backup")
	}
	return nil
}

// promptPassword reads a password from the terminal without echoing it.
// AI.md PART 21 is explicit that there is no password flag — "passwords on
// the command line leak via shell history and process lists".
var promptPassword = func(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("a terminal is required to enter the backup password")
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

// promptLine reads one plain line of input (confirmations, operator token).
var promptLine = func(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	var line string
	if _, err := fmt.Fscanln(os.Stdin, &line); err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// newBackupEnv loads the configuration and opens the audit log for a
// backup/restore subcommand. The audit log is best-effort: failing to open
// it must not block an operator's backup.
func newBackupEnv(p paths.Paths) (*backupEnv, error) {
	dbPath := filepath.Join(p.DB, "server.db")
	cfg, err := config.Load(p.ConfigFile, dbPath)
	if err != nil {
		return nil, err
	}
	env := &backupEnv{paths: p, cfg: cfg, dbPath: dbPath}
	if logger, err := applog.NewAuditLogger(filepath.Join(p.Logs, config.AuditLogFilename(p.Config))); err == nil {
		env.audit = logger
	}
	return env, nil
}

// wantsEncryption reports whether this backup should be encrypted, per the
// AI.md PART 21 "Backup Encryption" matrix: compliance mode forces it, and
// otherwise the `server.backup.encryption.enabled` toggle decides.
func (e *backupEnv) wantsEncryption() bool {
	return len(e.cfg.Server.Compliance.EnabledStandards()) > 0 || e.cfg.Server.Backup.Encryption.Enabled
}

// resolvePassword returns the backup password, preferring the configured
// one (which is what unattended scheduled backups use) and otherwise
// prompting interactively.
func (e *backupEnv) resolvePassword(prompt string) (string, error) {
	if pw := e.cfg.Server.Backup.EncryptionPassword; pw != "" {
		return pw, nil
	}
	return promptPassword(prompt)
}

// runBackupCreate implements `--maintenance backup [FILE]`.
func runBackupCreate(binaryName string, p paths.Paths, name string, includeSSL, includeData bool) (exitCode int) {
	env, err := newBackupEnv(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := env.openDatabase(); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if err := env.dbStore.Close(); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			exitCode = 1
		}
	}()

	encrypt := env.wantsEncryption()
	var password string
	if encrypt {
		password, err = env.resolvePassword(cliT("cli.backup.password_prompt"))
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if password == "" {
			fmt.Fprintln(os.Stderr, cliTF("cli.backup.password_empty", map[string]string{"binary_name": binaryName}))
			return 1
		}
	} else if len(env.cfg.Server.Compliance.EnabledStandards()) > 0 {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.compliance_required", map[string]string{"binary_name": binaryName}))
		return 1
	} else {
		// AI.md PART 21 "Warning Shown if Encryption Not Enabled".
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.unencrypted_warning", map[string]string{"binary_name": binaryName}))
	}

	opts := backup.Options{
		Dir:          p.Backup,
		Prefix:       paths.ProjectName,
		Kind:         backup.KindManual,
		Name:         name,
		ConfigFile:   p.ConfigFile,
		DBPath:       env.dbPath,
		ConfigDir:    p.Config,
		DataDir:      p.Data,
		IncludeSSL:   includeSSL,
		IncludeData:  includeData,
		Encrypt:      encrypt,
		Password:     password,
		Compliance:   len(env.cfg.Server.Compliance.EnabledStandards()) > 0,
		CreatedBy:    "operator",
		AppVersion:   version.String(),
		SourceDriver: env.cfg.Server.Database.Driver,
		Database:     env.database,
		InfoLog:      func(message string) { fmt.Fprintln(os.Stderr, "INFO", message) },
	}

	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.backup.creating"))); code != 0 {
		return code
	}
	res, err := backup.Create(opts)
	if err != nil {
		backup.AuditFailure(env.audit, name, err)
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	backup.AuditCreated(env.audit, res)
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.backup.verify_ok"))); code != 0 {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.backup.created", map[string]string{"path": res.Path, "size": fmt.Sprint(res.Size), "encrypted": fmt.Sprint(res.Encrypted)}))); code != 0 {
		return code
	}

	// AI.md PART 21 "Backup Cleanup Logic" — retention runs after every
	// successful, verified backup, never before.
	if deleted := applyRetention(env, p); len(deleted) > 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.backup.retention", map[string]string{"count": fmt.Sprint(len(deleted))}))); code != 0 {
			return code
		}
	}
	return 0
}

func runBackupList(binaryName string, p paths.Paths) int {
	files, err := backup.List(p.Backup, paths.ProjectName)
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.backup.list_header"))); code != 0 {
		return code
	}
	for _, file := range files {
		if code := writeCommandOutput(fmt.Sprintf("%s\t%s\t%d\t%s\n", file.Name, file.Date.UTC().Format("2006-01-02 15:04:05Z"), file.Size, file.Kind)); code != 0 {
			return code
		}
	}
	return 0
}

func runBackupDelete(binaryName string, p paths.Paths, name string) int {
	if name == "" || filepath.Base(name) != name {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.delete_filename_required", map[string]string{"binary_name": binaryName}))
		return 2
	}
	env, err := newBackupEnv(p)
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	if err := authorizeMaintenance(binaryName, env.cfg.Server.Token); err != nil {
		return maintenanceError(binaryName, err)
	}
	files, err := backup.List(p.Backup, paths.ProjectName)
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	var target *backup.File
	for i := range files {
		if files[i].Name == name {
			target = &files[i]
			break
		}
	}
	if target == nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.not_found", map[string]string{"binary_name": binaryName, "name": name}))
		return 1
	}
	answer, err := promptLine(cliTF("cli.backup.delete_confirmation", map[string]string{"name": name}))
	if err != nil || strings.TrimSpace(answer) != "DELETE "+name {
		fmt.Fprintln(os.Stderr, cliT("cli.backup.delete_cancelled"))
		return 1
	}
	if err := os.Remove(target.Path); err != nil {
		return maintenanceError(binaryName, err)
	}
	backup.AuditDeleted(env.audit, *target, "operator-requested deletion")
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.backup.deleted", map[string]string{"name": name}))); code != 0 {
		return code
	}
	return 0
}

func runBackupTest(binaryName string, p paths.Paths, name string) int {
	files, err := backup.List(p.Backup, paths.ProjectName)
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	selected := make(map[string]backup.File)
	if name != "" {
		candidate := name
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(p.Backup, candidate)
		}
		for _, file := range files {
			if file.Path == candidate || file.Name == name {
				selected[file.Name] = file
				if file.BaseBackup != "" {
					for _, base := range files {
						if base.Name == file.BaseBackup {
							selected[base.Name] = base
						}
					}
				}
				break
			}
		}
		if len(selected) == 0 {
			return maintenanceError(binaryName, fmt.Errorf("backup %q was not found", name))
		}
	} else {
		newest := backup.Newest(files)
		if newest == nil {
			return maintenanceError(binaryName, errors.New("no full backup is available to test"))
		}
		selected[newest.Name] = *newest
		for _, file := range files {
			if file.Kind != backup.KindDaily && file.Kind != backup.KindHourly {
				continue
			}
			selected[file.Name] = file
			if file.BaseBackup != "" {
				for _, base := range files {
					if base.Name == file.BaseBackup {
						selected[base.Name] = base
					}
				}
			}
		}
	}
	ordered := make([]backup.File, 0, len(selected))
	for _, file := range files {
		if _, ok := selected[file.Name]; ok {
			ordered = append(ordered, file)
		}
	}
	if len(ordered) == 0 {
		return maintenanceError(binaryName, errors.New("no backup archives selected"))
	}
	password := os.Getenv("QURVYNEX_BACKUP_PASSWORD")
	needsPassword := false
	for _, file := range ordered {
		if backup.IsEncryptedName(file.Name) {
			needsPassword = true
			break
		}
	}
	if needsPassword && password == "" {
		password, err = promptPassword(cliT("cli.backup.password_prompt"))
		if err != nil {
			return maintenanceError(binaryName, fmt.Errorf("encrypted backup password unavailable: %w", err))
		}
	}
	failed := false
	for _, file := range ordered {
		if err := backup.Verify(file.Path, password); err != nil {
			failed = true
			var verificationErr *backup.VerificationError
			if errors.As(err, &verificationErr) && verificationErr.Check == backup.CheckDecrypt {
				fmt.Fprintf(os.Stderr, "FAIL %s: password_mismatch (%v)\n", file.Name, err)
			} else {
				fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", file.Name, err)
			}
			continue
		}
		if code := writeCommandOutput(fmt.Sprintf("PASS %s\n", file.Name)); code != 0 {
			return code
		}
	}
	if failed {
		return 1
	}
	return 0
}

// applyRetention runs the retention sweep and audits what it deleted.
func applyRetention(env *backupEnv, p paths.Paths) []backup.File {
	deps := scheduler.BackupDeps{
		Dir:        p.Backup,
		Prefix:     paths.ProjectName,
		Cfg:        env.cfg.Server.Backup,
		Compliance: len(env.cfg.Server.Compliance.EnabledStandards()) > 0,
	}
	status, err := backup.Disk(p.Backup)
	if err != nil {
		return nil
	}
	deleted, err := backup.Apply(p.Backup, paths.ProjectName, deps.Policy(status))
	if err != nil || len(deleted) == 0 {
		return nil
	}
	remaining, _ := backup.List(p.Backup, paths.ProjectName)
	backup.AuditRetentionCleanup(env.audit, deleted, len(remaining), "retention policy applied after verified backup")
	return deleted
}

// runBackupRestore implements `--maintenance restore [FILE]`, enforcing the
// AI.md PART 21 "Restore Authorization" table and password prompt.
func runBackupRestore(binaryName string, p paths.Paths, file string) (exitCode int) {
	env, err := newBackupEnv(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := env.openDatabase(); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if err := env.dbStore.Close(); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			exitCode = 1
		}
	}()

	path, defaultArchive, err := resolveRestoreArchive(p.Backup, paths.ProjectName, file)
	if err != nil {
		return maintenanceError(binaryName, err)
	}

	if code := authorizeRestore(binaryName, env, p); code != 0 {
		return code
	}
	if defaultArchive {
		answer, confirmErr := promptLine(cliTF("cli.backup.restore_typed_confirmation", map[string]string{"name": filepath.Base(path)}))
		if confirmErr != nil || answer != "RESTORE "+filepath.Base(path) {
			fmt.Fprintln(os.Stderr, cliT("cli.backup.restore_cancelled"))
			return 1
		}
	}

	var password string
	var newBackupPassword string
	if backup.IsEncryptedName(path) {
		password = os.Getenv("QURVYNEX_BACKUP_PASSWORD")
		if password == "" {
			password, err = promptPassword(cliT("cli.backup.password_prompt"))
			if err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		newBackupPassword = os.Getenv("QURVYNEX_BACKUP_PASSWORD_NEW")
		if newBackupPassword == "" {
			newBackupPassword, err = promptPassword(cliT("cli.backup.new_password_prompt"))
			if err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
			confirmed, confirmErr := promptPassword(cliT("cli.backup.confirm_new_password_prompt"))
			if confirmErr != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": confirmErr.Error()}))
				return 1
			}
			if confirmed != newBackupPassword {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "scheduled-backup password confirmation does not match"}))
				return 1
			}
		}
		if newBackupPassword == "" {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "scheduled-backup password must not be empty"}))
			return 1
		}
	}

	options := backup.RestoreOptions{
		Path:              path,
		Password:          password,
		NewBackupPassword: newBackupPassword,
		ConfigFile:        p.ConfigFile,
		DBPath:            env.dbPath,
		Database:          env.database,
		DatabaseDriver:    env.cfg.Server.Database.Driver,
		ConfigDir:         p.Config,
		DataDir:           p.Data,
		PreserveToken:     env.cfg.Server.Token,
		AppVersion:        version.String(),
	}
	maxArchive, _ := config.ParseSize(env.cfg.Server.Restore.MaxArchiveSize, 1<<30)
	maxExpanded, _ := config.ParseSize(env.cfg.Server.Restore.MaxExpandedSize, 4<<30)
	options.Limits = backup.ArchiveLimits{MaxArchiveSize: maxArchive, MaxExpandedSize: maxExpanded, MaxFiles: env.cfg.Server.Restore.MaxFiles, MaxPathLength: env.cfg.Server.Restore.MaxPathLength}
	if code := writeCommandOutput(fmt.Sprint(cliT("cli.backup.verifying"))); code != 0 {
		return code
	}
	if _, _, err := backup.VerifyForRestoreWithLimits(options.Path, options.Password, options.AppVersion, options.Limits); err != nil {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.backup.failed"))); code != 0 {
			return code
		}
		backup.AuditFailure(env.audit, filepath.Base(path), err)
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.backup.ok"))); code != 0 {
		return code
	}

	manager, managerErr := svcmgr.New(serviceParams(p))
	if managerErr != nil && !errors.Is(managerErr, svcmgr.ErrUnsupported) {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.service_detect_failed", map[string]string{"binary_name": binaryName, "error": managerErr.Error()}))
		return 1
	}
	if managerErr != nil {
		manager = nil
	}
	if err := requireStoppedService(manager); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	res, err := backup.Restore(options)
	if err != nil {
		backup.AuditFailure(env.audit, filepath.Base(path), err)
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.restore_warning", map[string]string{"binary_name": binaryName, "warning": w}))
	}
	backup.AuditRestored(env.audit, filepath.Base(path), res)
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.backup.restored", map[string]string{"count": fmt.Sprint(len(res.Restored)), "name": filepath.Base(path)}))); code != 0 {
		return code
	}
	restoredConfig, err := config.Load(p.ConfigFile, env.dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.invalid_config", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	tokenGenerated, err := config.EnsureToken(restoredConfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.invalid_token", map[string]string{"binary_name": binaryName}))
		return 1
	}
	if tokenGenerated {
		if err := config.Save(p.ConfigFile, restoredConfig); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.backup.save_token_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	installed := manager != nil && manager.Status().Installed
	newToken := ""
	if tokenGenerated {
		newToken = restoredConfig.Server.Token
	}
	if err := printRestoreCompletion(os.Stdout, binaryName, newToken, installed); err != nil {
		return reportOutputWriteFailure(err)
	}
	return 0
}

func resolveRestoreArchive(dir, prefix, name string) (string, bool, error) {
	if name != "" {
		if filepath.IsAbs(name) {
			return name, false, nil
		}
		if _, err := os.Stat(name); err == nil {
			return name, false, nil
		}
		return filepath.Join(dir, name), false, nil
	}
	files, err := backup.List(dir, prefix)
	if err != nil {
		return "", true, err
	}
	newest := backup.Newest(files)
	if newest == nil {
		return "", true, errors.New("no full backup is available to restore")
	}
	return newest.Path, true, nil
}

func printRestoreCompletion(out io.Writer, binaryName, newToken string, serviceInstalled bool) error {
	if newToken != "" {
		if _, err := fmt.Fprintln(out, cliTF("cli.backup.new_token", map[string]string{"token": newToken})); err != nil {
			return err
		}
	}
	if serviceInstalled {
		if _, err := fmt.Fprintln(out, cliTF("cli.backup.start_service", map[string]string{"binary_name": binaryName})); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(out, cliT("cli.backup.no_service_manager")); err != nil {
		return err
	}
	return nil
}

// authorizeRestore applies the AI.md PART 21 "Restore Authorization" table:
// an empty database restores freely, root restores after confirmation, the
// service user must supply the operator token, and anyone else is denied.
func authorizeRestore(binaryName string, env *backupEnv, p paths.Paths) int {
	empty := backup.DatabaseEmpty(env.dbPath)
	if env.cfg.Server.Database.Driver != "sqlite" {
		empty = backup.DatabaseEmptyHandle(env.database)
	}
	auth := backup.Authorize(backup.AuthEnv{
		DatabaseEmpty:  empty,
		IsRoot:         paths.IsPrivileged(),
		ConfigReadable: backup.ConfigReadable(p.ConfigFile),
	})

	switch auth {
	case backup.AuthAllowed:
		return 0
	case backup.AuthConfirm:
		answer, err := promptLine(cliT("cli.backup.restore_confirmation"))
		if err != nil || !isAffirmative(answer) {
			fmt.Fprintln(os.Stderr, cliT("cli.backup.restore_cancelled"))
			return 1
		}
		return 0
	case backup.AuthToken:
		token, err := promptPassword(cliT("cli.prompt.operator_token"))
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if env.cfg.Server.Token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(env.cfg.Server.Token)) != 1 {
			fmt.Fprintln(os.Stderr, cliTF("cli.backup.invalid_token", map[string]string{"binary_name": binaryName}))
			return 1
		}
		return 0
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.backup.restore_denied", map[string]string{"binary_name": binaryName}))
		return 1
	}
}
