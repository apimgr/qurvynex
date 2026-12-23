package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/pgp"
)

func runSecretMaintenance(binaryName string, p paths.Paths, args []string) int {
	if len(args) != 2 || args[0] != "rotate" {
		fmt.Fprintln(os.Stderr, cliTF("cli.secret.usage", map[string]string{"binary_name": binaryName}))
		return 2
	}
	name := args[1]
	if name != db.SecretInstallation && name != "encryption_key" {
		fmt.Fprintln(os.Stderr, cliTF("cli.secret.not_rotatable", map[string]string{"binary_name": binaryName, "name": name}))
		return 2
	}
	for _, dir := range []string{p.DB, p.Logs} {
		if err := paths.EnsureDir(dir); err != nil {
			return maintenanceError(binaryName, err)
		}
	}
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	if err := authorizeMaintenance(binaryName, cfg.Server.Token); err != nil {
		return maintenanceError(binaryName, err)
	}
	answer, err := promptLine(cliTF("cli.prompt.rotate_secret", map[string]string{"name": name}))
	if err != nil || strings.TrimSpace(answer) != "ROTATE "+name {
		fmt.Fprintln(os.Stderr, cliT("cli.secret.cancelled"))
		return 1
	}
	sqlDB, err := db.Open(filepath.Join(p.DB, "server.db"), db.DefaultPool(), nil)
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	defer func() { reportCleanupError(binaryName, "close maintenance database", sqlDB.Close()) }()
	audit, err := applog.NewAuditLogger(filepath.Join(p.Logs, config.AuditLogFilename(p.Config)))
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	defer func() { reportCleanupError(binaryName, "close audit log", audit.Close()) }()
	if name == db.SecretInstallation {
		err = rotateInstallationSecret(sqlDB, p.Config, audit)
	} else {
		err = rotateEncryptionKey(sqlDB, p.ConfigFile, cfg, audit)
	}
	if err != nil {
		return maintenanceError(binaryName, err)
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.secret.rotated", map[string]string{"name": name}))); code != ExitOK {
		return code
	}
	return 0
}

func rotateInstallationSecret(sqlDB db.Handle, configDir string, audit *applog.AuditLogger) error {
	ctx := context.Background()
	active, err := db.HasPreviousSecret(ctx, sqlDB, db.SecretInstallation)
	if err != nil {
		return err
	}
	if active {
		return errors.New("previous installation_secret is still within its grace period")
	}
	oldSecret, err := db.GetSecret(ctx, sqlDB, db.SecretInstallation)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	newSecret := base64.RawStdEncoding.EncodeToString(raw)
	store := pgp.NewStore(configDir)
	var private *pgp.Keypair
	if store.HasKeypair() {
		private, err = store.ReadPrivateKey(oldSecret)
		if err != nil {
			_ = audit.Write(applog.Entry{Event: "security.decrypt_failed", Category: "security", Severity: applog.SeverityError, Details: map[string]any{"table": "pgp_keys", "row_id": "project"}, Result: applog.ResultFailure})
			return fmt.Errorf("decrypt existing PGP private key: %w", err)
		}
	}
	now := time.Now().UTC()
	if err := db.SetGraceSecret(ctx, sqlDB, db.SecretInstallation, oldSecret, now.Add(7*24*time.Hour)); err != nil {
		return err
	}
	if err := db.SetSecret(ctx, sqlDB, db.SecretInstallation, newSecret); err != nil {
		return errors.Join(err, db.DeletePreviousSecret(ctx, sqlDB, db.SecretInstallation))
	}
	if private != nil {
		if err := store.Write(private, newSecret); err != nil {
			return errors.Join(err, restoreInstallationSecret(ctx, sqlDB, oldSecret))
		}
	}
	return audit.Write(applog.Entry{Event: "security.installation_secret_rotated", Category: "security", Severity: applog.SeverityWarn, Details: map[string]any{"operator_reason": "manual rotation"}, Result: applog.ResultSuccess})
}

func rotateEncryptionKey(sqlDB db.Handle, configPath string, cfg *config.Config, audit *applog.AuditLogger) error {
	return rotateEncryptionKeyWithOps(sqlDB, configPath, cfg, audit, encryptionRotationOps{
		stageSecrets:    config.StageSecrets,
		persistPrevious: db.SetGraceSecret,
		activateSecrets: config.ActivateStagedSecrets,
		reencryptData:   db.ReencryptStoredData,
	})
}

type encryptionRotationOps struct {
	stageSecrets    func(string, *config.Config) error
	persistPrevious func(context.Context, db.Handle, string, string, time.Time, ...[]byte) error
	activateSecrets func(string) error
	reencryptData   func(context.Context, db.Handle, []byte, []byte) error
}

func rotateEncryptionKeyWithOps(sqlDB db.Handle, configPath string, cfg *config.Config, audit *applog.AuditLogger, ops encryptionRotationOps) error {
	ctx := context.Background()
	active, err := db.HasPreviousSecret(ctx, sqlDB, "encryption_key")
	if err != nil {
		return err
	}
	if active {
		return errors.New("previous encryption_key is still within its grace period")
	}
	oldKey, err := config.DecodeEncryptionKey(cfg)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	newEncoded := base64.StdEncoding.EncodeToString(raw)
	newKey := raw
	oldEncoded := cfg.Server.Security.EncryptionKey
	oldDNSCredentials := make(map[string]string, len(cfg.Server.TLS.LetsEncrypt.DNSCredentials))
	for name, value := range cfg.Server.TLS.LetsEncrypt.DNSCredentials {
		oldDNSCredentials[name] = value
	}
	restoreActiveConfig := func() {
		cfg.Server.Security.EncryptionKey = oldEncoded
		cfg.Server.TLS.LetsEncrypt.DNSCredentials = oldDNSCredentials
	}
	if err := config.ReencryptDNSCredentials(cfg, oldKey, newKey); err != nil {
		restoreActiveConfig()
		return err
	}
	cfg.Server.Security.EncryptionKey = newEncoded
	if err := ops.stageSecrets(configPath, cfg); err != nil {
		restoreActiveConfig()
		return err
	}
	if err := ops.persistPrevious(ctx, sqlDB, "encryption_key", oldEncoded, time.Now().UTC().Add(30*24*time.Hour), newKey); err != nil {
		removeErr := os.Remove(filepath.Join(filepath.Dir(configPath), "secrets.yml.new"))
		restoreActiveConfig()
		if os.IsNotExist(removeErr) {
			removeErr = nil
		}
		return errors.Join(err, removeErr)
	}
	if err := ops.activateSecrets(configPath); err != nil {
		restoreActiveConfig()
		return err
	}
	if err := ops.reencryptData(ctx, sqlDB, oldKey, newKey); err != nil {
		return errors.Join(err, writeDecryptFailure(audit, err))
	}
	return audit.Write(applog.Entry{Event: "security.encryption_key_rotated", Category: "security", Severity: applog.SeverityWarn, Details: map[string]any{"operator_reason": "manual rotation"}, Result: applog.ResultSuccess})
}

func writeDecryptFailure(audit *applog.AuditLogger, err error) error {
	var failure *db.DecryptFailure
	if !errors.As(err, &failure) || audit == nil {
		return nil
	}
	return audit.Write(applog.Entry{Event: "security.decrypt_failed", Category: "security", Severity: applog.SeverityError, Details: map[string]any{"table": failure.Table, "row_id": failure.RowID}, Result: applog.ResultFailure})
}

func restoreInstallationSecret(ctx context.Context, sqlDB db.Handle, oldSecret string) error {
	if err := db.SetSecret(ctx, sqlDB, db.SecretInstallation, oldSecret); err != nil {
		return fmt.Errorf("restore previous installation secret: %w", err)
	}
	return db.DeletePreviousSecret(ctx, sqlDB, db.SecretInstallation)
}

func maintenanceError(binaryName string, err error) int {
	fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	return 1
}
