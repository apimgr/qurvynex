// Command qurvynex is the self-hosted URL shortener server. See AI.md for
// the full specification and IDEA.md for project-specific business logic.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/blocklist"
	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/certmgr"
	"github.com/apimgr/qurvynex/src/common/color"
	"github.com/apimgr/qurvynex/src/common/netutil"
	"github.com/apimgr/qurvynex/src/common/pidfile"
	"github.com/apimgr/qurvynex/src/common/terminal"
	"github.com/apimgr/qurvynex/src/common/version"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/cve"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/geoip"
	"github.com/apimgr/qurvynex/src/health"
	"github.com/apimgr/qurvynex/src/i2p"
	"github.com/apimgr/qurvynex/src/metrics"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/apimgr/qurvynex/src/notify"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/pgp"
	"github.com/apimgr/qurvynex/src/remotelog"
	"github.com/apimgr/qurvynex/src/scheduler"
	"github.com/apimgr/qurvynex/src/security"
	"github.com/apimgr/qurvynex/src/server"
	serverbanner "github.com/apimgr/qurvynex/src/server/banner"
	"github.com/apimgr/qurvynex/src/signal"
	"github.com/apimgr/qurvynex/src/ssl"
	"github.com/apimgr/qurvynex/src/svcmgr"
	"github.com/apimgr/qurvynex/src/tor"
	"github.com/apimgr/qurvynex/src/updater"
)

func databaseDegradedMessage(errText string) string {
	detail := strings.Join(strings.Fields(errText), " ")
	if detail == "" {
		detail = "remote database connection failed"
	}
	return "Database degraded: " + detail + "; running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns."
}

func parseLegacySecretExpiry(value string) (time.Time, error) {
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC(), nil
	}
	unix, err := strconv.ParseInt(value, 10, 64)
	if err != nil || unix <= 0 {
		return time.Time{}, fmt.Errorf("invalid expiry")
	}
	return time.Unix(unix, 0).UTC(), nil
}

func logLevelFromConfig(value string) applog.Level {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return applog.LevelDebug
	case "info":
		return applog.LevelInfo
	case "warn", "warning":
		return applog.LevelWarn
	case "":
		if mode.IsAppModeProd() {
			return applog.LevelInfo
		}
		return applog.LevelDebug
	case "error":
		return applog.LevelError
	default:
		if mode.IsAppModeProd() {
			return applog.LevelInfo
		}
		return applog.LevelDebug
	}
}

func shouldWritePIDFile(configEnabled, inContainer bool, goos string) bool {
	return configEnabled && !inContainer && goos != "windows"
}

func initializeRemoteDatabase(ctx context.Context, store db.Handle, tokenKey *[]byte, cfg *config.Config, configFile, logDir, binaryName string) error {
	if err := db.MigrateLegacyGraceSecrets(ctx, store, *tokenKey); err != nil {
		return fmt.Errorf("secret rotation migration failed: %w", err)
	}
	if stagedEncoded, exists, err := config.StagedEncryptionKey(configFile); err != nil {
		return err
	} else if exists {
		stagedConfig := *cfg
		stagedConfig.Server.Security.EncryptionKey = stagedEncoded
		stagedKey, err := config.DecodeEncryptionKey(&stagedConfig)
		if err != nil {
			return fmt.Errorf("staged encryption key is invalid: %w", err)
		}
		if _, err := db.GetPreviousSecret(ctx, store, "encryption_key", stagedKey); err != nil {
			if err := db.SetGraceSecret(ctx, store, "encryption_key", cfg.Server.Security.EncryptionKey, time.Now().UTC().Add(30*24*time.Hour), stagedKey); err != nil {
				return fmt.Errorf("resume staged encryption-key rotation: %w", err)
			}
		}
		if err := config.ActivateStagedSecrets(configFile); err != nil {
			return err
		}
		cfg.Server.Security.EncryptionKey = stagedEncoded
		*tokenKey = stagedKey
	}
	legacyAppSecrets, err := config.ReadLegacyAppSecrets(configFile)
	if err != nil {
		return err
	}
	if value, ok := legacyAppSecrets[db.SecretInstallation]; ok {
		if _, err := db.GetSecret(ctx, store, db.SecretInstallation); errors.Is(err, db.ErrNotFound) {
			if err := db.SetSecret(ctx, store, db.SecretInstallation, value); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	for _, name := range []string{db.SecretInstallation, "encryption_key"} {
		legacyName := name + "_previous"
		value, ok := legacyAppSecrets[legacyName]
		if !ok {
			continue
		}
		active, err := db.HasPreviousSecret(ctx, store, name)
		if err != nil {
			return err
		}
		if active {
			continue
		}
		expires, err := parseLegacySecretExpiry(legacyAppSecrets[legacyName+"_expires"])
		if err != nil {
			return fmt.Errorf("legacy secret expiry is invalid")
		}
		if err := db.SetGraceSecret(ctx, store, name, value, expires, *tokenKey); err != nil {
			return err
		}
	}
	if len(legacyAppSecrets) > 0 {
		if err := config.RemoveLegacyAppSecrets(configFile); err != nil {
			return err
		}
	}
	if previousEncoded, err := db.GetPreviousSecret(ctx, store, "encryption_key", *tokenKey); err == nil {
		previousKey, decodeErr := base64.StdEncoding.DecodeString(previousEncoded)
		if decodeErr != nil || len(previousKey) != 32 {
			return fmt.Errorf("previous encryption key is invalid")
		}
		if err := db.ReencryptStoredData(ctx, store, previousKey, *tokenKey); err != nil {
			logStartupDecryptFailure(logDir, filepath.Dir(configFile), err)
			return fmt.Errorf("unfinished encryption-key rotation failed: %w", err)
		}
	} else if !errors.Is(err, db.ErrNotFound) {
		return fmt.Errorf("previous encryption key could not be loaded: %w", err)
	}
	if skipped, err := db.BackfillTokenLast4(ctx, store, *tokenKey); err != nil {
		return fmt.Errorf("token metadata migration failed: %w", err)
	} else if skipped > 0 {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.token_metadata_warning", map[string]string{"binary_name": binaryName, "count": strconv.Itoa(skipped)}))
	}
	return nil
}

func loadProjectSecretKeys(ctx context.Context, sqlDB db.Handle) (*security.SecretKeyring, error) {
	read := func(name string) ([]byte, []byte, error) {
		encoded, err := db.GetSecret(ctx, sqlDB, name)
		if err != nil {
			return nil, nil, err
		}
		current, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil || len(current) != 32 {
			return nil, nil, fmt.Errorf("db: secret %s is invalid", name)
		}
		previousEncoded, err := db.GetPreviousSecret(ctx, sqlDB, name, nil)
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return nil, nil, err
		}
		var previous []byte
		if err == nil {
			previous, err = base64.RawStdEncoding.DecodeString(previousEncoded)
			if err != nil || len(previous) != 32 {
				return nil, nil, fmt.Errorf("db: previous secret %s is invalid", name)
			}
		}
		return current, previous, nil
	}
	cookieCurrent, cookiePrevious, err := read(db.SecretCookieSigning)
	if err != nil {
		return nil, err
	}
	csrfCurrent, csrfPrevious, err := read(db.SecretCSRFToken)
	if err != nil {
		return nil, err
	}
	return security.NewSecretKeyring(cookieCurrent, cookiePrevious, csrfCurrent, csrfPrevious), nil
}

func maintainProjectSecrets(ctx context.Context, sqlDB db.Handle, audit *applog.AuditLogger, keyring *security.SecretKeyring, now time.Time) error {
	for _, secret := range []struct {
		name  string
		age   time.Duration
		event string
	}{
		{db.SecretCSRFToken, 180 * 24 * time.Hour, "security.csrf_token_secret_rotated"},
	} {
		rotated, err := db.RotateSecretDue(ctx, sqlDB, secret.name, secret.age, 7*24*time.Hour, now)
		if err != nil {
			return err
		}
		if rotated && audit != nil {
			if err := audit.Write(applog.Entry{Event: secret.event, Category: "security", Severity: applog.SeverityInfo, Details: map[string]any{"reason": "scheduled rotation"}, Result: applog.ResultSuccess}); err != nil {
				return err
			}
		}
	}
	return keyring.Refresh(func() ([]byte, []byte, []byte, []byte, error) {
		keys, err := loadProjectSecretKeys(ctx, sqlDB)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		cookieCurrent, cookiePrevious := keys.CookieKeys()
		csrfCurrent, csrfPrevious := keys.CSRFKeys()
		return cookieCurrent, cookiePrevious, csrfCurrent, csrfPrevious, nil
	})
}

func rotateCookieSigningKey(ctx context.Context, sqlDB db.Handle, audit *applog.AuditLogger, keyring *security.SecretKeyring, now time.Time) error {
	if db.SchemaMigrationDegraded() {
		return nil
	}
	if offline, ok := sqlDB.(interface{ Offline() bool }); ok && offline.Offline() {
		return nil
	}
	rotated, err := db.RotateSecretDue(ctx, sqlDB, db.SecretCookieSigning, 90*24*time.Hour, 7*24*time.Hour, now.UTC())
	if err != nil {
		return err
	}
	if err := keyring.Refresh(func() ([]byte, []byte, []byte, []byte, error) {
		keys, err := loadProjectSecretKeys(ctx, sqlDB)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		cookieCurrent, cookiePrevious := keys.CookieKeys()
		csrfCurrent, csrfPrevious := keys.CSRFKeys()
		return cookieCurrent, cookiePrevious, csrfCurrent, csrfPrevious, nil
	}); err != nil {
		return err
	}
	if !rotated {
		return nil
	}
	if audit != nil {
		return audit.Write(applog.Entry{
			Event: "security.cookie_signing_key_rotated", Category: "security", Severity: applog.SeverityInfo,
			Actor: applog.Actor{Type: "scheduler"}, Reason: "scheduled 90-day rotation",
			Details: map[string]any{"reason": "scheduled 90-day rotation", "recovered": false}, Result: applog.ResultSuccess,
		})
	}
	return nil
}

func logStartupDecryptFailure(logDir, configDir string, err error) {
	var failure *db.DecryptFailure
	if !errors.As(err, &failure) {
		return
	}
	audit, openErr := applog.NewAuditLogger(filepath.Join(logDir, config.AuditLogFilename(configDir)))
	if openErr != nil {
		return
	}
	_ = writeDecryptFailure(audit, err)
	_ = audit.Close()
}

// internalName is the frozen on-disk project identifier (IDEA.md
// "internal_name"), used as the dev-TLD project name in fqdn.IsDevTLD.
const internalName = "qurvynex"

const ExitOK = 0

const defaultListenAddress = "[::]"

func main() {
	os.Exit(run(os.Args[1:]))
}

func reportCleanupError(binaryName, action string, err error) {
	if err != nil {
		key := map[string]string{
			"remove PID file":       "cli.startup.cleanup_pid",
			"close access log":      "cli.startup.cleanup_access_log",
			"close scheduler log":   "cli.startup.cleanup_scheduler_log",
			"close audit log":       "cli.startup.cleanup_audit_log",
			"shut down HTTP server": "cli.startup.cleanup_http_server",
		}[action]
		_, _ = fmt.Fprintln(os.Stderr, cliTF("cli.startup.cleanup_error", map[string]string{"binary_name": binaryName, "action": cliT(key), "error": err.Error()}))
	}
}

// startHTTPServer runs the server under the platform's service host. On
// Windows it reports SCM readiness and maps stop controls to graceful
// shutdown; elsewhere it runs the HTTP server directly. Tests override this
// variable to skip the blocking call and exercise startup above it.
var startHTTPServer = func(srv *server.Server) error {
	return runPlatformService(srv)
}

var createServiceAccount = svcmgr.CreateServiceAccount
var setRuntimeOwnership = svcmgr.SetRuntimeOwnership
var dropPrivileges = svcmgr.DropPrivileges
var bindPrivilegedPorts = bindRootPorts
var downloadGeoIP = geoip.Download
var ipv4FallbackWarning sync.Once

type rootMaintenanceHooks struct {
	createAccount  func(svcmgr.Params) (int, error)
	ensureDir      func(string) error
	ensurePIDFile  func(string) error
	setOwnership   func(svcmgr.Params, int) error
	dropPrivileges func(int) error
	isRoot         func() bool
}

func prepareRootMaintenanceRuntime(p paths.Paths) error {
	return prepareRootMaintenanceRuntimeWithHooks(p, runtime.GOOS != "windows" && paths.IsPrivileged(), rootMaintenanceHooks{
		createAccount: createServiceAccount, ensureDir: paths.EnsureDir,
		ensurePIDFile: paths.EnsurePIDFile, setOwnership: setRuntimeOwnership,
		dropPrivileges: dropPrivileges, isRoot: func() bool { return os.Getuid() == 0 },
	})
}

func prepareRootMaintenanceRuntimeWithHooks(p paths.Paths, privileged bool, hooks rootMaintenanceHooks) error {
	if !privileged {
		return nil
	}
	uid, err := hooks.createAccount(serviceParams(p))
	if err != nil {
		return fmt.Errorf("create service identity: %w", err)
	}
	directories := []string{
		p.Config, filepath.Join(p.Config, "ssl"), filepath.Join(p.Config, "tor"),
		p.Data, filepath.Join(p.Data, "db"), filepath.Join(p.Data, "security"),
		filepath.Join(p.Data, "tor"), filepath.Join(p.Data, "tor", "site"),
		p.Cache, p.Logs, p.Backup, p.DB,
	}
	for _, directory := range directories {
		if err := hooks.ensureDir(directory); err != nil {
			return err
		}
	}
	if p.PIDFile != "" {
		if err := hooks.ensurePIDFile(p.PIDFile); err != nil {
			return err
		}
	}
	params := serviceParams(p)
	if err := hooks.setOwnership(params, uid); err != nil {
		return err
	}
	if err := hooks.dropPrivileges(uid); err != nil {
		return err
	}
	isRoot := hooks.isRoot
	if isRoot == nil {
		isRoot = func() bool { return os.Getuid() == 0 }
	}
	if isRoot() {
		return fmt.Errorf("service: privilege drop to uid %d did not take effect", uid)
	}
	return nil
}

func updateCommandUsesServiceIdentity(command string) bool {
	return command == "check" || command == "branch"
}

func prepareAuditLogPermissions(logDir, filename string, serviceUID, readerGID int) error {
	dirMode := os.FileMode(0o755)
	fileMode := os.FileMode(0o600)
	if readerGID >= 0 {
		dirMode = 0o2750
		fileMode = 0o640
	}
	if err := os.Chown(logDir, serviceUID, serviceUID); err != nil {
		return fmt.Errorf("set audit log directory owner: %w", err)
	}
	if readerGID >= 0 {
		if err := os.Chown(logDir, serviceUID, readerGID); err != nil {
			return fmt.Errorf("set audit log directory group: %w", err)
		}
	}
	if err := os.Chmod(logDir, dirMode); err != nil {
		return fmt.Errorf("set audit log directory mode: %w", err)
	}
	path := filepath.Join(logDir, filename)
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("refusing non-regular audit log %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect audit log: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, fileMode)
	if err != nil {
		return fmt.Errorf("create audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	if err := os.Chown(path, serviceUID, serviceUID); err != nil {
		return fmt.Errorf("set audit log owner: %w", err)
	}
	if readerGID >= 0 {
		if err := os.Chown(path, serviceUID, readerGID); err != nil {
			return fmt.Errorf("set audit log group: %w", err)
		}
	}
	if err := os.Chmod(path, fileMode); err != nil {
		return fmt.Errorf("set audit log mode: %w", err)
	}
	return nil
}

func run(args []string) int {
	binaryName := filepath.Base(os.Args[0])

	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	showHelp := fs.Bool("help", false, "Show help")
	showVersion := fs.Bool("version", false, "Show version")
	modeFlag := fs.String("mode", "", "Application mode: production|development|debug|prod|dev|devel")
	debugFlag := fs.Bool("debug", false, "Enable debug diagnostics")
	configDir := fs.String("config", "", "Config directory override")
	dataDir := fs.String("data", "", "Data directory override")
	cacheDir := fs.String("cache", "", "Cache directory override")
	logDir := fs.String("log", "", "Log directory override")
	backupDir := fs.String("backup", "", "Backup directory override")
	pidFile := fs.String("pid", "", "PID file path override")
	address := fs.String("address", "", "Listen address override")
	port := fs.String("port", "", "Listen port override")
	baseURL := fs.String("baseurl", "", "URL path prefix override")
	daemonFlag := fs.Bool("daemon", false, "Run as background daemon")
	colorFlag := fs.String("color", "auto", "Color output: auto, on, off, or a truthy/falsey value")
	langFlag := fs.String("lang", "", "Output language (default: auto, from LANG env)")
	statusFlag := fs.Bool("status", false, "Show server status and health")
	shellFlag := fs.String("shell", "", "Shell integration: completions, init, help")
	serviceFlag := fs.String("service", "", "Service management: start, restart, stop, reload, --install, --uninstall, --disable, --help")
	maintenanceFlag := fs.String("maintenance", "", "Maintenance operations: backup, restore, update, mode, setup, pgp, security, secret, token, data, compliance, scheduler, email, tor, --help")
	updateFlag := fs.String("update", "", "Check/perform updates: check, yes, branch, --help")
	// AI.md PART 21 "Backup Contents": SSL certificates and the data
	// directory are opt-in additions to every backup.
	includeSSL := fs.Bool("include-ssl", false, "Include SSL certificates in --maintenance backup")
	includeData := fs.Bool("include-data", false, "Include the data directory in --maintenance backup")
	fs.BoolVar(showHelp, "h", false, "Show help")
	fs.BoolVar(showVersion, "v", false, "Show version")

	// --update's entire subcommand is optional per AI.md PART 8
	// ("--update [check|yes|branch ...|--help]"), but flag.FlagSet
	// requires a value for every non-boolean flag; a bare trailing
	// "--update" has nothing left to consume. Default it to "yes", the
	// documented default subcommand (AI.md PART 22 "Commands"), so the
	// flag package's normal parsing handles the rest.
	args = injectDefaultUpdateValue(args)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *modeFlag != "" && !validAppMode(*modeFlag) {
		fmt.Fprintf(os.Stderr, "%s: invalid --mode value (use production, development, debug, prod, dev, or devel)\n", binaryName)
		return 2
	}

	// AI.md PART 30 "CLI/Agent/Server Output Translation": resolve the
	// output language before anything is printed. The config file is not
	// readable yet at this point, so only --lang and the LANG/LC_ALL
	// environment participate here; setCLILanguage runs again once the
	// config file has been loaded so server.i18n.default_language can
	// take effect for the long-running server.
	setCLILanguage(*langFlag, "")

	if *showHelp {
		if err := printHelp(binaryName); err != nil {
			return reportOutputWriteFailure(err)
		}
		return 0
	}
	if *showVersion {
		if err := printVersion(binaryName); err != nil {
			return reportOutputWriteFailure(err)
		}
		return 0
	}

	// Immediate-exit subcommands (AI.md PART 8 "Server Startup Sequence"
	// PHASE 1-4) bypass server initialization and never start the listener.
	// PHASE 1 flags (--help, --version, --status, --shell) are handled
	// before the PHASE 2-4 --service/--maintenance/--update subcommands.
	if flagWasSet(fs, "shell") {
		return runShell(binaryName, *shellFlag, firstArg(fs.Args()))
	}

	forceColor, err := color.ParseFlag(*colorFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 2
	}
	// forceColor/EmojiEnabled feed CLI output (see status.go); colored
	// HTML/terminal styling for the eventual HTTP admin surface is PART
	// 16+ territory.
	_ = color.Enabled(forceColor)

	// The shared container probe controls daemon/PID behavior. Only Docker
	// uses /config and /data; Incus/LXC keeps its native OS path layout.
	inContainer := pidfile.IsContainer()
	dockerPaths := paths.IsDocker()
	p := paths.Resolve(dockerPaths)

	// Apply CLI flag / env var overrides (AI.md PART 8 "Environment
	// Variable Fallbacks"), then re-derive the paths that depend on them.
	p.Config = paths.GetConfigDir(*configDir, p.Config)
	p.ConfigFile = filepath.Join(p.Config, "server.yml")
	peekDataDir, peekLogDir, peekCacheDir, peekBackupDir := config.PeekDirectorySettings(p.ConfigFile)
	if peekDataDir != "" {
		p.Data = peekDataDir
	}
	if peekLogDir != "" {
		p.Logs = peekLogDir
	}
	if peekCacheDir != "" {
		p.Cache = peekCacheDir
	}
	p.Data = paths.GetDataDir(*dataDir, p.Data)
	p.Cache = paths.GetCacheDir(*cacheDir, p.Cache)
	p.Logs = paths.GetLogDir(*logDir, p.Logs)
	p.LogFile = filepath.Join(p.Logs, "server.log")
	if *backupDir == "" && os.Getenv("BACKUP_DIR") == "" && peekBackupDir != "" {
		p.Backup = peekBackupDir
	} else {
		p.Backup = paths.GetBackupDir(*backupDir, p.Data)
	}
	p.PIDFile = paths.GetPIDFile(*pidFile, p.PIDFile)
	p.DB = paths.GetDatabaseDir(p.Data, dockerPaths)
	for _, directory := range []struct {
		name  string
		value *string
	}{
		{name: "config", value: &p.Config}, {name: "data", value: &p.Data},
		{name: "cache", value: &p.Cache}, {name: "log", value: &p.Logs},
		{name: "backup", value: &p.Backup}, {name: "database", value: &p.DB},
	} {
		safe, pathErr := paths.SafeDirPath(*directory.value)
		if pathErr != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{
				"binary_name": binaryName, "error": "invalid " + directory.name + " directory: " + pathErr.Error(),
			}))
			return 2
		}
		*directory.value = safe
	}
	p.ConfigFile = filepath.Join(p.Config, "server.yml")
	pidFileEnabled := shouldWritePIDFile(config.PeekServerPIDFile(p.ConfigFile), inContainer, runtime.GOOS)
	setCLILanguageFromServerConfig(*langFlag, p.ConfigFile)

	if *statusFlag {
		return runStatusWithOptions(binaryName, p, *address, *port)
	}

	// PHASE 2-4 subcommands (AI.md PART 8 "Server Startup Sequence"):
	// executed after every PHASE 1 flag, and never start the server.
	if flagWasSet(fs, "service") {
		return runService(binaryName, p, *serviceFlag)
	}
	maintenanceScheduler := flagWasSet(fs, "maintenance") && *maintenanceFlag == "scheduler"
	if flagWasSet(fs, "maintenance") && !maintenanceScheduler {
		if *maintenanceFlag != "" && *maintenanceFlag != "help" && *maintenanceFlag != "--help" && *maintenanceFlag != "-h" {
			maintenanceUpdate := *maintenanceFlag == "update"
			updateCommand := firstArg(fs.Args())
			if !maintenanceUpdate || updateCommandUsesServiceIdentity(updateCommand) {
				if err := prepareRootMaintenanceRuntime(p); err != nil {
					fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
					return 1
				}
			}
		}
		return runMaintenance(binaryName, *maintenanceFlag, maintenanceOptions{
			paths:       p,
			arg:         firstArg(fs.Args()),
			args:        fs.Args(),
			includeSSL:  *includeSSL,
			includeData: *includeData,
		})
	}
	// Read-only update checks and config changes may start as root, but their
	// app-file writes use the service identity. Binary replacement stays elevated.
	if flagWasSet(fs, "update") {
		if updateCommandUsesServiceIdentity(*updateFlag) {
			if err := prepareRootMaintenanceRuntime(p); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		return runUpdate(binaryName, p, *updateFlag, firstArg(fs.Args()))
	}
	// `email [COMMAND]` is a positional subcommand (AI.md PART 17 uses the
	// literal form `{project_name} email test`), so it is dispatched from
	// the leftover args rather than from a flag.
	if a := fs.Args(); len(a) > 0 && a[0] == "email" {
		return runEmail(binaryName, p, firstArg(a[1:]), firstArg(a[2:]))
	}
	// I2P keeps its documented positional operator command.
	if a := fs.Args(); len(a) > 0 && a[0] == "i2p" {
		return runI2P(binaryName, p, a[1:])
	}
	if err := updater.CleanupRolledBackUpdate(p.Data, version.String()); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	recoveredUpdate, recoveryErr := updater.RecoverUnreadyUpdate(p.Data, version.String())
	if recoveryErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": recoveryErr.Error()}))
		return 1
	}
	if recoveredUpdate {
		return 75
	}
	updateAttempt, attemptErr := updater.ConsumeUpdateAttempt(p.Data, version.String())
	if attemptErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": attemptErr.Error()}))
		return 1
	}
	if updateAttempt {
		go func() {
			if err := updater.WaitUpdateReady(p.Data, version.String(), 60*time.Second); err != nil {
				fmt.Fprintln(os.Stderr, binaryName+": update readiness deadline expired")
				os.Exit(75)
			}
		}()
	}
	var stagedUpdateFailure error
	if paths.StartedElevated() {
		stagedPath := filepath.Join(p.Data, "update", "qurvynex.new")
		if _, statErr := os.Lstat(stagedPath); statErr == nil {
			branch := updater.BranchStable
			if cfg, cfgErr := loadUpdateConfig(p); cfgErr == nil && updater.NormalizeBranch(cfg.Server.Update.Branch) != "" {
				branch = updater.NormalizeBranch(cfg.Server.Update.Branch)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			stagedUpdateFailure = updater.ApplyStaged(ctx, p.Data, version.String(), branch, version.Epoch(), cliLang)
			cancel()
			if stagedUpdateFailure == nil {
				return 0
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			stagedUpdateFailure = fmt.Errorf("inspect staged update: %w", statErr)
		}
	}

	serviceUID := os.Getuid()
	if paths.IsPrivileged() {
		serviceUID, err = createServiceAccount(serviceParams(p))
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if legacy := svcmgr.LegacyMacOSAccountName(serviceParams(p).InternalName); legacy != "" {
			fmt.Fprintln(os.Stderr, cliWarning(binaryName, "legacy service account "+legacy+" remains installed; remove it manually after verifying it is no longer needed"))
		}
	}

	// Directory flags create their directories if missing (AI.md PART 8
	// "Directory Flags" / "Directory Validation Rules").
	for _, dir := range []string{p.Config, p.Data, p.Cache, p.Logs, p.Backup, p.DB} {
		if err := paths.EnsureDir(dir); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	if pidFileEnabled {
		if err := paths.EnsurePIDFile(p.PIDFile); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	if paths.IsPrivileged() {
		if err := setRuntimeOwnership(serviceParams(p), serviceUID); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	} else if err := svcmgr.EnforceRuntimeModes(serviceParams(p), false); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := config.EnforcePrivatePaths(p.Config, p.Data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 78
	}
	if err := config.MigrateBrandingAssets(p.Config, p.Data); err != nil {
		fmt.Fprintln(os.Stderr, cliWarning(binaryName, "branding asset migration could not finish: "+err.Error()))
	}
	auditLogMode := os.FileMode(0o600)
	auditReaderGID := -1
	auditLogFilename := "audit.log"
	var dnsKeyImport *config.DNSKeyFileImport
	if paths.IsPrivileged() {
		settingPath, pathErr := config.PeekDNSKeyFilePath(p.Config)
		if pathErr == nil && settingPath != "" {
			imported, importErr := config.ReadDNSKeyFile(p.Config, settingPath)
			if importErr != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "DNSUPDATE_TSIG_FILE " + settingPath + " " + importErr.Error()}))
			} else {
				dnsKeyImport = &imported
				if imported.WarnReadable {
					fmt.Fprintln(os.Stderr, cliWarning(binaryName, "DNSUPDATE_TSIG_FILE "+settingPath+" is readable by group or others"))
				}
			}
		}
		groupName, filename, peekErr := config.PeekAuditLogSettings(p.Config)
		if peekErr != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": peekErr.Error()}))
			return 1
		}
		if config.ValidAuditLogFilename(filename) {
			auditLogFilename = filename
		}
		if groupName != "" {
			group, lookupErr := user.LookupGroup(groupName)
			if lookupErr != nil {
				fmt.Fprintln(os.Stderr, cliWarning(binaryName, "unknown audit log reader group; configured audit log will remain private"))
			} else if gid, parseErr := strconv.Atoi(group.Gid); parseErr != nil {
				fmt.Fprintln(os.Stderr, cliWarning(binaryName, "invalid audit log reader group; configured audit log will remain private"))
			} else {
				auditReaderGID = gid
				auditLogMode = 0o640
			}
		}
	}
	portSetting := *port
	portWasGenerated := false
	var earlyPortWarning string
	earlyAddress, configPort, configDaemonize, peekErr := config.PeekServerStartupSettings(p.ConfigFile)
	if peekErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": peekErr.Error()}))
		return 1
	}
	if earlyAddress != "" && !config.ValidServerAddress(earlyAddress) {
		earlyAddress = ""
	}
	listenAddress := selectListenAddress(*address, os.Getenv("LISTEN"), earlyAddress, defaultListenAddress)
	if !config.ValidServerAddress(listenAddress) {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.invalid_address", map[string]string{"binary_name": binaryName, "address": listenAddress}))
		return 1
	}
	resolvedListenAddress, usedIPv4Fallback, addressErr := netutil.ResolveListenAddress(listenAddress)
	if addressErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.resolve_address", map[string]string{"binary_name": binaryName, "address": listenAddress, "error": addressErr.Error()}))
		return 1
	}
	listenAddress = resolvedListenAddress
	if usedIPv4Fallback {
		warnIPv4Fallback(binaryName)
	}
	if portSetting == "" {
		portSetting = os.Getenv("PORT")
	}
	if portSetting == "" {
		portSetting = configPort
		if portSetting != "" && !validPortSetting(portSetting) {
			earlyPortWarning = cliTF("cli.startup.invalid_config_port", map[string]string{"port": portSetting})
			portSetting = ""
		}
	}
	if portSetting == "" {
		randomPort, portErr := netutil.GetRandomAvailablePort()
		if portErr != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": portErr.Error()}))
			return 1
		}
		portSetting = strconv.Itoa(randomPort)
		portWasGenerated = true
	}
	if !validPortSetting(portSetting) {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.invalid_port", map[string]string{"binary_name": binaryName, "port": portSetting}))
		return 1
	}
	if !paths.IsPrivileged() {
		if err := validateUnprivilegedPortSetting(portSetting); err != nil {
			if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && svcmgr.CanEscalate() {
				if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.prompt.admin_required", map[string]string{"action": "Binding a privileged port"}))); code != 0 {
					return code
				}
				answer, promptErr := promptLine(cliT("cli.prompt.elevate"))
				if promptErr == nil && isAffirmative(answer) {
					if elevateErr := svcmgr.ExecElevated(os.Args[1:]); elevateErr != nil {
						fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": elevateErr.Error()}))
						return 1
					}
					return 0
				}
			}
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	if shouldDaemonizeForManager(detectServiceManager(), false, *daemonFlag, configDaemonize) && !inContainer && !maintenanceScheduler {
		if err := Daemonize(); err != nil {
			var outputErr stdoutWriteError
			if errors.As(err, &outputErr) {
				return reportOutputWriteFailure(errors.Unwrap(outputErr))
			}
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	var privilegedListeners map[string]net.Listener
	if paths.IsPrivileged() && !maintenanceScheduler {
		privilegedListeners, err = bindPrivilegedPorts(listenAddress, portSetting)
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		defer func() {
			for _, listener := range privilegedListeners {
				_ = listener.Close()
			}
		}()
	}

	// PID file: written at process start, removed on clean exit. AI.md
	// PART 8 "Server Startup Sequence" steps 11-12 place the PID check and
	// write BEFORE the configuration load (step 13). A no-op inside
	// containers, per "PID File Handling".
	if pidFileEnabled && !maintenanceScheduler {
		if err := pidfile.WritePIDFile(p.PIDFile); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		defer func() { reportCleanupError(binaryName, "remove PID file", pidfile.RemovePIDFile(p.PIDFile)) }()
	}
	areaMigrationErr := config.MigrateAreaFiles(p.ConfigFile)
	secretMigrationErr := config.MigrateSecretsFiles(p.ConfigFile)
	if migrationErr := errors.Join(secretMigrationErr, areaMigrationErr); migrationErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.migration_warning", map[string]string{"binary_name": binaryName, "error": migrationErr.Error()}))
	}

	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	databaseURL := cfg.Server.Database.ConnectionURL()
	if strings.EqualFold(cfg.Server.Database.Driver, "sqlite") {
		resolved, resolveErr := db.ResolveSQLiteLocation(databaseURL, p.DB)
		if resolveErr != nil {
			fmt.Fprintln(os.Stderr, resolveErr.Error())
		} else {
			databaseURL = resolved
		}
	}
	if cfg.FirstRun() {
		if value := os.Getenv("APPLICATION_NAME"); value != "" {
			cfg.Server.Branding.Title = value
		}
		if value := os.Getenv("APPLICATION_TAGLINE"); value != "" {
			cfg.Server.Branding.Tagline = value
		}
		for _, warning := range config.ApplySMTPEnv(cfg) {
			fmt.Fprintln(os.Stderr, cliConfigWarning(binaryName, warning))
		}
	}
	if cfg.Server.Logs.Audit.Filename != "" {
		if config.ValidAuditLogFilename(cfg.Server.Logs.Audit.Filename) {
			auditLogFilename = cfg.Server.Logs.Audit.Filename
		} else {
			fmt.Fprintln(os.Stderr, cliWarning(binaryName, "invalid server.logs.audit.filename; using audit.log"))
			auditLogFilename = "audit.log"
		}
	}
	if err := config.MigrateLegacyDNSCredentials(p.ConfigFile, cfg); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	}
	if dnsKeyImport == nil && !paths.IsPrivileged() {
		if settingPath := cfg.Server.TLS.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_FILE"]; settingPath != "" {
			if imported, importErr := config.ReadDNSKeyFile(p.Config, settingPath); importErr != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "DNSUPDATE_TSIG_FILE " + settingPath + " " + importErr.Error()}))
			} else {
				dnsKeyImport = &imported
				if imported.WarnReadable {
					fmt.Fprintln(os.Stderr, cliWarning(binaryName, "DNSUPDATE_TSIG_FILE "+settingPath+" is readable by group or others"))
				}
			}
		}
	}
	var dnsImportedKeys []string
	if dnsKeyImport != nil {
		dnsImportedKeys = config.ApplyDNSKeyFileImport(cfg, *dnsKeyImport)
	}
	if !cfg.Server.I2P.EnabledExplicit {
		cfg.Server.I2P.Enabled = inContainer
	}
	for _, warning := range config.ApplyConnectionEnvironment(cfg) {
		fmt.Fprintln(os.Stderr, cliConnectionEnvironmentWarning(binaryName, warning))
	}
	for _, warning := range config.ApplyI2PEnv(cfg) {
		fmt.Fprintln(os.Stderr, cliI2PEnvironmentWarning(binaryName, warning))
	}
	securityDataDir := filepath.Join(p.Data, "security")
	if earlyPortWarning != "" {
		cfg.Server.Port = portSetting
	}
	// Invalid config values never fail startup — they are replaced with
	// their framework default and warned about. See AI.md PART 12 "Config
	// Validation Rule".
	for _, warning := range config.Validate(cfg) {
		if location, ok := config.WarningLocation(cfg, warning); ok {
			fmt.Fprintln(os.Stderr, cliConfigWarning(binaryName, warning, location))
		} else {
			fmt.Fprintln(os.Stderr, cliConfigWarning(binaryName, warning))
		}
	}
	color.SetEmojiOverride(cfg.Output.Emoji)
	if colorPreference, colorPreferenceErr := color.ParseFlag(cfg.Output.Color); colorPreferenceErr == nil {
		color.SetColorOverride(colorPreference)
	}
	if !config.DatabaseConnectionURLValid(cfg) {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.database_connection_failed", map[string]string{"binary_name": binaryName}))
		return 1
	}
	if earlyPortWarning != "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.random_port_warning", map[string]string{"binary_name": binaryName, "warning": earlyPortWarning, "port": portSetting}))
	}
	if portWasGenerated {
		cfg.Server.Port = portSetting
	}
	effectiveMode := cfg.Server.Mode
	if envMode := os.Getenv("MODE"); envMode != "" {
		if validAppMode(envMode) {
			effectiveMode = envMode
		} else {
			fmt.Fprintln(os.Stderr, cliWarning(binaryName, "invalid MODE value; using the configured mode"))
		}
	}
	if *modeFlag != "" {
		effectiveMode = *modeFlag
	}
	mode.SetAppMode(effectiveMode)
	if debugEnv, set := os.LookupEnv("DEBUG"); set && debugEnv != "" {
		mode.SetDebugEnabled(config.IsTruthy(debugEnv))
	}
	if flagWasSet(fs, "debug") {
		mode.SetDebugEnabled(*debugFlag)
	}

	// The config file's default language now participates in AI.md PART
	// 30's priority chain; an explicit --lang still wins over it.
	setCLILanguage(*langFlag, cfg.Server.I18N.DefaultLanguage)

	generated, err := config.EnsureToken(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if cfg.ServerTokenInvalid() {
		fmt.Fprintln(os.Stderr, "ERROR: invalid server.token; operator authentication is unavailable")
	}
	keyVersionWasMissing := cfg.Server.Security.EncryptionKey != "" && cfg.Server.Security.EncryptionKeyVersion == 0
	// server.security.encryption_key is the canonical at-rest AES-256-GCM
	// key (AI.md PART 11 "Cryptographic Keys"). It is stored in secrets.yml
	// and generated on first run alongside the operator token.
	keyGenerated, err := config.EnsureEncryptionKey(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	metricsTokenWasEmpty := map[string]bool{
		"server.metrics.auth.tokens.prometheus": !config.ValidMetricsToken(cfg.Server.Metrics.Auth.Tokens.Prometheus),
		"server.metrics.auth.tokens.grafana":    !config.ValidMetricsToken(cfg.Server.Metrics.Auth.Tokens.Grafana),
	}
	metricsTokensGenerated, err := config.EnsureMetricsTokens(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	webhookSecretsGenerated, err := config.EnsureWebhookSecrets(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	dnsCredentialsChanged, err := config.SealDNSCredentials(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if *port != "" {
		cfg.Server.Port = *port
		cfg.SkipPersist("server.port")
	} else if v := os.Getenv("PORT"); v != "" {
		cfg.Server.Port = v
		cfg.SkipPersist("server.port")
	}
	if *baseURL != "" {
		cfg.Server.BaseURL = *baseURL
		cfg.SkipPersist("server.baseurl")
	}
	cfg.Server.Listen = listenAddress
	if *address != "" || os.Getenv("LISTEN") != "" {
		cfg.SkipPersist("server.address")
	}

	if paths.IsPrivileged() {
		if err := setRuntimeOwnership(serviceParams(p), serviceUID); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if err := prepareAuditLogPermissions(p.Logs, auditLogFilename, serviceUID, auditReaderGID); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if err := dropPrivileges(serviceUID); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	if !paths.IsPrivileged() && cfg.Server.Logs.Audit.Group != "" {
		fmt.Fprintln(os.Stderr, cliWarning(binaryName, "audit log reader groups are ignored outside system mode"))
	}
	if !cfg.SecretsUnreadable() && (cfg.FirstRun() || generated || keyGenerated || keyVersionWasMissing || metricsTokensGenerated || len(webhookSecretsGenerated) > 0 || portWasGenerated || dnsCredentialsChanged || len(dnsImportedKeys) > 0 || config.HasSeededConnection(cfg)) {
		if err := config.Save(p.ConfigFile, cfg); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}

	geoIPDir := filepath.Join(p.Data, "security", "geoip")

	// Metrics (AI.md PART 20): built before db.Open so the database-driver
	// instrumentation wraps every query from the very first connection.
	var appMetrics *metrics.Metrics
	if cfg.Server.Metrics.Enabled {
		appMetrics = metrics.New(cfg.Server.Metrics)
		appMetrics.InitAppInfo(version.Version, version.CommitID, version.BuildDate)
		appMetrics.StartUptimeUpdater(context.Background())
	}

	var sqlDB *db.Store
	tokenKey, err := config.DecodeEncryptionKey(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.encryption_key_invalid", map[string]string{"binary_name": binaryName}))
		return 1
	}
	recoveryInterval, _ := config.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval, 30*time.Second)
	maxRecoveryAttempts := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	if cfg.Server.Database.IsRemote() {
		cacheCfg := cfg.Server.Database.Cache
		if cacheCfg.Path == "" {
			cacheCfg.Path = filepath.Join(p.Data, "db", "cache.db")
		}
		cacheCfg.Path = strings.ReplaceAll(cacheCfg.Path, "${DATA_DIR}", p.Data)
		if !filepath.IsAbs(cacheCfg.Path) {
			cacheCfg.Path = filepath.Join(p.Data, cacheCfg.Path)
		}
		if mkdirErr := os.MkdirAll(filepath.Dir(cacheCfg.Path), 0o700); mkdirErr != nil {
			err = mkdirErr
		} else {
			interval, _ := config.ParseDuration(cacheCfg.SyncInterval, 30*time.Second)
			maxAge, _ := config.ParseDuration(cacheCfg.MaxAge, time.Hour)
			sqlDB, err = db.OpenWithCacheRecoveryKey(databaseURL, db.DefaultPool(), appMetrics, cacheCfg.Path, interval, maxAge, recoveryInterval, maxRecoveryAttempts, tokenKey, cfg.Server.Database.Token)
		}
	} else {
		sqlDB, err = db.Open(databaseURL, db.DefaultPool(), appMetrics, cfg.Server.Database.Token)
	}
	if err != nil {
		sqlDB, err = db.OpenInMaintenanceWithPolicy(
			databaseURL, db.DefaultPool(), appMetrics,
			filepath.Join(p.Cache, "db-maintenance.db"), recoveryInterval, maxRecoveryAttempts, cfg.Server.Database.Token,
		)
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.startup.database_store_failed", map[string]string{"binary_name": binaryName}))
			return 1
		}
	}
	defer func() {
		if !signal.ShutdownComplete() {
			_ = sqlDB.Close()
		}
	}()
	offlineDatabase := sqlDB.Offline()
	ctx := context.Background()
	if !offlineDatabase && !db.SchemaMigrationDegraded() {
		if err := initializeRemoteDatabase(ctx, sqlDB, &tokenKey, cfg, p.ConfigFile, p.Logs, binaryName); err != nil {
			_ = sqlDB.Close()
			sqlDB, err = db.OpenInMaintenanceWithPolicy(
				databaseURL, db.DefaultPool(), appMetrics,
				filepath.Join(p.Cache, "db-maintenance.db"), recoveryInterval, maxRecoveryAttempts, cfg.Server.Database.Token,
			)
			if err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.startup.database_store_failed", map[string]string{"binary_name": binaryName}))
				return 1
			}
			offlineDatabase = true
		}
	}
	if offlineDatabase {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.maintenance_mode", map[string]string{"binary_name": binaryName}))
	}

	stopMetrics := func() {}
	var metricsCtx context.Context
	var cancelMetrics context.CancelFunc
	if appMetrics != nil {
		metricsCtx, cancelMetrics = context.WithCancel(context.Background())
		stopMetrics = cancelMetrics
		appMetrics.StartCollector(metricsCtx, p.Data, sqlDB.Read(metricsCtx), cfg.Server.Metrics.IncludeSystem, cfg.Server.Metrics.IncludeRuntime)
	}

	accessLog, err := applog.Open(filepath.Join(p.Logs, "access.log"), applog.LevelInfo)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if !signal.ShutdownComplete() {
			reportCleanupError(binaryName, "close access log", accessLog.Close())
		}
	}()
	sqlDB.SetBusyObserver(func(wait time.Duration, caller string) {
		if wait <= time.Second {
			return
		}
		_ = accessLog.WriteLine(applog.LevelWarn, fmt.Sprintf("db.busy wait_ms=%d caller=%s", wait.Milliseconds(), caller))
	})
	accessPolicy, _ := cfg.Server.Logs.EffectiveLogKind("access")
	if err := accessLog.SetRotationPolicy(accessPolicy.Rotate, accessPolicy.Keep, accessPolicy.Compress); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	schedulerLog, err := applog.Open(filepath.Join(p.Logs, "server.log"), logLevelFromConfig(cfg.Server.Logs.Level))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if !signal.ShutdownComplete() {
			reportCleanupError(binaryName, "close scheduler log", schedulerLog.Close())
		}
	}()
	serverPolicy, _ := cfg.Server.Logs.EffectiveLogKind("server")
	if err := schedulerLog.SetRotationPolicy(serverPolicy.Rotate, serverPolicy.Keep, serverPolicy.Compress); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	errorLog, err := applog.Open(filepath.Join(p.Logs, "error.log"), applog.LevelWarn)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if !signal.ShutdownComplete() {
			reportCleanupError(binaryName, "close error log", errorLog.Close())
		}
	}()
	errorPolicy, _ := cfg.Server.Logs.EffectiveLogKind("error")
	if err := errorLog.SetRotationPolicy(errorPolicy.Rotate, errorPolicy.Keep, errorPolicy.Compress); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	securityLog, err := applog.Open(filepath.Join(p.Logs, "security.log"), applog.LevelInfo)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if !signal.ShutdownComplete() {
			reportCleanupError(binaryName, "close security log", securityLog.Close())
		}
	}()
	securityPolicy, _ := cfg.Server.Logs.EffectiveLogKind("security")
	if err := securityLog.SetRotationPolicy(securityPolicy.Rotate, securityPolicy.Keep, securityPolicy.Compress); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	remoteLogs, remoteLogErr := remotelog.New(cfg.Server.Logs.Remote, p.Config, paths.InternalName, remotelog.ConfiguredSecrets(cfg), func(sink string) {
		if appMetrics != nil {
			appMetrics.RemoteLogDroppedEvents.WithLabelValues(sink).Inc()
		}
	}, func(message string) {
		_ = schedulerLog.WriteLocalLine(applog.LevelWarn, "remote log: "+message+"\n")
	})
	if remoteLogErr != nil {
		_ = schedulerLog.WriteLocalLine(applog.LevelWarn, "remote log configuration is invalid; one or more configured sinks are disabled\n")
	}
	remoteLogs.Attach(accessLog, "access")
	remoteLogs.Attach(schedulerLog, "server")
	remoteLogs.Attach(errorLog, "error")
	remoteLogs.Attach(securityLog, "security")

	var appCache cache.Cache = cache.NewMemory()
	var closeCache func()
	cacheFallback := false
	cacheType := strings.ToLower(strings.TrimSpace(cfg.Server.Cache.Type))
	switch cacheType {
	case "redis", "valkey":
		cacheTimeout, parseErr := time.ParseDuration(cfg.Server.Cache.Timeout)
		if parseErr != nil || cacheTimeout <= 0 {
			cacheTimeout = 5 * time.Second
		}
		cacheCtx, cancelCache := context.WithTimeout(context.Background(), cacheTimeout)
		redisCache, cacheErr := cache.NewRedis(cacheCtx, cache.RedisOptions{
			URL: cfg.Server.Cache.URL, Host: cfg.Server.Cache.Host, Port: cfg.Server.Cache.Port,
			Username: cfg.Server.Cache.Username, Password: cfg.Server.Cache.Password, DB: cfg.Server.Cache.DB,
			TLS: cfg.Server.Cache.TLS, TLSSkipVerify: cfg.Server.Cache.TLSSkipVerify,
			TLSCA: cfg.Server.Cache.TLSCA, TLSCert: cfg.Server.Cache.TLSCert, TLSKey: cfg.Server.Cache.TLSKey,
			PoolSize: cfg.Server.Cache.PoolSize, MinIdle: cfg.Server.Cache.MinIdle,
			Timeout: cacheTimeout, Prefix: cfg.Server.Cache.Prefix, ConfigDir: p.Config,
		})
		cancelCache()
		if cacheErr != nil {
			cacheFallback = true
			_ = accessLog.WriteLine(applog.LevelWarn, "cache: external cache unavailable; using in-memory cache\n")
		} else {
			appCache = redisCache
			closeCache = func() { _ = redisCache.Close() }
		}
	case "none":
		appCache = nil
	}
	cacheHealth := func(parent context.Context) string {
		if appCache == nil {
			return "ok"
		}
		ctx, cancel := context.WithTimeout(parent, time.Second)
		defer cancel()
		if redisCache, ok := appCache.(*cache.Redis); ok && redisCache.Check(ctx) != nil {
			return "error"
		}
		const probeKey = "healthz:probe"
		probeValue := fmt.Sprintf("%d", time.Now().UnixNano())
		appCache.Set(ctx, probeKey, probeValue, 10*time.Second)
		defer appCache.Delete(ctx, probeKey)
		value, found := appCache.Get(ctx, probeKey)
		if !found || value != probeValue {
			return "error"
		}
		return "ok"
	}
	_, redisCacheMetrics := appCache.(*cache.Redis)
	if appMetrics != nil && redisCacheMetrics {
		if metricsCtx == nil {
			var cancelCacheMetrics context.CancelFunc
			metricsCtx, cancelCacheMetrics = context.WithCancel(context.Background())
			previousStopMetrics := stopMetrics
			stopMetrics = func() { cancelCacheMetrics(); previousStopMetrics() }
		}
		appMetrics.StartCacheCollector(metricsCtx, appCache, "rate_limit")
	}

	// Audit log (AI.md PART 11 "Audit Log Format"), consumed by the PART 21
	// backup events.
	auditLog, err := applog.NewAuditLoggerWithMode(filepath.Join(p.Logs, auditLogFilename), auditLogMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if !signal.ShutdownComplete() {
			reportCleanupError(binaryName, "close audit log", auditLog.Close())
		}
	}()
	auditPolicy, _ := cfg.Server.Logs.EffectiveLogKind("audit")
	if err := auditLog.SetRotationPolicy(auditPolicy.Rotate, auditPolicy.Keep, auditPolicy.Compress); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	auditLog.SetMirror(func(entry applog.Entry) error {
		if entry.Category == "security" {
			_ = securityLog.WriteLine(applog.LevelWarn, applog.FormatSecurityEntry(cfg.Server.Logs.Security.Format, entry))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		mirror := db.AuditMirrorEntry{
			AuditID: entry.ID, Timestamp: entry.Time.Unix(), Level: string(entry.Severity),
			Category: entry.Category, Action: entry.Event, ActorIP: entry.Actor.IP,
			Details: entry.Details, Success: entry.Result == applog.ResultSuccess,
		}
		if entry.Target != nil {
			mirror.TargetType, mirror.TargetID = entry.Target.Type, entry.Target.ID
		}
		return db.InsertAuditMirror(ctx, sqlDB, mirror)
	})
	remoteLogs.AttachAudit(auditLog)
	if len(dnsImportedKeys) > 0 {
		_ = auditLog.Write(applog.Entry{Event: "config.updated", Category: "config", Severity: applog.SeverityInfo, Actor: applog.Actor{Type: "system"}, Source: "config_file", Details: map[string]any{"changed_keys": dnsImportedKeys}, Result: applog.ResultSuccess})
	}
	for key, wasGenerated := range map[string]bool{
		"server.token":                          generated,
		"server.security.encryption_key":        keyGenerated,
		"server.metrics.auth.tokens.prometheus": metricsTokensGenerated && metricsTokenWasEmpty["server.metrics.auth.tokens.prometheus"],
		"server.metrics.auth.tokens.grafana":    metricsTokensGenerated && metricsTokenWasEmpty["server.metrics.auth.tokens.grafana"],
	} {
		if wasGenerated {
			_ = auditLog.Write(applog.Entry{Event: "config.secret_generated", Category: "config", Severity: applog.SeverityInfo, Details: map[string]any{"key": key}, Result: applog.ResultSuccess})
		}
	}
	for _, key := range webhookSecretsGenerated {
		_ = auditLog.Write(applog.Entry{Event: "config.secret_generated", Category: "config", Severity: applog.SeverityInfo, Details: map[string]any{"key": key}, Result: applog.ResultSuccess})
	}
	if config.LegacyWebhookSecretMigrated() {
		_ = auditLog.Write(applog.Entry{Event: "config.secret_migrated", Category: "config", Severity: applog.SeverityInfo, Details: map[string]any{"key": "server.security.webhook_secret"}, Result: applog.ResultSuccess})
	}

	// installation_secret (AI.md PART 11 "Cryptographic Keys") backs the
	// rotating {security_id} published in security.txt. A failure here is
	// not fatal: the server still serves, security.txt simply omits the
	// contact-form line rather than publishing a forgeable id.
	installSecret := ""
	previousInstallSecret := ""
	secretKeys := security.NewSecretKeyring(nil, nil, nil, nil)
	if !offlineDatabase && !db.SchemaMigrationDegraded() {
		installSecret, _, _, err = db.EnsureCoreSecrets(context.Background(), sqlDB)
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.startup.core_secret_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if err := maintainProjectSecrets(context.Background(), sqlDB, auditLog, secretKeys, time.Now().UTC()); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.startup.secret_maintenance_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if installSecret != "" {
			if err := syncDNSCredentialState(sqlDB, cfg, installSecret); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		previousInstallSecret, _ = db.GetGraceSecret(context.Background(), sqlDB, db.SecretInstallation)
	}
	if !offlineDatabase && !db.SchemaMigrationDegraded() && previousInstallSecret != "" {
		store := pgp.NewStore(p.Config)
		if store.HasKeypair() {
			if _, err := store.ReadPrivateKey(installSecret); err != nil {
				private, previousErr := store.ReadPrivateKey(previousInstallSecret)
				if previousErr != nil {
					_ = auditLog.Write(applog.Entry{Event: "security.decrypt_failed", Category: "security", Severity: applog.SeverityError, Details: map[string]any{"table": "pgp_keys", "row_id": "project"}, Result: applog.ResultFailure})
					fmt.Fprintln(os.Stderr, cliTF("cli.startup.pgp_decrypt_failed", map[string]string{"binary_name": binaryName}))
					return 1
				}
				if err := store.Write(private, installSecret); err != nil {
					fmt.Fprintln(os.Stderr, cliTF("cli.startup.pgp_recovery_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
					return 1
				}
			}
		}
	}
	sqlDB.SetRecoveryHook(func(recoveryCtx context.Context) error {
		if err := initializeRemoteDatabase(recoveryCtx, sqlDB, &tokenKey, cfg, p.ConfigFile, p.Logs, binaryName); err != nil {
			return err
		}
		install, _, _, err := db.EnsureCoreSecrets(recoveryCtx, sqlDB)
		if err != nil {
			return err
		}
		if err := maintainProjectSecrets(recoveryCtx, sqlDB, auditLog, secretKeys, time.Now().UTC()); err != nil {
			return err
		}
		keys, err := loadProjectSecretKeys(recoveryCtx, sqlDB)
		if err != nil {
			return err
		}
		cookie, previousCookie := keys.CookieKeys()
		csrf, previousCSRF := keys.CSRFKeys()
		secretKeys.Replace(cookie, previousCookie, csrf, previousCSRF)
		if previousInstall, err := db.GetGraceSecret(recoveryCtx, sqlDB, db.SecretInstallation); err == nil && previousInstall != "" {
			store := pgp.NewStore(p.Config)
			if store.HasKeypair() {
				if _, err := store.ReadPrivateKey(install); err != nil {
					private, previousErr := store.ReadPrivateKey(previousInstall)
					if previousErr != nil {
						_ = auditLog.Write(applog.Entry{Event: "security.decrypt_failed", Category: "security", Severity: applog.SeverityError, Details: map[string]any{"table": "pgp_keys", "row_id": "project"}, Result: applog.ResultFailure})
						return errors.New("previous installation key could not decrypt the PGP private key")
					}
					if err := store.Write(private, install); err != nil {
						return fmt.Errorf("PGP key rotation recovery failed: %w", err)
					}
				}
			}
		} else if err != nil && !errors.Is(err, db.ErrNotFound) {
			return err
		}
		return syncDNSCredentialState(sqlDB, cfg, install)
	})

	var healthRefreshMu sync.RWMutex
	var healthRefreshFn func(context.Context) error
	var datasetHealthRefreshFn func(context.Context) error
	refreshHealth := func(ctx context.Context) error {
		healthRefreshMu.RLock()
		refresh := healthRefreshFn
		healthRefreshMu.RUnlock()
		if refresh == nil {
			return nil
		}
		return refresh(ctx)
	}
	refreshDatasetHealth := func(ctx context.Context) error {
		healthRefreshMu.RLock()
		refresh := datasetHealthRefreshFn
		healthRefreshMu.RUnlock()
		if refresh == nil {
			return nil
		}
		return refresh(ctx)
	}

	// GeoIP is always active and uses all required databases under the
	// fixed data directory; a missing database fails open until downloaded.
	geoDBs := config.GeoIPDatabases{ASN: true, Country: true, City: true}
	geoManager := geoip.Open(geoIPDir, true, geoDBs)
	{
		geoDownloadCtx, cancelGeoDownload := context.WithCancel(context.Background())
		geoDownloadDone := make(chan struct{})
		defer func() {
			cancelGeoDownload()
			<-geoDownloadDone
		}()
		go func() {
			defer close(geoDownloadDone)
			ctx, cancel := context.WithTimeout(geoDownloadCtx, 5*time.Minute)
			defer cancel()
			updateErr := downloadGeoIP(ctx, geoIPDir, geoDBs)
			geoManager.Reload()
			cache.WarmSecuritySummaries(ctx, appCache, nil, geoManager)
			refreshErr := refreshDatasetHealth(context.Background())
			if updateErr != nil || refreshErr != nil {
				err := errors.Join(updateErr, refreshErr)
				_ = accessLog.WriteLine(applog.LevelError, "geoip: initial download or health refresh failed: "+err.Error())
			}
		}()
	}
	blocklistManager, err := blocklist.Open(filepath.Join(p.Data, "security", "blocklists"), cfg.Server.Security.Blocklists, cfg.Server.TrustedProxies.Additional...)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	warmSecurityCache := func(ctx context.Context) {
		cache.WarmSecuritySummaries(ctx, appCache, blocklistManager, geoManager)
	}
	warmSecurityCache(context.Background())
	datasetHealth := health.NewRegistry()
	geoManager.RegisterHealth(datasetHealth)
	blocklistManager.RegisterHealth(datasetHealth)
	cve.RegisterHealth(datasetHealth, securityDataDir, cfg.Data.Trivy.Enabled)
	blocklistCtx, cancelBlocklistUpdate := context.WithCancel(context.Background())
	blocklistDone := make(chan struct{})
	defer func() { cancelBlocklistUpdate(); <-blocklistDone }()
	go func() {
		defer close(blocklistDone)
		ctx, cancel := context.WithTimeout(blocklistCtx, 5*time.Minute)
		defer cancel()
		updateErr := blocklistManager.Update(ctx)
		cache.WarmSecuritySummaries(ctx, appCache, blocklistManager, nil)
		refreshErr := refreshDatasetHealth(context.Background())
		if updateErr != nil || refreshErr != nil {
			err := errors.Join(updateErr, refreshErr)
			_ = accessLog.WriteLine(applog.LevelWarn, "blocklist: initial update or health refresh incomplete: "+err.Error()+"\n")
		}
	}()

	fqdnHost := fqdn.GetDisplayHost(internalName, mode.IsAppModeDev())

	// Email notifications (AI.md PART 17). Built before the scheduler and
	// the HTTP server because both raise events through it.
	notifier := newNotifier(cfg, p, fqdnHost)
	if code := startupNotifications(binaryName, notifier, cfg, p, fqdnHost, accessLog); code != 0 {
		return code
	}
	rollbackNotice, noticeErr := updater.ConsumeRollbackNotice(p.Data)
	if noticeErr != nil {
		_ = accessLog.WriteLine(applog.LevelError, "update: could not read rollback notice: "+noticeErr.Error()+"\n")
	} else if rollbackNotice.AttemptedVersion != "" {
		if !rollbackNotice.Audited {
			details := map[string]any{"previous_version": rollbackNotice.PreviousVersion, "attempted_version": rollbackNotice.AttemptedVersion, "failure_stage": rollbackNotice.FailureStage, "reason": rollbackNotice.Reason}
			_ = auditLog.Write(applog.Entry{Event: "update.rollback_started", Category: "update", Severity: applog.SeverityError, Details: details, Result: applog.ResultFailure})
			_ = auditLog.Write(applog.Entry{Event: "update.rolled_back", Category: "update", Severity: applog.SeverityWarn, Details: details, Result: applog.ResultSuccess})
		}
		errText := fmt.Sprintf("previous version %s: %s", rollbackNotice.PreviousVersion, rollbackNotice.Reason)
		stage := "replace"
		if strings.EqualFold(rollbackNotice.FailureStage, "checksum") {
			stage = "checksum"
		}
		if err := notifier.Send(notify.EventUpdateFailed, map[string]string{"version": rollbackNotice.AttemptedVersion, "stage": stage, "reason": errText}); err == nil || errors.Is(err, notify.ErrDisabled) || errors.Is(err, notify.ErrUnresolvedOrigin) {
			_ = updater.RemoveRollbackNotice(p.Data, rollbackNotice.AttemptedVersion)
		}
		if err := updater.MarkFailedUpdate(updater.StatePath(p.Data), rollbackNotice.AttemptedVersion); err != nil {
			_ = accessLog.WriteLine(applog.LevelError, "update: could not persist failed release state: "+err.Error()+"\n")
		}
	}
	if stagedUpdateFailure != nil {
		state := updater.LoadState(updater.StatePath(p.Data))
		if err := updater.MarkFailedUpdate(updater.StatePath(p.Data), state.AvailableVersion); err != nil {
			_ = accessLog.WriteLine(applog.LevelError, "update: could not persist failed release state: "+err.Error()+"\n")
		}
		failureStage := "replace"
		if strings.Contains(strings.ToLower(stagedUpdateFailure.Error()), "checksum") {
			failureStage = "checksum"
		}
		failureReason := "The staged update could not be verified or installed."
		_ = auditLog.Write(applog.Entry{Event: "update.failed", Category: "update", Severity: applog.SeverityError, Details: map[string]any{"version": state.AvailableVersion, "stage": failureStage, "reason": failureReason}, Result: applog.ResultFailure})
		_ = accessLog.WriteLine(applog.LevelError, "update: staged update failed; current binary remains active: "+stagedUpdateFailure.Error()+"\n")
		_ = notifier.Send(notify.EventUpdateFailed, map[string]string{"version": state.AvailableVersion, "stage": failureStage, "reason": failureReason})
	}
	var maintenanceMu sync.Mutex
	var maintenanceSince time.Time
	var maintenanceActive bool
	var recoveryEventMu sync.Mutex
	recoveryEventHandled := false
	var degradedState atomic.Bool
	degradedLogStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-degradedLogStop:
				return
			case <-ticker.C:
				if degradedState.Load() {
					status := sqlDB.RecoveryStatus()
					message := databaseDegradedMessage(status.LastError)
					fmt.Fprintln(os.Stderr, message)
					if err := schedulerLog.WriteLocalLine(applog.LevelError, message+"\n"); err != nil {
						fmt.Fprintln(os.Stderr, "could not write database degraded event to server.log:", err)
					}
				}
			}
		}
	}()
	sqlDB.SetMaintenanceHook(func(offline bool, status db.RecoveryStatus) {
		recoveryEventMu.Lock()
		if offline {
			recoveryEventHandled = false
		} else if recoveryEventHandled {
			recoveryEventMu.Unlock()
			return
		} else {
			recoveryEventHandled = true
		}
		recoveryEventMu.Unlock()
		event := "server.maintenance_recovered"
		category := "server"
		severity := applog.SeverityInfo
		result := applog.ResultSuccess
		message := "Server recovered from database maintenance mode"
		if offline {
			degradedState.Store(status.CacheUsable)
			if err := writeDatabaseMaintenanceMarker(p.Cache, status.Since); err != nil {
				_ = accessLog.WriteLine(applog.LevelError, "database maintenance state write failed: "+err.Error())
			}
			maintenanceMu.Lock()
			maintenanceSince = status.Since
			if !status.CacheUsable {
				maintenanceActive = true
			}
			maintenanceMu.Unlock()
			event = "server.maintenance_entered"
			severity = applog.SeverityWarn
			result = applog.ResultFailure
			message = "Database connection failed; server entered maintenance mode"
			if status.CacheUsable {
				event = "database.degraded"
				category = "database"
				severity = applog.SeverityError
				message = databaseDegradedMessage(status.LastError)
				fmt.Fprintln(os.Stderr, message)
				if err := schedulerLog.WriteLocalLine(applog.LevelError, message+"\n"); err != nil {
					fmt.Fprintln(os.Stderr, "could not write database degraded event to server.log:", err)
				}
			}
		}
		if !offline {
			degradedState.Store(false)
			maintenanceMu.Lock()
			wasMaintenanceActive := maintenanceActive
			maintenanceActive = false
			maintenanceMu.Unlock()
			if wasMaintenanceActive {
				event = "server.maintenance_exited"
			} else if status.CacheUsable {
				event = "database.recovered"
				category = "database"
			}
			if err := removeDatabaseMaintenanceMarker(p.Cache); err != nil {
				_ = accessLog.WriteLine(applog.LevelError, "database maintenance state removal failed: "+err.Error())
			}
		}
		details := map[string]any{"reason": "database_connection", "attempts": status.Attempts}
		if !offline && event == "server.maintenance_exited" {
			maintenanceMu.Lock()
			since := maintenanceSince
			maintenanceMu.Unlock()
			details["duration"] = time.Since(since).Round(time.Second).String()
		}
		if status.CacheUsable {
			details["replayed"] = status.Replayed
			details["conflicts"] = status.Conflicts
		}
		_ = auditLog.Write(applog.Entry{Event: event, Category: category, Severity: severity, Details: details, Result: result})
		var notifyEvent string
		var notifyVars map[string]string
		var addressed bool
		since := status.Since
		if !offline {
			maintenanceMu.Lock()
			since = maintenanceSince
			maintenanceMu.Unlock()
		}
		switch {
		case offline && status.CacheUsable:
			notifyEvent = notify.EventDatabaseError
			notifyVars = map[string]string{"since": since.Format(time.RFC3339), "error": message}
		case offline && cfg.Server.Maintenance.Notify.OnEnter:
			notifyEvent = notify.EventMaintenanceEntered
			notifyVars = map[string]string{"reason": "database_connection", "since": since.Format(time.RFC3339)}
			addressed = true
		case !offline && event == "server.maintenance_exited" && cfg.Server.Maintenance.Notify.OnExit:
			notifyEvent = notify.EventMaintenanceRecovered
			notifyVars = map[string]string{"cause": "self_healing", "recovered_at": time.Now().UTC().Format(time.RFC3339), "status": "healthy"}
			addressed = true
		case !offline && status.CacheUsable:
			notifyEvent = notify.EventDatabaseRecovered
			notifyVars = map[string]string{"since": since.Format(time.RFC3339), "duration": time.Since(since).Round(time.Second).String(), "replayed": strconv.FormatUint(status.Replayed, 10), "conflicts": strconv.FormatUint(status.Conflicts, 10)}
		}
		if notifyEvent != "" {
			var err error
			if addressed {
				err = sendAdminMaintenanceEmail(notifier, cfg.Server.Contact.Admin.Email, notifyEvent, notifyVars)
			} else {
				err = notifier.Send(notifyEvent, notifyVars)
			}
			if err != nil && !errors.Is(err, notify.ErrDisabled) && !errors.Is(err, notify.ErrUnresolvedOrigin) {
				_ = accessLog.WriteLine(applog.LevelWarn, "database maintenance notification failed: "+err.Error())
			}
		}
	})
	sqlDB.SetMirrorConflictHook(func(table, rowKey, localStamp, remoteStamp string) {
		_ = auditLog.Write(applog.Entry{Event: "database.sync_conflict", Category: "database", Severity: applog.SeverityWarn, Target: &applog.Target{Type: table, ID: rowKey}, Details: map[string]any{"table": table, "row_key": rowKey, "local_updated_at": localStamp, "remote_updated_at": remoteStamp}, Result: applog.ResultFailure})
	})
	sqlDB.SetRecoveryExhaustedHook(func(attempts uint64) {
		status := sqlDB.RecoveryStatus()
		adminEmail := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
		details := map[string]any{"reason": "database_connection", "attempts": attempts, "notification_recipient_configured": adminEmail != ""}
		_ = auditLog.Write(applog.Entry{Event: "server.self_healing_exhausted", Category: "server", Severity: applog.SeverityError, Details: details, Result: applog.ResultFailure})
		if adminEmail == "" {
			_ = accessLog.WriteLine(applog.LevelError, "self-healing exhausted; no email sent because server.contact.admin.email is empty")
			return
		}
		vars := map[string]string{"reason": "database_connection", "attempts": strconv.FormatUint(attempts, 10), "since": status.Since.Format(time.RFC3339)}
		if err := sendAdminMaintenanceEmail(notifier, adminEmail, notify.EventSelfHealingExhausted, vars); err != nil && !errors.Is(err, notify.ErrDisabled) && !errors.Is(err, notify.ErrUnresolvedOrigin) {
			_ = accessLog.WriteLine(applog.LevelWarn, "database recovery exhaustion notification failed: "+err.Error())
		}
	})
	if !sqlDB.Offline() && !db.SchemaMigrationDegraded() {
		if since, found, err := readDatabaseMaintenanceMarker(p.Cache); err != nil {
			_ = accessLog.WriteLine(applog.LevelError, "database maintenance state read failed: "+err.Error())
		} else if found {
			recoveryEventMu.Lock()
			alreadyHandled := recoveryEventHandled
			recoveryEventHandled = true
			recoveryEventMu.Unlock()
			if !alreadyHandled {
				recoveredAt := time.Now().UTC()
				_ = auditLog.Write(applog.Entry{Event: "server.maintenance_exited", Category: "server", Severity: applog.SeverityInfo, Details: map[string]any{"reason": "database_connection", "since": since.Format(time.RFC3339), "duration": time.Since(since).Round(time.Second).String()}, Result: applog.ResultSuccess})
				if cfg.Server.Maintenance.Notify.OnExit {
					if err := sendAdminMaintenanceEmail(notifier, cfg.Server.Contact.Admin.Email, notify.EventMaintenanceRecovered, map[string]string{"cause": "operator_restart", "recovered_at": recoveredAt.Format(time.RFC3339), "status": "healthy"}); err != nil && !errors.Is(err, notify.ErrDisabled) && !errors.Is(err, notify.ErrUnresolvedOrigin) {
						_ = accessLog.WriteLine(applog.LevelWarn, "database maintenance notification failed: "+err.Error())
					}
				}
			}
			if err := removeDatabaseMaintenanceMarker(p.Cache); err != nil {
				_ = accessLog.WriteLine(applog.LevelError, "database maintenance state removal failed: "+err.Error())
			}
		}
	}

	// TLS (AI.md PART 15 "Built-in Let's Encrypt Support"): initialize
	// managed certificate providers before the scheduler so ssl_renewal can
	// invoke the same provider used by the HTTPS listener.
	scheme := "http"
	tlsConfig, httpChallengeHandler, tlsErr := ssl.BuildTLSConfig(ssl.Options{
		Config:       cfg,
		ConfigDir:    p.Config,
		InternalName: internalName,
		OutputLang:   cliLang,
		Database:     sqlDB,
		OnRenewed: func(host string, notAfter time.Time) {
			if err := sendSSLRenewed(notifier, host, notAfter); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.startup.ssl_notification_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			}
		},
	})
	if tlsErr != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.tls_failed", map[string]string{"binary_name": binaryName, "error": tlsErr.Error()}))
		if tlsConfig != nil {
			scheme = "https"
		}
	} else if tlsConfig != nil {
		scheme = "https"
	}

	// Overlay networks (AI.md PART 31): built before the scheduler and the
	// HTTP server because the tor_health/i2p_health tasks and
	// /server/healthz both report on them. Nothing is started here — see
	// startOverlays below, after the HTTP server exists.
	overlays := &overlayRef{}
	torManager, i2pManager := newOverlayManagers(context.Background(), cfg, p, overlays, func(format string, args ...any) {
		// AI.md PART 31.1 "Logging Rules": the bootstrap success line
		// (`Tor: {onion_address}`) is printed once, on the console, and
		// mirrored into the access log for later inspection.
		line := fmt.Sprintf(format, args...)
		fmt.Println(line)
		_ = accessLog.WriteLine(applog.LevelInfo, line)
	})
	if appMetrics != nil {
		appMetrics.StartTorCollector(context.Background(), torManager)
	}

	var runningServer *server.Server
	publicIPRefresh := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err := fqdn.RefreshPublicIPs(ctx); err != nil {
			return err
		}
		if runningServer != nil {
			runningServer.RefreshStartupOrigin()
		}
		return nil
	}
	allowlist := server.NewAllowlistLookup(cfg.Server.Security.Allowlist)
	blockStore := server.NewBlockStore(cfg.Server.Security.BlockedIPs, auditLog, sqlDB)
	if err := blockStore.LoadError(); err != nil && schedulerLog != nil {
		_ = schedulerLog.WriteLine(applog.LevelError, "security: restore temporary IP blocks failed\n")
	}
	ipBlockCleanup := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if runningServer != nil {
			_, err := runningServer.ReleaseExpiredBlocks()
			return err
		}
		if _, err := blockStore.ReleaseExpired(time.Now()); err != nil {
			return err
		}
		_, err := blockStore.ReleaseAllowlisted(allowlist)
		return err
	}
	sched, err := newBuiltinScheduler(cfg, sqlDB, schedulerLog, accessLog, securityLog, p, fqdnHost, geoManager, blocklistManager, auditLog, notifier, torManager, i2pManager, tlsConfig, refreshHealth, refreshDatasetHealth, publicIPRefresh, func(ctx context.Context) error {
		return maintainProjectSecrets(ctx, sqlDB, auditLog, secretKeys, time.Now().UTC())
	}, func(ctx context.Context) error {
		return rotateCookieSigningKey(ctx, sqlDB, auditLog, secretKeys, time.Now().UTC())
	}, ipBlockCleanup, warmSecurityCache, func(ctx context.Context) error {
		if runningServer == nil {
			return fmt.Errorf("healthcheck_self: HTTP listener is unavailable")
		}
		return runningServer.SelfHealthCheck(ctx)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	sched.SetMetrics(appMetrics)
	sched.SetNotifier(notifier)

	if maintenanceScheduler {
		return runSchedulerCLI(binaryName, sched, cfg, p.ConfigFile, firstArg(fs.Args()), argAt(fs.Args(), 1))
	}
	srv := server.New(server.Options{
		Config:      cfg,
		BinaryName:  binaryName,
		OutputLang:  cliLang,
		DB:          sqlDB,
		Store:       sqlDB,
		DataDir:     p.Data,
		CacheDir:    p.Cache,
		AccessLog:   accessLog,
		ServerLog:   schedulerLog,
		ErrorLog:    errorLog,
		SecurityLog: securityLog,
		RemoteLogs:  remoteLogs,
		Version:     version.Version,
		CommitID:    version.CommitID,
		BuildDate:   version.BuildDate,
		StartTime:   time.Now(),
		OnReady: func() {
			notifyWindowsServiceReady()
			if err := updater.MarkReadyForCurrentUpdate(p.Data, version.String()); err != nil {
				fmt.Fprintln(os.Stderr, binaryName+": write update readiness marker:", err)
				return
			}
			updateState := updater.LoadState(updater.StatePath(p.Data))
			if updateState.PendingInstalledVersion != "" {
				_ = auditLog.Write(applog.Entry{Event: "update.installed", Category: "update", Severity: applog.SeverityInfo, Details: map[string]any{"previous_version": updateState.PendingPreviousVersion, "new_version": updateState.PendingInstalledVersion}, Result: applog.ResultSuccess})
				_ = notifier.Send(notify.EventUpdateInstalled, map[string]string{"previous_version": updateState.PendingPreviousVersion, "new_version": updateState.PendingInstalledVersion})
				updateState.PendingInstalledVersion = ""
				updateState.PendingPreviousVersion = ""
				updateState.PendingUpdateKey = ""
				_ = updater.SaveState(updater.StatePath(p.Data), updateState)
			}
			if paths.StartedElevated() && runtime.GOOS != "windows" && updater.HasPendingUpdate(version.String()) {
				if err := updater.FinalizeCurrentPendingUpdate(p.Data, version.String()); err != nil {
					fmt.Fprintln(os.Stderr, binaryName+": finalize ready update:", err)
				}
			}
		},
		TLSConfig:            tlsConfig,
		StartupScheme:        scheme,
		BoundListeners:       privilegedListeners,
		HTTPChallengeHandler: httpChallengeHandler,
		GeoIP:                geoManager,
		Blocklists:           blocklistManager,
		HealthRegistry:       datasetHealth,
		DegradedReasons:      cfg.HealthDegradedReasons(),
		Metrics:              appMetrics,

		ConfigDir:             p.Config,
		Cache:                 appCache,
		CacheHealth:           cacheHealth,
		CacheFallback:         cacheFallback,
		Scheduler:             sched,
		ContactConfigPath:     filepath.Join(p.Config, "server.yml"),
		AuditLog:              auditLog,
		InstallSecret:         installSecret,
		PreviousInstallSecret: previousInstallSecret,
		SecretKeys:            secretKeys,
		Notifier:              notifier,
		Tor:                   torManager,
		I2P:                   i2pManager,
	})
	runningServer = srv
	healthRefreshMu.Lock()
	healthRefreshFn = srv.RefreshHealthChecks
	datasetHealthRefreshFn = srv.RefreshHealthDatasets
	healthRefreshMu.Unlock()
	if err := srv.RefreshHealthDatasets(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.dataset_health_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	}
	overlays.set(srv)
	// Shutdown hooks run in registration order, so they are registered in
	// the order AI.md PART 8 "Graceful Shutdown Sequence" prescribes: stop
	// accepting connections and drain in-flight requests (steps 2-4), close
	// database connections (step 5), flush logs (step 6), remove the PID
	// file last (step 9).
	// Scheduler (AI.md PART 18 "Always Running"): started alongside the
	// HTTP server and stopped as part of the same shutdown sequence.
	if err := sched.Start(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := sched.RunNow(context.Background(), "public_ip_refresh"); err != nil {
		_ = schedulerLog.WriteLine(applog.LevelWarn, "scheduler: startup public IP refresh failed: "+err.Error()+"\n")
	}
	if err := srv.RefreshHealthChecks(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	cveOptions := cve.Options{SecurityDir: securityDataDir, NVDSource: cfg.Data.CVE.Source, APIKey: cfg.Data.CVE.APIKey, TrivyEnabled: cfg.Data.Trivy.Enabled, TrivySource: cfg.Data.Trivy.Source}
	if cve.NeedsInitialUpdate(cveOptions) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		updateDone := make(chan struct{})
		defer func() {
			cancel()
			<-updateDone
		}()
		go func() {
			defer close(updateDone)
			if err := sched.RunNow(ctx, "cve_update"); err != nil {
				_ = accessLog.WriteLine(applog.LevelWarn, "cve: initial security database update failed: "+err.Error()+"\n")
			}
		}()
	}

	pidPath := p.PIDFile
	signal.Register(func() { close(degradedLogStop) })
	signal.Register(func() { reportCleanupError(binaryName, "shut down HTTP server", srv.Shutdown()) })
	// AI.md PART 31: the overlay providers are stopped right after the
	// listeners are drained, so no onion or eepsite address stays published
	// for a service that is going away.
	signal.Register(func() { stopOverlays(overlays, torManager, i2pManager) })
	signal.Register(func() { _ = sched.Stop() })
	// AI.md PART 17 `shutdown` event: sent after the listener is closed and
	// the scheduler is stopped, while the logs and SMTP connection are
	// still usable.
	signal.Register(func() { _ = notifier.Send(notify.EventShutdown, nil) })
	signal.Register(func() { _ = geoManager.Close() })
	if closeCache != nil {
		signal.Register(closeCache)
	}
	signal.Register(stopMetrics)
	signal.Register(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := sqlDB.Checkpoint(ctx); err != nil {
			_ = accessLog.WriteLine(applog.LevelError, "db: WAL checkpoint failed: "+err.Error())
		}
		_ = sqlDB.Close()
	})
	signal.Register(remoteLogs.Close)
	signal.Register(func() { reportCleanupError(binaryName, "close access log", accessLog.Close()) })
	signal.Register(func() { reportCleanupError(binaryName, "close security log", securityLog.Close()) })
	signal.Register(func() { reportCleanupError(binaryName, "close scheduler log", schedulerLog.Close()) })
	if pidFileEnabled {
		signal.Register(func() { reportCleanupError(binaryName, "remove PID file", pidfile.RemovePIDFile(pidPath)) })
	}

	// Non-blocking: installs OS signal handlers and returns immediately;
	// the shutdown hooks registered above run when a signal arrives.
	terminalSizeCtx, stopTerminalSize := context.WithCancel(context.Background())
	terminal.StartResizeWatcher(terminalSizeCtx)
	signal.Register(stopTerminalSize)
	defer stopTerminalSize()
	signal.Start()

	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = binaryName
	}
	if err := serverbanner.PrintServerStartupBanner(serverbanner.ServerBannerInfo{
		AppName:         appName,
		Version:         version.Version,
		AppMode:         mode.GetAppModeString(),
		URLs:            startupURLsForResolver(srv, cfg),
		StartupDatetime: serverbanner.FormatStartupDateTime(time.Now()),
		AdminToken:      firstRunAdminToken(cfg.FirstRun(), generated, cfg.Server.Token),
		Lang:            cliLang,
		ForceColor:      forceColor,
	}); err != nil {
		return reportOutputWriteFailure(err)
	}
	// Start overlays after the single banner write so their asynchronous
	// startup messages cannot split the banner.
	if _, resolved := srv.BuildStartupURL(""); !resolved {
		_ = accessLog.WriteLine(applog.LevelWarn, "url: startup origin is unresolved; omitting clearnet startup URL\n")
	}
	go startOverlays(binaryName, torManager, i2pManager)

	// Start blocks until Shutdown is called by the signal hook above.
	if err := startHTTPServer(srv); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	return 0
}

func reportOutputWriteFailure(err error) int {
	_, _ = fmt.Fprintf(os.Stderr, "Error: cannot write to standard output: %v\n", err)
	return 74
}

func writeCommandOutput(output string) int {
	return writeCommandOutputTo(os.Stdout, os.Stderr, output)
}

type stdoutWriteError struct{ cause error }

func (e stdoutWriteError) Error() string { return e.cause.Error() }
func (e stdoutWriteError) Unwrap() error { return e.cause }

func writeCommandOutputError(out io.Writer, output string) error {
	if _, err := fmt.Fprint(out, output); err != nil {
		return stdoutWriteError{cause: err}
	}
	return nil
}

func writeCommandOutputTo(out, errOut io.Writer, output string) int {
	if err := writeCommandOutputError(out, output); err != nil {
		_, _ = fmt.Fprintf(errOut, "Error: cannot write to standard output: %v\n", err)
		return 74
	}
	return 0
}

func selectListenAddress(flagAddress, envAddress, configAddress, defaultAddress string) string {
	for _, address := range []string{flagAddress, envAddress, configAddress, defaultAddress} {
		if address = strings.TrimSpace(address); address != "" {
			return address
		}
	}
	return defaultListenAddress
}

func firstRunAdminToken(firstRun, generated bool, token string) string {
	if !firstRun || !generated {
		return ""
	}
	return token
}

func bindRootPorts(address, setting string) (map[string]net.Listener, error) {
	if !paths.IsPrivileged() {
		return nil, nil
	}
	listeners := make(map[string]net.Listener)
	for _, part := range strings.Split(strings.TrimSpace(setting), ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("invalid listen port %q: %w", part, err)
		}
		if port >= 1024 {
			continue
		}
		addr := net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port))
		listener, fallback, err := netutil.ListenTCP(addr)
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return nil, fmt.Errorf("bind privileged port %s: %w", addr, err)
		}
		if fallback {
			warnIPv4Fallback(filepath.Base(os.Args[0]))
		}
		listeners[addr] = listener
	}
	return listeners, nil
}

func warnIPv4Fallback(binaryName string) {
	ipv4FallbackWarning.Do(func() {
		fmt.Fprintln(os.Stderr, cliTF("cli.startup.ipv4_fallback", map[string]string{"binary_name": binaryName}))
	})
}

func validPortSetting(setting string) bool {
	parts := strings.Split(strings.TrimSpace(setting), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func validateUnprivilegedPortSetting(setting string) error {
	if !validPortSetting(setting) {
		return fmt.Errorf("%s", cliTF("cli.startup.invalid_port_value", map[string]string{"port": setting}))
	}
	for _, part := range strings.Split(setting, ",") {
		port, _ := strconv.Atoi(strings.TrimSpace(part))
		if port < 1024 {
			return fmt.Errorf("%s", cliTF("cli.startup.unprivileged_port", map[string]string{"port": strconv.Itoa(port)}))
		}
	}
	return nil
}

func syncDNSCredentialState(sqlDB db.Handle, cfg *config.Config, installSecret string) error {
	credentials, err := config.DNSCredentialValues(cfg)
	if err != nil {
		return err
	}
	fingerprint := certmgr.DNSConfigFingerprint(cfg.Server.TLS.LetsEncrypt.DNSProvider, credentials, installSecret)
	ctx := context.Background()
	previous, err := db.GetSecret(ctx, sqlDB, db.SecretDNSFingerprint)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return fmt.Errorf("DNS credential state: read fingerprint")
	}
	if err != nil || previous != fingerprint {
		if err := db.DeleteSecret(ctx, sqlDB, db.SecretDNSValidatedAt); err != nil {
			return fmt.Errorf("DNS credential state: clear validation timestamp")
		}
	}
	if err := db.SetSecret(ctx, sqlDB, db.SecretDNSFingerprint, fingerprint); err != nil {
		return fmt.Errorf("DNS credential state: store fingerprint")
	}
	return nil
}

func sendSSLRenewed(notifier *notify.Notifier, host string, notAfter time.Time) error {
	if notifier == nil {
		return nil
	}
	validUntil := notAfter.UTC()
	days := int(validUntil.Sub(time.Now().UTC()).Hours() / 24)
	if days < 0 {
		days = 0
	}
	return notifier.Send(notify.EventSSLRenewed, map[string]string{
		"fqdn":        host,
		"expires_in":  fmt.Sprintf("%d days", days),
		"expiry_date": validUntil.Format(time.RFC3339),
		"valid_until": validUntil.Format(time.RFC3339),
	})
}

func sendAdminMaintenanceEmail(notifier *notify.Notifier, address, event string, vars map[string]string) error {
	address = strings.TrimSpace(address)
	if address == "" {
		return notify.ErrDisabled
	}
	return notifier.SendTo(event, []string{address}, vars)
}

func portIncludes(setting string, wanted int) bool {
	for _, part := range strings.Split(setting, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && port == wanted {
			return true
		}
	}
	return false
}

// newBuiltinScheduler builds a scheduler.Scheduler with every AI.md
// PART 18 "Built-in Tasks (Required)" registered, using cfg's per-task
// schedule/enabled overrides. It does not start the scheduler.
func newBuiltinScheduler(cfg *config.Config, sqlDB db.Handle, schedulerLog, accessLog, securityLog *applog.Logger, p paths.Paths, host string, geoManager *geoip.Manager, blocklistManager *blocklist.Manager, auditLog *applog.AuditLogger, notifier *notify.Notifier, torManager *tor.Manager, i2pManager *i2p.Manager, tlsConfig *tls.Config, healthRefresh, datasetHealthRefresh, publicIPRefresh, maintainSecrets, cookieKeyRotation, ipBlockCleanup func(context.Context) error, warmSecurityCache func(context.Context), selfHealthCheck func(context.Context) error) (*scheduler.Scheduler, error) {
	sched, err := scheduler.New(sqlDB, schedulerLog, cfg.Server.Scheduler.Timezone, cfg.Server.Scheduler.CatchUpWindow)
	if err != nil {
		return nil, err
	}
	sched.SetAuditLog(auditLog)
	dbProbe, _ := sqlDB.(interface{ Probe(context.Context) error })

	deps := scheduler.Deps{
		DB:                      sqlDB,
		DBProbe:                 dbProbe,
		DatabaseError:           cfg.Server.Notifications.DatabaseError,
		Tokens:                  cfg.Server.Tokens,
		Logs:                    []*applog.Logger{schedulerLog, accessLog, securityLog},
		AuditLog:                auditLog,
		DiskPaths:               []string{p.Data, p.Logs, p.Backup},
		TempDir:                 filepath.Join(os.TempDir(), "apimgr"),
		TempPrefix:              paths.InternalName + "-",
		MaintenanceCleanup:      cfg.Server.Maintenance.Cleanup,
		DiskLowEnabled:          cfg.Server.Notifications.DiskLow.Enabled,
		DiskLowThresholdPercent: cfg.Server.Notifications.DiskLow.ThresholdPercent,
		DiskCheckInterval:       cfg.Server.Notifications.DiskLow.CheckInterval,
		DiskLowRepeat: func() time.Duration {
			d, _ := config.ParseDuration(cfg.Server.Notifications.DiskLow.Repeat, 24*time.Hour)
			return d
		}(),
		Logger:                      schedulerLog,
		MaintainSecrets:             maintainSecrets,
		HealthRefresh:               healthRefresh,
		SelfHealthCheck:             selfHealthCheck,
		DatasetHealthRefresh:        datasetHealthRefresh,
		WarmSecurityCache:           warmSecurityCache,
		PublicIPRefresh:             publicIPRefresh,
		IPBlockCleanup:              ipBlockCleanup,
		TLSEnabled:                  cfg.Server.TLS.Enabled || portIncludes(cfg.Server.Port, 443),
		ConfigDir:                   p.Config,
		FQDN:                        host,
		DevTLD:                      fqdn.IsDevTLD(host, internalName),
		TLSConfig:                   tlsConfig,
		CVEOptions:                  cve.Options{SecurityDir: filepath.Join(p.Data, "security"), NVDSource: cfg.Data.CVE.Source, APIKey: cfg.Data.CVE.APIKey, TrivyEnabled: cfg.Data.Trivy.Enabled, TrivySource: cfg.Data.Trivy.Source},
		SecurityReportRetentionDays: cfg.Server.Security.Reports.RetentionDays,
		PGPStore:                    pgp.NewStore(p.Config),
		Keyservers:                  cfg.Web.Security.Keyservers,
		GeoIP:                       geoManager,
		GeoIPDir:                    filepath.Join(p.Data, "security", "geoip"),
		Blocklists:                  blocklistManager,
		// AI.md PART 21: the backup directory is the one resolved at
		// startup and cached here — never re-resolved per run.
		Backup: scheduler.BackupDeps{
			Dir:           p.Backup,
			Prefix:        paths.ProjectName,
			ConfigFile:    p.ConfigFile,
			DBPath:        filepath.Join(p.DB, "server.db"),
			ConfigDir:     p.Config,
			DataDir:       p.Data,
			AppVersion:    version.String(),
			SourceDriver:  cfg.Server.Database.Driver,
			Database:      sqlDB,
			Logger:        schedulerLog,
			Cfg:           cfg.Server.Backup,
			DiskThreshold: cfg.Server.Maintenance.Cleanup.DiskThreshold,
			Compliance:    len(cfg.Server.Compliance.EnabledStandards()) > 0,
			Audit:         auditLog,
		},
		// AI.md PART 22: the update_check task compares the embedded
		// build info against the configured channel and records what it
		// found in the persistent update_check_state database row.
		Update: scheduler.UpdateDeps{
			Cfg:             cfg.Server.Update,
			CurrentVersion:  version.String(),
			BuildEpoch:      version.Epoch(),
			StatePath:       updater.StatePath(p.Data),
			Log:             schedulerLog,
			StartedElevated: paths.StartedElevated(),
			ProjectName:     paths.InternalName,
			DataDir:         p.Data,
			Database:        sqlDB,
		},
		// AI.md PART 17: the tasks that own a failure/success email event
		// raise it through this notifier.
		Notifier:          notifier,
		CookieKeyRotation: cookieKeyRotation,
		// AI.md PART 18/31: tor_health and i2p_health probe the live
		// managers every 10 minutes and restart a provider that stopped
		// answering. Each health task is included when its overlay is enabled.
		Tor: torManager,
		I2P: i2pManager,
	}
	ctx := context.Background()
	registered := scheduler.BuiltinTasks(cfg.Server.Scheduler, deps)
	taskIDs := make([]string, 0, len(registered))
	for _, t := range registered {
		if err := sched.Register(ctx, t); err != nil {
			return nil, err
		}
		taskIDs = append(taskIDs, t.ID)
	}
	if schedulerLog != nil {
		_ = schedulerLog.WriteLine(applog.LevelInfo, "scheduler: registered tasks: "+strings.Join(taskIDs, ", ")+"\n")
	}
	return sched, nil
}

// flagWasSet reports whether name was explicitly passed on the command
// line (as opposed to holding its zero-value default).
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func validAppMode(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "production", "prod", "development", "dev", "devel", "debug":
		return true
	default:
		return false
	}
}

// firstArg returns positional[0], or "" if there are no positional
// arguments left after flag parsing.
func firstArg(positional []string) string {
	if len(positional) == 0 {
		return ""
	}
	return positional[0]
}

// injectDefaultUpdateValue appends "yes" after a bare trailing "--update"
// so flag.FlagSet always has a value to consume. See the comment at its
// call site in run().
func injectDefaultUpdateValue(args []string) []string {
	if len(args) > 0 && args[len(args)-1] == "--update" {
		out := make([]string, len(args), len(args)+1)
		copy(out, args)
		return append(out, "yes")
	}
	return args
}
