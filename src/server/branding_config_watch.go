package server

import (
	"context"
	"hash/fnv"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/apimgr/qurvynex/src/remotelog"
)

func (s *Server) startBrandingConfigWatcher(configPath, dbPath string) {
	ctx, cancel := context.WithCancel(context.Background())
	s.brandingWatcherCancel = cancel
	s.brandingWatcherDone = make(chan struct{})
	initialSignature := brandingConfigSignature(configPath, s.dataDir)
	go func() {
		defer close(s.brandingWatcherDone)
		lastSignature := initialSignature
		lastFailed := ""
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			signature := brandingConfigSignature(configPath, s.dataDir)
			if signature == lastSignature || signature == lastFailed {
				continue
			}
			if err := config.CheckPrivateConfigPermissions(configPath); err != nil {
				lastFailed = brandingConfigSignature(configPath, s.dataDir)
				s.logConfigReloadRejected(nil)
				continue
			}
			rejectedKeys, validationErr := config.ValidateConfigReloadFiles(configPath)
			if validationErr != nil {
				lastFailed = brandingConfigSignature(configPath, s.dataDir)
				s.logConfigReloadRejected(rejectedKeys)
				continue
			}
			loaded, err := config.Load(configPath, dbPath)
			if err != nil {
				lastFailed = brandingConfigSignature(configPath, s.dataDir)
				s.logConfigReloadRejected(nil)
				continue
			}
			if previous := s.brandingState.load(nil); previous != nil {
				if keys := config.ChangedConfigKeys(previous.Config, loaded); len(keys) > 0 {
					s.logConfigFileChanged(keys)
				}
			}
			s.applyReloadedConfig(loaded)
			lastSignature, lastFailed = brandingConfigSignature(configPath, s.dataDir), ""
		}
	}()
}

func (s *Server) applyReloadedConfig(loaded *config.Config) {
	if loaded == nil {
		return
	}
	if loaded.SecretsUnreadable() {
		if s.healthDeps != nil {
			s.healthDeps.setDegradedReason("secrets_unreadable", true)
		}
		return
	}
	for _, warning := range config.Validate(loaded) {
		s.logBrandingConfigWarning(warning)
	}
	if s.healthDeps != nil {
		s.healthDeps.setDegradedReason("secrets_unreadable", false)
		s.healthDeps.setDegradedReason("server_token_invalid", loaded.ServerTokenInvalid())
	}
	if s.runtimeDeps != nil {
		if loaded.ServerTokenInvalid() {
			s.runtimeDeps.setOperatorToken("")
		} else {
			s.runtimeDeps.setOperatorToken(loaded.Server.Token)
		}
	}
	previous := s.brandingState.load(nil)
	var previousConfig *config.Config
	if previous != nil {
		previousConfig = previous.Config
	}
	s.brandingState.store(loaded)
	if s.contactDeps != nil && (previousConfig == nil || !reflect.DeepEqual(previousConfig.Server.Pages.Contact.Antispam, loaded.Server.Pages.Contact.Antispam)) {
		s.contactDeps.setContactAntispam(loaded.Server.Pages.Contact.Antispam)
	}
	if s.healthDeps != nil && previousConfig != nil && !reflect.DeepEqual(previousConfig.Server.Scheduler, loaded.Server.Scheduler) {
		if reloader, ok := s.healthDeps.scheduler.(interface {
			ReloadConfig(context.Context, config.Scheduler) error
		}); ok {
			if err := reloader.ReloadConfig(context.Background(), loaded.Server.Scheduler); err != nil && s.runtimeDeps != nil && s.runtimeDeps.serverLog != nil {
				_ = s.runtimeDeps.serverLog.WriteLocalLine(applog.LevelWarn, "scheduler configuration reload failed: "+err.Error()+"\n")
			}
		}
	}
	if s.resolver != nil && (previousConfig == nil || !reflect.DeepEqual(previousConfig.Server.URLDetection, loaded.Server.URLDetection)) {
		var logger func(string)
		if s.runtimeDeps != nil && s.runtimeDeps.serverLog != nil {
			logger = func(message string) {
				_ = s.runtimeDeps.serverLog.WriteLocalLine(applog.LevelInfo, message+"\n")
			}
		}
		s.resolver.ConfigureDomainLearning(loaded.Server.URLDetection, mode.IsAppModeDev(), s.binaryName, logger)
	}
	s.refreshStartupOrigin(loaded)
	if s.runtimeDeps != nil {
		if s.runtimeDeps.rateLimiter != nil && (previousConfig == nil || !reflect.DeepEqual(previousConfig.Server.RateLimit, loaded.Server.RateLimit)) {
			s.runtimeDeps.rateLimiter.SetConfig(loaded.Server.RateLimit)
		}
		if s.runtimeDeps.serverLog != nil && (previousConfig == nil || previousConfig.Server.Logs.Level != loaded.Server.Logs.Level) {
			s.runtimeDeps.serverLog.SetLevel(configLogLevel(loaded.Server.Logs.Level))
		}
		previousSecrets := remotelog.ConfiguredSecrets(previousConfig)
		nextSecrets := remotelog.ConfiguredSecrets(loaded)
		if s.runtimeDeps.remoteLogs != nil && (previousConfig == nil || !reflect.DeepEqual(previousConfig.Server.Logs.Remote, loaded.Server.Logs.Remote) || !reflect.DeepEqual(previousSecrets, nextSecrets)) {
			if err := s.runtimeDeps.remoteLogs.Reload(loaded.Server.Logs.Remote, nextSecrets); err != nil && s.runtimeDeps.serverLog != nil {
				_ = s.runtimeDeps.serverLog.WriteLocalLine(applog.LevelWarn, "remote log configuration reload is invalid; one or more configured sinks are disabled\n")
			}
		}
		if s.runtimeDeps.notifier != nil && (previousConfig == nil || !reflect.DeepEqual(previousConfig.Server.Notifications.Email, loaded.Server.Notifications.Email) || !reflect.DeepEqual(previousConfig.Server.Contact, loaded.Server.Contact)) {
			s.runtimeDeps.notifier.ReloadSettings(loaded.Server.Notifications.Email, loaded.Server.Contact, fqdn.GetDisplayHost(s.binaryName, mode.IsAppModeDev()))
		}
	}
	if previousConfig != nil {
		if !reflect.DeepEqual(previousConfig.Server.Tor, loaded.Server.Tor) && s.torConfigUpdater != nil {
			if err := s.torConfigUpdater.UpdateConfig(loaded.Server.Tor); err != nil {
				s.logRuntimeConfigReloadError("server.tor", "overlay_restart")
			}
		}
		if !reflect.DeepEqual(previousConfig.Server.I2P, loaded.Server.I2P) && s.i2pConfigUpdater != nil {
			if err := s.i2pConfigUpdater.UpdateConfig(loaded.Server.I2P); err != nil {
				s.logRuntimeConfigReloadError("server.i2p", "overlay_restart")
			}
		}
		restartRequired := restartRequiredSettings(previousConfig, loaded)
		if len(restartRequired) > 0 {
			s.logRestartRequiredConfig(restartRequired)
		}
		if s.healthDeps != nil {
			s.healthDeps.setRestartSettings(restartRequiredSettings(s.healthDeps.cfg, loaded))
		}
	}
}

func restartRequiredSettings(previous, next *config.Config) []string {
	if previous == nil || next == nil {
		return nil
	}
	settings := make([]string, 0, 7)
	if previous.Server.Mode != next.Server.Mode {
		settings = append(settings, "server.mode")
	}
	if previous.Server.Port != next.Server.Port {
		settings = append(settings, "server.port")
	}
	if previous.Server.Listen != next.Server.Listen {
		settings = append(settings, "server.address")
	}
	if !reflect.DeepEqual(previous.Server.Database, next.Server.Database) {
		settings = append(settings, "server.database.*")
	}
	previousTLS, nextTLS := previous.Server.TLS, next.Server.TLS
	previousTLS.LetsEncrypt = config.LetsEncryptTLS{}
	nextTLS.LetsEncrypt = config.LetsEncryptTLS{}
	if !reflect.DeepEqual(previousTLS, nextTLS) {
		settings = append(settings, "server.ssl.*")
	}
	if previous.Server.Daemonize != next.Server.Daemonize {
		settings = append(settings, "server.daemonize")
	}
	if previous.Server.PIDFile != next.Server.PIDFile {
		settings = append(settings, "server.pidfile")
	}
	return settings
}

func (s *Server) logRuntimeConfigReloadError(area, category string) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.reload_failed", Category: "system",
		Severity: applog.SeverityWarn,
		Details:  map[string]any{"area": area, "error_category": category},
		Result:   applog.ResultFailure,
	})
}

func configLogLevel(value string) applog.Level {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return applog.LevelDebug
	case "info":
		return applog.LevelInfo
	case "warn", "warning":
		return applog.LevelWarn
	case "error":
		return applog.LevelError
	case "":
		if mode.IsAppModeProd() {
			return applog.LevelInfo
		}
		return applog.LevelDebug
	default:
		if mode.IsAppModeProd() {
			return applog.LevelInfo
		}
		return applog.LevelDebug
	}
}

func (s *Server) logRestartRequiredConfig(settings []string) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.restart_required", Category: "system",
		Severity: applog.SeverityWarn,
		Details:  map[string]any{"settings": settings},
		Result:   applog.ResultFailure,
	})
}

func (s *Server) logBrandingConfigWarning(message string) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.value_invalid", Category: "system",
		Severity: applog.SeverityWarn,
		Details:  map[string]any{"area": "branding", "key": message},
		Result:   applog.ResultFailure,
	})
}

func brandingConfigSignature(configPath, dataDir string) string {
	h := fnv.New64a()
	paths := []string{configPath}
	paths = append(paths, filepath.Join(filepath.Dir(configPath), "secrets.yml"))
	dropDir := filepath.Join(filepath.Dir(configPath), "server.d")
	if _, err := os.Stat(dropDir); os.IsNotExist(err) {
		legacyDir := filepath.Join(filepath.Dir(configPath), "yaml.d")
		if _, legacyErr := os.Stat(legacyDir); legacyErr == nil {
			dropDir = legacyDir
		}
	}
	paths = append(paths, dropDir)
	entries, err := os.ReadDir(dropDir)
	if err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if entry.IsDir() || (filepath.Ext(entry.Name()) != ".yml" && filepath.Ext(entry.Name()) != ".yaml") {
				continue
			}
			paths = append(paths, filepath.Join(dropDir, entry.Name()))
		}
	}
	assetsDir := filepath.Join(dataDir, "assets")
	_ = filepath.WalkDir(assetsDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !entry.IsDir() {
			paths = append(paths, path)
		}
		return nil
	})
	sort.Strings(paths)
	for _, path := range paths {
		info, statErr := os.Stat(path)
		_, _ = h.Write([]byte(path))
		if statErr != nil {
			_, _ = h.Write([]byte("missing"))
			continue
		}
		_, _ = h.Write([]byte(info.ModTime().UTC().Format(time.RFC3339Nano)))
		_, _ = h.Write([]byte(info.Mode().Perm().String()))
		_, _ = h.Write([]byte{byte(info.Size()), byte(info.Size() >> 8), byte(info.Size() >> 16), byte(info.Size() >> 24)})
	}
	return string(h.Sum(nil))
}

func (s *Server) logConfigReloadRejected(rejectedKeys []string) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	if rejectedKeys == nil {
		rejectedKeys = []string{}
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.reload_rejected", Category: "system",
		Severity: applog.SeverityWarn,
		Details:  map[string]any{"rejected_keys": rejectedKeys, "source": "config_file"},
		Result:   applog.ResultFailure,
	})
}

func (s *Server) logConfigFileChanged(changedKeys []string) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.file_changed", Category: "system",
		Severity: applog.SeverityInfo,
		Details:  map[string]any{"changed_keys": changedKeys, "source": "config_file"},
		Result:   applog.ResultSuccess,
	})
}
