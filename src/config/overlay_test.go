package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestTorStartupTimeoutDefaultsAndValidation(t *testing.T) {
	defaults := DefaultTor()
	if !defaults.Enabled {
		t.Fatal("DefaultTor().Enabled = false, want true")
	}
	if defaults.StartupTimeout != 60 {
		t.Fatalf("DefaultTor().StartupTimeout = %d, want 60", defaults.StartupTimeout)
	}
	if got := (Tor{StartupTimeout: 9}).Normalized().StartupTimeout; got != 60 {
		t.Errorf("invalid startup timeout normalized to %d, want 60", got)
	}
	warnings := ValidateTor(Tor{StartupTimeout: 301})
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "server.tor.startup_timeout") {
		t.Errorf("ValidateTor() warnings = %v, want startup_timeout warning", warnings)
	}
}

func TestTorEnabledCanBeExplicitlyDisabled(t *testing.T) {
	cfg := Default("")
	if err := yaml.Unmarshal([]byte("server:\n  tor:\n    enabled: false\n"), cfg); err != nil {
		t.Fatalf("yaml.Unmarshal() error = %v", err)
	}
	if cfg.Server.Tor.Enabled {
		t.Fatal("explicit server.tor.enabled=false was not preserved")
	}
}

func TestApplyI2PEnvSeedsOnlyFirstRun(t *testing.T) {
	t.Run("existing explicit config wins", func(t *testing.T) {
		t.Setenv("I2P_ENABLED", "true")
		cfg := Default("")
		cfg.Server.I2P.Enabled = false
		cfg.Server.I2P.EnabledExplicit = true
		if warnings := ApplyI2PEnv(cfg); len(warnings) != 0 {
			t.Fatalf("ApplyI2PEnv() warnings = %v", warnings)
		}
		if cfg.Server.I2P.Enabled {
			t.Fatal("first-run environment seed overrode explicit configuration")
		}
	})
	t.Run("environment does not rewrite existing config true", func(t *testing.T) {
		t.Setenv("I2P_ENABLED", "false")
		cfg := Default("")
		cfg.Server.I2P.Enabled = true
		cfg.Server.I2P.EnabledExplicit = true
		ApplyI2PEnv(cfg)
		if !cfg.Server.I2P.Enabled {
			t.Fatal("init-only environment variable rewrote existing configuration")
		}
	})
	t.Run("environment enables when config is not explicit", func(t *testing.T) {
		t.Setenv("I2P_ENABLED", "true")
		cfg := Default("")
		cfg.firstRun = true
		cfg.firstRun = true
		ApplyI2PEnv(cfg)
		if !cfg.Server.I2P.Enabled {
			t.Fatal("I2P_ENABLED=true did not enable I2P")
		}
	})
}
