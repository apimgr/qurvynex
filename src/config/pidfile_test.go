package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPeekServerPIDFileUsesCanonicalSettingAndMergedDropIns(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  pid: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if enabled := PeekServerPIDFile(configPath); enabled {
		t.Fatal("PeekServerPIDFile() ignored server.pid: false")
	}
	dropDir := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "startup.yml"), []byte("server:\n  pid: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if enabled := PeekServerPIDFile(configPath); !enabled {
		t.Fatal("PeekServerPIDFile() did not apply the ordered drop-in")
	}
}

func TestPeekServerPIDFileAcceptsLegacySetting(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  pidfile: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if PeekServerPIDFile(configPath) {
		t.Fatal("PeekServerPIDFile() ignored legacy server.pidfile: false")
	}
}

func TestConfigUnmarshalReadsCanonicalServerPID(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("server:\n  pid: false\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.PIDFile {
		t.Fatal("Config.UnmarshalYAML() ignored server.pid: false")
	}
}

func TestPeekServerPIDFileDefaultsEnabled(t *testing.T) {
	if !PeekServerPIDFile(filepath.Join(t.TempDir(), "server.yml")) {
		t.Fatal("PeekServerPIDFile() default = false, want true")
	}
}
