package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWarningLocationUsesLastMergedSettingSource(t *testing.T) {
	configDir := t.TempDir()
	basePath := filepath.Join(configDir, "server.yml")
	base := "server:\n  port: \"7000\"\n"
	if err := os.WriteFile(basePath, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(configDir, "yaml.d")
	if err := os.MkdirAll(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropPath := filepath.Join(dropDir, "90-override.yml")
	drop := "server:\n  port: \"0\"\n"
	if err := os.WriteFile(dropPath, []byte(drop), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(basePath, "")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.Port != "7000" {
		t.Fatalf("server.port = %q, want the valid lower-layer value", cfg.Server.Port)
	}
	location, ok := cfg.warningLocations["server.port"]
	if !ok || location.File != basePath || location.Line != 2 {
		t.Fatalf("server.port source = %+v, want %s:2", location, basePath)
	}
}
