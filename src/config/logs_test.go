package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPeekAuditLogGroupReadsOnlyLogsDropIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	serverYAML := []byte("server:\n  logs:\n    audit:\n      group: ignored-group\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), serverYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	logsYAML := []byte("server:\n  logs:\n    audit:\n      group: audit-readers\n")
	if err := os.WriteFile(filepath.Join(dir, "yaml.d", "logs.yml"), logsYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := PeekAuditLogGroup(dir)
	if err != nil || got != "audit-readers" {
		t.Fatalf("PeekAuditLogGroup() = %q, %v; want audit-readers", got, err)
	}
}

func TestPeekAuditLogGroupMalformedOrMissingIsUnset(t *testing.T) {
	dir := t.TempDir()
	if got, err := PeekAuditLogGroup(dir); err != nil || got != "" {
		t.Fatalf("missing group = %q, %v; want unset", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "yaml.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "yaml.d", "logs.yml"), []byte("server: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := PeekAuditLogGroup(dir); err != nil || got != "" {
		t.Fatalf("malformed group = %q, %v; want unset", got, err)
	}
}

func TestValidAuditLogFilename(t *testing.T) {
	for _, value := range []string{"audit.log", "Audit_2-final.log", "a"} {
		if !ValidAuditLogFilename(value) {
			t.Errorf("ValidAuditLogFilename(%q) = false", value)
		}
	}
	for _, value := range []string{"", "../audit.log", ".audit.log", "a/b", strings.Repeat("a", 65), "bad name", "server.log", "ACCESS.LOG", "private.anchor"} {
		if ValidAuditLogFilename(value) {
			t.Errorf("ValidAuditLogFilename(%q) = true", value)
		}
	}
}
