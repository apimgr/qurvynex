package config

import (
	"path/filepath"
	"strings"
)

// PeekAuditLogGroup reads only server.logs.audit.group from the merged
// server configuration for the pre-drop permission setup.
func PeekAuditLogGroup(configDir string) (string, error) {
	group, _, err := PeekAuditLogSettings(configDir)
	return group, err
}

// ValidAuditLogFilename accepts a single safe file name, never a path.
func ValidAuditLogFilename(value string) bool {
	if len(value) < 1 || len(value) > 64 || !isASCIIAlphaNumeric(value[0]) {
		return false
	}
	if strings.HasSuffix(strings.ToLower(value), ".anchor") {
		return false
	}
	for _, reserved := range []string{"server.log", "access.log", "error.log", "security.log", "debug.log"} {
		if strings.EqualFold(value, reserved) {
			return false
		}
	}
	for _, r := range value {
		if !isASCIIAlphaNumeric(byte(r)) && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// AuditLogFilename reads the merged early-read setting and returns its safe filename.
func AuditLogFilename(configDir string) string {
	_, filename, err := PeekAuditLogSettings(configDir)
	if err == nil && ValidAuditLogFilename(filename) {
		return filename
	}
	return "audit.log"
}

func isASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}

// PeekAuditLogSettings reads only audit permission settings before drop privileges.
func PeekAuditLogSettings(configDir string) (string, string, error) {
	probe := peekServerStartupProbe(filepath.Join(configDir, "server.yml"))
	group, filename := "", ""
	if probe.Server.Logs.Audit.Group != nil {
		group = strings.TrimSpace(*probe.Server.Logs.Audit.Group)
	}
	if probe.Server.Logs.Audit.Filename != nil {
		filename = strings.TrimSpace(*probe.Server.Logs.Audit.Filename)
	}
	return group, filename, nil
}
