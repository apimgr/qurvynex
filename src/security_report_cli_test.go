package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/paths"
)

func TestSecurityReportUpdateAcceptsSeverity(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report test database: %v", err)
		}
	})
	report := db.SecurityReport{TrackingID: "sec_0123456789abcdef", ReceivedAt: time.Now().UTC(), Severity: "low", Component: "api", Sealed: "ciphertext"}
	if err := db.InsertSecurityReport(context.Background(), store, report); err != nil {
		t.Fatal(err)
	}
	projectPaths := paths.Paths{Logs: t.TempDir()}
	cfg := config.Default("")
	cfg.Server.Logs.Security.Format = "text"
	if code := runSecurityReportUpdate("shortner", projectPaths, cfg, store, context.Background(), []string{report.TrackingID, "--severity", "CRITICAL", "--cve", "CVE-2026-1234"}); code != 0 {
		t.Fatalf("runSecurityReportUpdate() = %d, want 0", code)
	}
	updated, err := db.GetSecurityReport(context.Background(), store, report.TrackingID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Severity != "critical" || updated.CVEID != "CVE-2026-1234" {
		t.Fatalf("updated severity/CVE ID = %q/%q, want critical/CVE-2026-1234", updated.Severity, updated.CVEID)
	}
	logData, err := os.ReadFile(filepath.Join(projectPaths.Logs, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(logData), "{") || !strings.Contains(string(logData), "security.report_updated") || !strings.Contains(string(logData), "tracking_id="+report.TrackingID) || !strings.Contains(string(logData), "cve_id=CVE-2026-1234") {
		t.Fatalf("security report update log = %q, want configured text format with tracking id", logData)
	}
	if strings.Contains(string(logData), "ENCRYPTED") {
		t.Fatalf("security report update log contains report content: %q", logData)
	}
}

func TestSecurityReportExportWritesCiphertextWithRestrictedMode(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report test database: %v", err)
		}
	})
	report := db.SecurityReport{TrackingID: "sec_0123456789abcdef", ReceivedAt: time.Now().UTC(), Severity: "low", Component: "api", Sealed: "ENCRYPTED-MESSAGE"}
	if err := db.InsertSecurityReport(context.Background(), store, report); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "report.asc")
	logDir := t.TempDir()
	cfg := config.Default("")
	cfg.Server.Logs.Security.Format = "text"
	if code := runSecurityReportExport("shortner", paths.Paths{Logs: logDir}, cfg, store, report.TrackingID, output); code != 0 {
		t.Fatalf("export code = %d", code)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "ENCRYPTED-MESSAGE" {
		t.Fatalf("output = %q", data)
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	logData, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(logData), "{") || !strings.Contains(string(logData), "security.report_exported tracking_id="+report.TrackingID) {
		t.Fatalf("security report export log = %q, want configured text format with tracking id", logData)
	}
	if strings.Contains(string(logData), "ENCRYPTED-MESSAGE") {
		t.Fatalf("security report export log contains encrypted report content: %q", logData)
	}
}

func TestSecurityReportUpdateRejectsMalformedCVEID(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "server.db"), db.DefaultPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security report test database: %v", err)
		}
	})
	report := db.SecurityReport{TrackingID: "sec_0123456789abcdef", ReceivedAt: time.Now().UTC(), Severity: "low", Component: "api", Sealed: "ciphertext"}
	if err := db.InsertSecurityReport(context.Background(), store, report); err != nil {
		t.Fatal(err)
	}
	code := runSecurityReportUpdate("shortner", paths.Paths{Logs: t.TempDir()}, config.Default(""), store, context.Background(), []string{report.TrackingID, "--cve", "CVE-2026-12"})
	if code != 2 {
		t.Fatalf("malformed CVE update code = %d, want usage exit 2", code)
	}
	unchanged, err := db.GetSecurityReport(context.Background(), store, report.TrackingID)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.CVEID != "" {
		t.Fatalf("malformed CVE update stored %q", unchanged.CVEID)
	}
}
