package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/apimgr/qurvynex/src/notify"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/pgp"
	"github.com/apimgr/qurvynex/src/security"
)

func runSecurityReportMaintenance(binaryName string, p paths.Paths, args []string) int {
	if len(args) == 0 {
		return securityReportUsage(binaryName)
	}
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return securityReportError(binaryName, err)
	}
	if err := authorizeMaintenance(binaryName, cfg.Server.Token); err != nil {
		return securityReportError(binaryName, err)
	}
	if err := paths.EnsureDir(p.DB); err != nil {
		return securityReportError(binaryName, err)
	}
	sqlDB, err := db.Open(filepath.Join(p.DB, "server.db"), db.DefaultPool(), nil)
	if err != nil {
		return securityReportError(binaryName, err)
	}
	defer func() { reportCleanupError(binaryName, "close maintenance database", sqlDB.Close()) }()
	ctx := context.Background()
	switch args[0] {
	case "list":
		status := ""
		if len(args) == 3 && args[1] == "--status" {
			status = args[2]
		} else if len(args) != 1 {
			return securityReportUsage(binaryName)
		}
		if status != "" && !db.IsSecurityReportStatus(status) {
			fmt.Fprintln(os.Stderr, cliTF("cli.security.security_invalid_status", map[string]string{"binary_name": binaryName, "status": status}))
			return 2
		}
		reports, err := db.ListSecurityReports(ctx, sqlDB, status)
		if err != nil {
			return securityReportError(binaryName, err)
		}
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.security.security_list_header"))); code != ExitOK {
			return code
		}
		for _, rep := range reports {
			if code := writeCommandOutput(fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\n", rep.TrackingID, rep.Status, rep.Severity, rep.Component, rep.ReceivedAt.Format(time.RFC3339), rep.UpdatedAt.Format(time.RFC3339))); code != ExitOK {
				return code
			}
		}
		return 0
	case "show":
		if len(args) != 2 {
			return securityReportUsage(binaryName)
		}
		rep, err := db.GetSecurityReport(ctx, sqlDB, args[1])
		if err != nil {
			return securityReportError(binaryName, err)
		}
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.security.security_details", map[string]string{"tracking_id": rep.TrackingID, "status": rep.Status, "severity": rep.Severity, "component": rep.Component, "created": rep.ReceivedAt.Format(time.RFC3339), "updated": rep.UpdatedAt.Format(time.RFC3339), "comment": rep.Comments, "disclosure": formatDisclosureDate(rep.DisclosureAt)}))); code != ExitOK {
			return code
		}
		return 0
	case "export":
		if len(args) != 4 || args[2] != "--output" || strings.TrimSpace(args[3]) == "" {
			return securityReportUsage(binaryName)
		}
		output := args[3]
		return runSecurityReportExport(binaryName, p, cfg, sqlDB, args[1], output)
	case "update":
		return runSecurityReportUpdate(binaryName, p, cfg, sqlDB, ctx, args[1:])
	default:
		return securityReportUsage(binaryName)
	}
}

func runSecurityReportExport(binaryName string, p paths.Paths, cfg *config.Config, sqlDB db.Handle, trackingID, output string) int {
	rep, err := db.GetSecurityReport(context.Background(), sqlDB, trackingID)
	if err != nil {
		return securityReportError(binaryName, err)
	}
	message := []byte(rep.Sealed)
	if len(message) == 0 {
		message = rep.BodyEnc
	}
	if len(message) == 0 {
		return securityReportError(binaryName, fmt.Errorf("encrypted report message is unavailable"))
	}
	var dst io.Writer = os.Stdout
	var file *os.File
	if output != "-" {
		file, err = os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return securityReportError(binaryName, err)
		}
		dst = file
	}
	if _, err := dst.Write(message); err != nil {
		if file != nil {
			_ = file.Close()
		}
		return securityReportError(binaryName, err)
	}
	if file != nil {
		if err := file.Close(); err != nil {
			return securityReportError(binaryName, err)
		}
	}
	if err := writeSecurityReportExportAudit(p.Logs, securityLogKind(cfg), trackingID, time.Now()); err != nil {
		return securityReportError(binaryName, err)
	}
	return 0
}

func writeSecurityReportExportAudit(logDir string, kind config.LogKind, trackingID string, now time.Time) (resultErr error) {
	if err := paths.EnsureDir(logDir); err != nil {
		return err
	}
	logger, err := applog.Open(filepath.Join(logDir, "security.log"), applog.LevelInfo)
	if err != nil {
		return err
	}
	if err := logger.SetRotationPolicy(kind.Rotate, kind.Keep, kind.Compress); err != nil {
		_ = logger.Close()
		return err
	}
	defer func() {
		if err := logger.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close security audit log: %w", err))
		}
	}()
	return logger.WriteLine(applog.LevelWarn, applog.FormatSecurityFields(kind.Format, now, "security.report_exported", map[string]string{"tracking_id": trackingID}))
}

func runSecurityReportUpdate(binaryName string, p paths.Paths, cfg *config.Config, sqlDB db.Handle, ctx context.Context, args []string) int {
	if len(args) == 0 {
		return securityReportUsage(binaryName)
	}
	id := args[0]
	update := db.SecurityReportUpdate{}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		value := ""
		if strings.HasPrefix(arg, "--status=") {
			update.Status = stringPointer(strings.TrimPrefix(arg, "--status="))
			continue
		}
		if strings.HasPrefix(arg, "--comment=") {
			update.Comments = stringPointer(strings.TrimPrefix(arg, "--comment="))
			continue
		}
		if strings.HasPrefix(arg, "--disclosure-date=") {
			value = strings.TrimPrefix(arg, "--disclosure-date=")
			date, err := parseSecurityDisclosureDate(value)
			if err != nil {
				return securityReportError(binaryName, err)
			}
			update.DisclosureAt = date
			continue
		}
		if strings.HasPrefix(arg, "--severity=") {
			update.Severity = stringPointer(strings.ToLower(strings.TrimPrefix(arg, "--severity=")))
			continue
		}
		if strings.HasPrefix(arg, "--cve=") {
			value := strings.TrimPrefix(arg, "--cve=")
			if !db.IsSecurityReportCVEID(value) {
				return securityReportUsage(binaryName)
			}
			update.CVEID = stringPointer(value)
			continue
		}
		if arg != "--status" && arg != "--comment" && arg != "--disclosure-date" && arg != "--severity" && arg != "--cve" {
			return securityReportUsage(binaryName)
		}
		if i+1 >= len(args) {
			return securityReportUsage(binaryName)
		}
		i++
		switch arg {
		case "--status":
			update.Status = stringPointer(args[i])
		case "--comment":
			update.Comments = stringPointer(args[i])
		case "--disclosure-date":
			date, err := parseSecurityDisclosureDate(args[i])
			if err != nil {
				return securityReportError(binaryName, err)
			}
			update.DisclosureAt = date
		case "--severity":
			update.Severity = stringPointer(strings.ToLower(args[i]))
		case "--cve":
			if !db.IsSecurityReportCVEID(args[i]) {
				return securityReportUsage(binaryName)
			}
			update.CVEID = stringPointer(args[i])
		}
	}
	now := time.Now().UTC()
	previous, err := db.GetSecurityReport(ctx, sqlDB, id)
	if err != nil {
		return securityReportError(binaryName, err)
	}
	rep, oldStatus, err := db.UpdateSecurityReport(ctx, sqlDB, id, update, now)
	if err != nil {
		return securityReportError(binaryName, err)
	}
	cveChanged := update.CVEID != nil && previous.CVEID != rep.CVEID
	cveIDForLog := ""
	if cveChanged {
		cveIDForLog = rep.CVEID
	}
	if cveChanged {
		sendSecurityReportStatusNotice(cfg, p, rep, rep.CVEID)
	} else if oldStatus != rep.Status {
		sendSecurityReportStatusNotice(cfg, p, rep, "")
	}
	if err := writeSecurityReportAudit(p.Logs, securityLogKind(cfg), id, oldStatus, rep.Status, cveIDForLog, now); err != nil {
		return securityReportError(binaryName, err)
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.security.security_updated", map[string]string{"tracking_id": rep.TrackingID, "status": rep.Status}))); code != ExitOK {
		return code
	}
	return 0
}

func sendSecurityReportStatusNotice(cfg *config.Config, p paths.Paths, rep *db.SecurityReport, cveID string) {
	if cfg == nil || rep == nil || len(rep.ContactEnc) == 0 {
		return
	}
	key, err := config.DecodeEncryptionKey(cfg)
	if err != nil {
		return
	}
	plain, err := security.Open(key, string(rep.ContactEnc))
	if err != nil {
		return
	}
	var contact struct {
		Email string `json:"email"`
		GPG   string `json:"gpg"`
	}
	if err := json.Unmarshal(plain, &contact); err != nil || strings.TrimSpace(contact.Email) == "" {
		return
	}
	store := notify.NewStore(p.Config)
	tmpl, err := store.Load(notify.EventSecurityReportStatus)
	if err != nil && tmpl.Name == "" {
		return
	}
	if err != nil {
		log.Printf("notify: template %s: %v", notify.EventSecurityReportStatus, err)
	}
	status := rep.Status
	if cveID != "" {
		status += "\nCVE ID: " + cveID
	}
	subject, body := tmpl.RenderLanguage(rep.ResearcherLanguage, map[string]string{
		"app_name":    appName(cfg),
		"tracking_id": rep.TrackingID,
		"status":      status,
	})
	if contact.GPG != "" {
		recipients, err := pgp.ParsePublic(contact.GPG)
		if err != nil {
			return
		}
		message, err := pgp.EncryptArmored(recipients, []byte(body))
		if err != nil {
			return
		}
		body = message
	}
	host := fqdn.GetDisplayHost(internalName, mode.IsAppModeDev())
	n := newNotifier(cfg, p, host)
	if !n.Startup(host).Enabled {
		return
	}
	_ = n.SendRaw([]string{contact.Email}, subject, body)
}

func stringPointer(value string) *string { return &value }

func securityReportUsage(binaryName string) int {
	fmt.Fprintln(os.Stderr, cliTF("cli.security.security_usage", map[string]string{"binary_name": binaryName}))
	return 2
}

func securityReportError(binaryName string, err error) int {
	fmt.Fprintln(os.Stderr, cliTF("cli.security.error", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	return 1
}

func formatDisclosureDate(value time.Time) string {
	if value.IsZero() {
		return cliT("common.none")
	}
	return value.UTC().Format("2006-01-02")
}

func securityLogKind(cfg *config.Config) config.LogKind {
	if cfg == nil {
		return config.Default("").Server.Logs.Security
	}
	if kind, ok := cfg.Server.Logs.EffectiveLogKind("security"); ok {
		return kind
	}
	return config.Default("").Server.Logs.Security
}

func writeSecurityReportAudit(logDir string, kind config.LogKind, trackingID, oldStatus, newStatus, cveID string, now time.Time) (resultErr error) {
	if err := paths.EnsureDir(logDir); err != nil {
		return err
	}
	logger, err := applog.Open(filepath.Join(logDir, "security.log"), applog.LevelInfo)
	if err != nil {
		return err
	}
	if err := logger.SetRotationPolicy(kind.Rotate, kind.Keep, kind.Compress); err != nil {
		_ = logger.Close()
		return err
	}
	defer func() {
		if err := logger.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close security audit log: %w", err))
		}
	}()
	fields := map[string]string{
		"tracking_id": trackingID,
		"old_status":  oldStatus,
		"new_status":  newStatus,
	}
	if cveID != "" {
		fields["cve_id"] = cveID
	}
	return logger.WriteLine(applog.LevelWarn, applog.FormatSecurityFields(kind.Format, now, "security.report_updated", fields))
}

// parseSecurityDisclosureDate accepts only the CLI's documented ISO date shape.
func parseSecurityDisclosureDate(value string) (*time.Time, error) {
	if strings.TrimSpace(value) != value || value == "" {
		return nil, fmt.Errorf("disclosure date must use YYYY-MM-DD")
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return nil, fmt.Errorf("disclosure date must use YYYY-MM-DD")
	}
	return &parsed, nil
}
