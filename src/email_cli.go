// The `email` subcommand: AI.md PART 17 "Email Template Configuration"
// ("Use `{project_name} email test` to send a test email and verify
// configuration") plus the template management the same PART defines for
// the editor — list, preview with sample data, validate, and reset-to-
// default. The notification machinery itself lives in src/notify.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/mode"
	"github.com/apimgr/qurvynex/src/notify"
	"github.com/apimgr/qurvynex/src/paths"
)

// runEmail dispatches `email [COMMAND] [ARG]` and returns the process exit
// code: 0 on success, 1 on failure, 2 on a usage error.
func runEmail(binaryName string, p paths.Paths, command, arg string) int {
	switch command {
	case "", "help", "--help", "-h":
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.help", map[string]string{"binary_name": binaryName}))); code != ExitOK {
			return code
		}
		return 0
	case "test":
		return runEmailTest(binaryName, p, arg)
	case "list":
		return runEmailList(binaryName, p)
	case "preview":
		return runEmailPreview(binaryName, p, arg)
	case "validate":
		return runEmailValidate(binaryName, p, arg)
	case "reset":
		return runEmailReset(binaryName, p, arg)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.email.unknown_command", map[string]string{"binary_name": binaryName, "command": command}))
		return 2
	}
}

// emailCLIContext loads the config and builds the notifier the email
// subcommands share.
func emailCLIContext(p paths.Paths) (*config.Config, *notify.Notifier, error) {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return nil, nil, err
	}
	// AI.md PART 17 "Environment Variable Priority" applies to the CLI too:
	// an operator testing SMTP_HOST must be testing the server they set.
	config.ApplySMTPEnv(cfg)
	return cfg, newNotifier(cfg, p, fqdn.GetDisplayHost(internalName, mode.IsAppModeDev())), nil
}

// runEmailTest implements AI.md PART 17 "Send Test Email": it requires
// working SMTP, sends sample data with a `[TEST]` subject prefix, and
// writes an audit entry.
func runEmailTest(binaryName string, p paths.Paths, arg string) int {
	cfg, n, err := emailCLIContext(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	to := strings.TrimSpace(arg)
	if to == "" {
		to = strings.TrimSpace(cfg.Server.Notifications.Email.ReplyTo)
	}
	if to == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.email.no_recipient", map[string]string{"binary_name": binaryName}))
		return 2
	}

	// The startup probe is what turns "a host is configured" into "a host
	// answers"; without it a test send would fail on a stale config.
	n.Startup(fqdn.GetDisplayHost(internalName, mode.IsAppModeDev()))
	if !n.Enabled() {
		fmt.Fprintln(os.Stderr, cliTF("cli.email.no_smtp", map[string]string{"binary_name": binaryName}))
		return 1
	}

	subject, err := n.SendTest(to)
	result := applog.ResultSuccess
	if err != nil {
		result = applog.ResultFailure
	}
	auditEmailTest(p, to, subject, result, err)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.sent", map[string]string{"recipient": to, "server": n.SMTPAddress()}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.subject", map[string]string{"subject": subject}))); code != ExitOK {
		return code
	}
	return 0
}

// auditEmailTest records the test send. A test email leaves the server and
// reaches a human, so AI.md PART 17 requires it in the audit log; the
// recipient is operator-supplied, never visitor PII.
func auditEmailTest(p paths.Paths, to, subject string, result applog.Result, sendErr error) {
	audit, err := applog.NewAuditLogger(filepath.Join(p.Logs, config.AuditLogFilename(p.Config)))
	if err != nil {
		return
	}
	defer func() { reportCleanupError(filepath.Base(os.Args[0]), "close email audit log", audit.Close()) }()

	details := map[string]any{"recipient": to, "subject": subject}
	if sendErr != nil {
		details["error"] = sendErr.Error()
	}
	_ = audit.Write(applog.Entry{
		Time:     time.Now().UTC(),
		Event:    "email.test_sent",
		Category: "config",
		Severity: applog.SeverityInfo,
		Details:  details,
		Result:   result,
	})
}

// runEmailList prints every template with its source, per AI.md PART 17
// "Template Storage" (custom wins, otherwise the embedded default).
func runEmailList(binaryName string, p paths.Paths) int {
	_, n, err := emailCLIContext(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	store := n.Store()
	for _, name := range notify.EventNames() {
		source := cliT("cli.email.default")
		if store.IsCustom(name) {
			source = cliTF("cli.email.custom", map[string]string{"path": store.CustomPath(name)})
		}
		if code := writeCommandOutput(fmt.Sprintf("  %-22s %s\n", name, source)); code != ExitOK {
			return code
		}
	}
	return 0
}

// runEmailPreview renders a template with the sample data AI.md PART 17
// "Sample Data for Preview" defines.
func runEmailPreview(binaryName string, p paths.Paths, name string) int {
	if name == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.email.preview_required", map[string]string{"binary_name": binaryName}))
		return 2
	}
	_, n, err := emailCLIContext(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	subject, body, err := n.Preview(name, notify.SampleVariables(name))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.subject_body", map[string]string{"subject": subject, "body": body}))); code != ExitOK {
		return code
	}
	return 0
}

// runEmailValidate runs AI.md PART 17 "Template Validation" over one or
// every template, reporting errors and non-blocking warnings.
func runEmailValidate(binaryName string, p paths.Paths, name string) int {
	_, n, err := emailCLIContext(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	names := notify.EventNames()
	if name != "" {
		names = []string{name}
	}

	failed := false
	for _, tmpl := range names {
		raw, _, err := n.Store().Raw(tmpl)
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			failed = true
			continue
		}
		v := notify.ValidateRaw(tmpl, raw)
		for _, msg := range v.Errors {
			fmt.Fprintln(os.Stderr, cliTF("cli.email.validation_error", map[string]string{"template": tmpl, "error": msg}))
			failed = true
		}
		for _, msg := range v.Warnings {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.validation_warning", map[string]string{"template": tmpl, "warning": msg}))); code != ExitOK {
				return code
			}
		}
		if v.OK() && len(v.Warnings) == 0 {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.validation_ok", map[string]string{"template": tmpl}))); code != ExitOK {
				return code
			}
		}
	}
	if failed {
		return 1
	}
	return 0
}

// knownTemplate reports whether name is one of the AI.md PART 17 event
// templates. Reset takes a filesystem path from operator input, so the
// name is matched against the known set rather than merely sanitized.
func knownTemplate(name string) bool {
	for _, known := range notify.EventNames() {
		if known == name {
			return true
		}
	}
	return false
}

// runEmailReset deletes a custom override, per AI.md PART 17 "Reset to
// default → delete custom file".
func runEmailReset(binaryName string, p paths.Paths, name string) int {
	if name == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.email.reset_required", map[string]string{"binary_name": binaryName}))
		return 2
	}
	if !knownTemplate(name) {
		fmt.Fprintln(os.Stderr, cliTF("cli.email.unknown_template", map[string]string{"binary_name": binaryName, "template": name}))
		return 1
	}
	_, n, err := emailCLIContext(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := n.Store().Reset(name); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.email.reset_done", map[string]string{"template": name}))); code != ExitOK {
		return code
	}
	return 0
}
