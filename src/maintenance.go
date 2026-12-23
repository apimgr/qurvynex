// --maintenance command handling. See AI.md PART 8 "Server Binary
// Commands". Backup/restore, operator token management, PGP management,
// and update are dispatched to their PART-specific implementations; other
// actions are dispatched to their PART-specific implementations.
package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/svcmgr"
)

// maintenanceOptions carries the resolved runtime state the implemented
// maintenance actions need. Paths come from the startup resolution so
// backup/restore use exactly the directories the running server would.
type maintenanceOptions struct {
	paths paths.Paths
	// arg is the optional positional argument: the backup filename for
	// `backup`, the archive to restore for `restore`.
	arg string
	// args is every positional argument, needed by the `update` alias,
	// whose own subcommand takes an argument of its own
	// (`--maintenance update branch beta`).
	args        []string
	includeSSL  bool
	includeData bool
}

// argAt returns args[i], or "" when there is no such positional argument.
func argAt(args []string, i int) string {
	if i >= len(args) {
		return ""
	}
	return args[i]
}

// runMaintenance dispatches --maintenance COMMAND [ARG] and returns the
// process exit code.
func runMaintenance(binaryName, command string, opts maintenanceOptions) int {
	switch command {
	case "", "help", "--help", "-h":
		output := cliTF("cli.maintenance.help", map[string]string{"binary_name": binaryName}) + "\n\nExit Codes (0 success, 1 error, 2 usage; the codes above 2 this command can return):\n65  invalid input data              66  input not found\n69  service unavailable             74  I/O error\n75  temporary failure, retry        77  permission denied\n78  configuration cannot be used\n"
		if _, err := fmt.Fprint(os.Stdout, output); err != nil {
			return reportOutputWriteFailure(err)
		}
		return 0
	case "backup":
		if action := argAt(opts.args, 0); action == "list" {
			return runBackupList(binaryName, opts.paths)
		} else if action == "delete" {
			return runBackupDelete(binaryName, opts.paths, argAt(opts.args, 1))
		} else if action == "test" {
			return runBackupTest(binaryName, opts.paths, argAt(opts.args, 1))
		}
		return runBackupCreate(binaryName, opts.paths, opts.arg, opts.includeSSL, opts.includeData)
	case "restore":
		return runBackupRestore(binaryName, opts.paths, opts.arg)
	case "pgp":
		return runPGP(binaryName, opts.paths, opts.args)
	case "token":
		return runTokenMaintenance(binaryName, opts.paths, opts.args)
	case "update":
		// AI.md PART 22: `--maintenance update [cmd]` is an alias for
		// `--update [cmd]`, with the same subcommands and the same
		// default (`yes`) when none is given.
		return runUpdate(binaryName, opts.paths, argAt(opts.args, 0), argAt(opts.args, 1))
	case "mode":
		return runModeMaintenance(binaryName, opts.paths, argAt(opts.args, 0))
	case "setup":
		return runSetupMaintenance(binaryName, opts.paths)
	case "secret":
		return runSecretMaintenance(binaryName, opts.paths, opts.args)
	case "security":
		return runSecurityReportMaintenance(binaryName, opts.paths, opts.args)
	case "scheduler":
		if argAt(opts.args, 0) != "history" || argAt(opts.args, 1) == "" || len(opts.args) != 2 {
			fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.id_required", map[string]string{"binary_name": binaryName, "command": "history"}))
			return 2
		}
		return runSchedulerHistoryMaintenance(binaryName, opts.paths, argAt(opts.args, 1))
	case "tor":
		return runTor(binaryName, opts.paths, opts.args)
	case "email":
		return runEmail(binaryName, opts.paths, argAt(opts.args, 0), argAt(opts.args, 1))
	case "data":
		return runDataMaintenance(binaryName, opts.paths, opts.args)
	case "compliance":
		if argAt(opts.args, 0) != "report" || len(opts.args) != 1 {
			fmt.Fprintln(os.Stderr, cliTF("cli.maintenance.compliance_usage", map[string]string{"binary_name": binaryName}))
			return 2
		}
		return runComplianceReport(binaryName, opts.paths)
	}

	fmt.Fprintln(os.Stderr, cliTF("cli.maintenance.unknown", map[string]string{"binary_name": binaryName, "command": command}))
	return 1
}

func maintenanceStartedElevated() bool {
	return svcmgr.IsElevated() || paths.StartedElevated()
}

func runModeMaintenance(binaryName string, p paths.Paths, value string) int {
	if value != "production" && value != "development" && value != "debug" {
		fmt.Fprintln(os.Stderr, cliTF("cli.maintenance.mode_invalid", map[string]string{"binary_name": binaryName}))
		return 2
	}
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := authorizeModeMaintenance(cfg.Server.Token); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Fprintln(os.Stderr, cliT("cli.maintenance.mode_warning"))
	cfg.Server.Mode = value
	if err := config.Save(p.ConfigFile, cfg); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.maintenance.mode_set", map[string]string{"mode": value}))); code != ExitOK {
		return code
	}
	return 0
}

func authorizeModeMaintenance(operatorToken string) error {
	if maintenanceStartedElevated() {
		return nil
	}
	current, err := user.Current()
	if err != nil || current.Username != paths.InternalName {
		return fmt.Errorf("mode changes require root/administrator or the service account")
	}
	entered, err := promptPassword(cliT("cli.prompt.operator_token"))
	if err != nil || operatorToken == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(entered)), []byte(operatorToken)) != 1 {
		return fmt.Errorf("operator authorization failed")
	}
	return nil
}

func runSetupMaintenance(binaryName string, p paths.Paths) int {
	configInfo, statErr := os.Stat(p.ConfigFile)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": statErr.Error()}))
		return 1
	}
	firstRun := errors.Is(statErr, os.ErrNotExist)
	if !firstRun && !configInfo.Mode().IsRegular() {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "server.yml is not a regular file"}))
		return 1
	}
	if !firstRun && !maintenanceStartedElevated() {
		fmt.Fprintln(os.Stderr, cliT("cli.maintenance.setup_done"))
		return 1
	}
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	tokenGenerated, err := config.EnsureToken(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	keyGenerated, err := config.EnsureEncryptionKey(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if firstRun || tokenGenerated || keyGenerated {
		if err := config.Save(p.ConfigFile, cfg); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.maintenance.setup_initialized"))); code != ExitOK {
			return code
		}
		return 0
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.maintenance.setup_recovery"))); code != ExitOK {
		return code
	}
	return 0
}

func authorizeMaintenance(binaryName, operatorToken string) error {
	if maintenanceStartedElevated() {
		return nil
	}
	entered, err := promptPassword(cliT("cli.prompt.operator_token"))
	if err != nil {
		return fmt.Errorf("operator authorization failed")
	}
	if operatorToken == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(entered)), []byte(operatorToken)) != 1 {
		return fmt.Errorf("operator authorization failed")
	}
	return nil
}
