// --service command handling. See AI.md PART 23 "PRIVILEGE ESCALATION &
// SERVICE" for the install/uninstall/disable logic, the confirmation
// prompt, and the "Service Help Output" block reproduced below, and
// PART 24 "SERVICE SUPPORT" for the per-init-system templates. The
// platform work itself lives in src/svcmgr.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/apimgr/qurvynex/src/common/pidfile"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/svcmgr"
)

// projectOrg is the user-facing organization from IDEA.md "Project
// variables"; it backs the systemd Documentation= URL and the derived
// macOS plist name (io.github.{project_org}.{internal_name}).
const projectOrg = "apimgr"

// appName is the human-readable application name from IDEA.md.
const serviceAppName = "Qurvynex"

// detectServiceManager returns the service manager currently supervising
// this process, used to decide daemonization behavior (see
// shouldDaemonize). It answers "who started me", which is a different
// question from src/svcmgr's Detect(), which answers "what would I
// install into".
func detectServiceManager() string {
	ppid := os.Getppid()

	if ppid == 1 {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			return "systemd"
		}
	}
	if os.Getenv("INVOCATION_ID") != "" {
		return "systemd"
	}
	if os.Getenv("RC_SVCNAME") != "" {
		return "openrc"
	}
	if ppid == 1 {
		if _, err := os.Stat("/run/openrc"); err == nil {
			return "openrc"
		}
	}
	if os.Getenv("SVDIR") != "" {
		return "runit"
	}
	if os.Getenv("S6_LOGGING") != "" {
		return "s6"
	}

	if runtime.GOOS == "darwin" && ppid == 1 {
		return "launchd"
	}

	if ppid == 1 {
		if _, err := os.Stat("/etc/init.d"); err == nil {
			if _, err := os.Stat("/run/systemd/system"); os.IsNotExist(err) {
				return "sysv"
			}
		}
	}

	if ppid == 1 {
		if _, err := os.Stat("/etc/rc.subr"); err == nil {
			return "rcd"
		}
	}

	if pidfile.IsContainer() {
		return "container"
	}

	return "manual"
}

// serviceParams builds the src/svcmgr parameters from the resolved
// runtime paths and the frozen project identifiers.
func serviceParams(p paths.Paths) svcmgr.Params {
	binary := p.Binary
	if exe, err := os.Executable(); err == nil && exe != "" {
		binary = exe
	}
	return svcmgr.Params{
		InternalName: paths.InternalName,
		InternalOrg:  paths.InternalOrg,
		ProjectName:  paths.ProjectName,
		ProjectOrg:   projectOrg,
		AppName:      serviceAppName,
		BinaryPath:   binary,
		ConfigDir:    p.Config,
		DataDir:      p.Data,
		DBDir:        p.DB,
		CacheDir:     p.Cache,
		LogDir:       p.Logs,
		BackupDir:    p.Backup,
		PIDFile:      p.PIDFile,
		// PART 23 "Service Installation Logic" step 2: select the user
		// manager only where the platform defines a user-service path.
		UserLevel: !svcmgr.IsElevated() && svcmgr.UserServiceSupported(svcmgr.Detect()),
	}
}

// printServiceHelp writes the PART 23 help block followed by the real
// detected status.
func printServiceHelp(p paths.Paths) int {
	var output strings.Builder
	fmt.Fprintln(&output, cliT("cli.service.help"))
	status := cliTF("cli.service.not_installed", map[string]string{"state": cliT("cli.service.stopped"), "auto_start": cliT("cli.service.disabled")})

	params := serviceParams(p)
	mgr, err := svcmgr.New(params)
	if err != nil {
		fmt.Fprintln(&output, status)
		fmt.Fprintln(&output, "\nExit Codes (0 success, 1 error, 2 usage; the codes above 2 this command can return):")
		fmt.Fprintln(&output, "69  service manager unavailable     77  permission denied")
		if _, writeErr := fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": paths.ProjectName, "error": err.Error()})); writeErr != nil {
			return 74
		}
		if _, writeErr := fmt.Fprint(os.Stdout, output.String()); writeErr != nil {
			return reportOutputWriteFailure(writeErr)
		}
		return 0
	}

	st := mgr.Status()
	installed := cliT("cli.service.not_installed_value")
	if st.Installed {
		installed = cliT("cli.service.installed_value")
	}
	autoStart := cliT("cli.service.disabled")
	if st.AutoStart {
		autoStart = cliT("cli.service.enabled")
	}
	fmt.Fprintln(&output, cliTF("cli.service.service_line", map[string]string{"value": installed}))
	state := st.State
	if state == "running" || state == "stopped" || state == "disabled" {
		state = cliT("cli.service." + state)
	}
	fmt.Fprintln(&output, cliTF("cli.service.state_line", map[string]string{"value": state}))
	fmt.Fprintln(&output, cliTF("cli.service.auto_start_line", map[string]string{"value": autoStart}))
	if st.PID > 0 {
		fmt.Fprintln(&output, cliTF("cli.service.pid_line", map[string]string{"pid": fmt.Sprint(st.PID)}))
	}
	fmt.Fprintln(&output, "\n"+cliTF("cli.service.manager_line", map[string]string{"manager": mgr.Name()}))
	fmt.Fprintln(&output, "\nExit Codes (0 success, 1 error, 2 usage; the codes above 2 this command can return):")
	fmt.Fprintln(&output, "69  service manager unavailable     77  permission denied")
	if _, err := fmt.Fprint(os.Stdout, output.String()); err != nil {
		return reportOutputWriteFailure(err)
	}
	return 0
}

// serviceNeedsPrivilege reports whether the string is a real --service
// command. System-service operations need root/Administrator; operations
// routed to a supported user-service manager do not (AI.md PART 5
// "Commands Requiring Escalation"); --help is handled before this point.
func serviceNeedsPrivilege(command string) bool {
	switch command {
	case "--install", "--uninstall", "--disable", "start", "stop", "restart", "reload":
		return true
	default:
		return false
	}
}

// ensureServicePrivilege implements PART 5 "Smart escalation flow": do
// nothing when already elevated, inform (never prompt) when the user
// cannot escalate, and otherwise ask before re-executing elevated.
// It returns true when the caller should continue in this process.
func ensureServicePrivilege(binaryName string, userLevel bool) (bool, int) {
	if svcmgr.IsElevated() || userLevel {
		return true, 0
	}
	action := "Service management"

	if !svcmgr.CanEscalate() {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": (&svcmgr.NoEscalationError{Action: action}).Error()}))
		return false, 1
	}
	if runtime.GOOS == "windows" && !svcmgr.WindowsInteractiveDesktop() {
		answer, err := promptLine(cliT("cli.prompt.windows_runas"))
		if err != nil || !isAffirmative(answer) {
			fmt.Fprintln(os.Stderr, cliT("cli.service.runas_declined"))
			return false, 1
		}
		account, err := promptLine(cliT("cli.prompt.windows_runas_account"))
		if err != nil || strings.TrimSpace(account) == "" {
			fmt.Fprintln(os.Stderr, cliT("cli.service.runas_declined"))
			return false, 1
		}
		if err := svcmgr.ExecElevatedWithRunas(os.Args[1:], account); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return false, 1
		}
		return false, 0
	}

	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.prompt.admin_required", map[string]string{"action": action}))); code != ExitOK {
		return false, code
	}
	answer, err := promptLine(cliT("cli.prompt.elevate"))
	if err != nil && answer == "" {
		fmt.Fprintln(os.Stderr, cliT("cli.service.escalation_declined"))
		return false, 1
	}
	if answer != "" && !isAffirmative(answer) {
		fmt.Fprintln(os.Stderr, cliT("cli.service.escalation_declined"))
		return false, 1
	}

	if err := svcmgr.ExecElevated(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return false, 1
	}
	return false, 0
}

// runService dispatches --service COMMAND and returns the process exit
// code.
func runService(binaryName string, p paths.Paths, command string) int {
	switch command {
	case "", "help", "--help", "-h", "status":
		return printServiceHelp(p)
	}

	// Reject an unknown verb before touching the host, so a typo never
	// triggers an escalation prompt or an init-system probe.
	if !serviceNeedsPrivilege(command) {
		fmt.Fprintln(os.Stderr, cliTF("cli.service.unknown", map[string]string{"binary_name": binaryName, "command": command}))
		return 1
	}
	if command == "--install" && !svcmgr.IsElevated() && !svcmgr.UserServiceSupported(svcmgr.Detect()) {
		if _, err := fmt.Fprintln(os.Stdout, cliTF("cli.no_user_service", map[string]string{"command": binaryName + " --daemon"})); err != nil {
			return reportOutputWriteFailure(err)
		}
		return 0
	}

	params := serviceParams(p)

	// A user-level fallback install never needs escalation; a system one
	// always does.
	proceed, code := ensureServicePrivilege(binaryName, params.UserLevel)
	if !proceed {
		return code
	}

	// PART 23 "Service Uninstall Logic": confirm before anything else
	// happens — the prompt precedes even the init-system probe.
	if command == "--uninstall" && !confirmUninstall(binaryName) {
		return 1
	}

	mgr, err := svcmgr.New(params)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	switch command {
	case "start":
		return serviceAction(binaryName, "started", mgr.Start)
	case "stop":
		return serviceAction(binaryName, "stopped", mgr.Stop)
	case "restart":
		return serviceAction(binaryName, "restarted", mgr.Restart)
	case "reload":
		return serviceAction(binaryName, "reloaded", mgr.Reload)
	case "--install":
		return runServiceInstall(binaryName, mgr, params)
	case "--disable":
		return runServiceDisable(binaryName, mgr)
	case "--uninstall":
		return runServiceUninstall(binaryName, mgr, params)
	}
	return 1
}

// serviceAction runs one service-manager verb and reports the outcome.
func serviceAction(binaryName, pastTense string, action func() error) int {
	if err := action(); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	key := map[string]string{"started": "cli.service.started", "stopped": "cli.service.stopped_action", "restarted": "cli.service.restarted", "reloaded": "cli.service.reloaded"}[pastTense]
	if code := writeCommandOutput(fmt.Sprintln(cliT(key))); code != ExitOK {
		return code
	}
	return 0
}

// runServiceInstall performs PART 23 "Service Installation Logic": prepare
// the system account and runtime paths before writing service files, then
// enable auto-start and start the service.
func runServiceInstall(binaryName string, mgr svcmgr.Manager, params svcmgr.Params) int {
	if !params.UserLevel {
		uid, err := svcmgr.CreateServiceAccount(params)
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		for _, dir := range []string{params.ConfigDir, params.DataDir, params.CacheDir, params.LogDir, params.BackupDir, params.DBDir} {
			if dir == "" {
				continue
			}
			if err := paths.EnsureDir(dir); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		if err := paths.EnsurePIDFile(params.PIDFile); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if err := svcmgr.SetRuntimeOwnership(params, uid); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	} else {
		for _, dir := range []string{params.ConfigDir, params.DataDir, params.CacheDir, params.LogDir, params.BackupDir, params.DBDir} {
			if dir == "" {
				continue
			}
			if err := paths.EnsureDir(dir); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		if err := paths.EnsurePIDFile(params.PIDFile); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if err := svcmgr.EnforceRuntimeModes(params, false); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	if err := svcmgr.Install(mgr); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	scope := "system"
	if params.UserLevel {
		scope = "user"
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.service.installed", map[string]string{"scope": cliTF("cli.service.scope."+scope, nil), "manager": mgr.Name(), "name": params.InternalName}))); code != ExitOK {
		return code
	}
	for _, file := range mgr.Files() {
		if code := writeCommandOutput(fmt.Sprintln("  " + file)); code != ExitOK {
			return code
		}
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.service.enabled_started"))); code != ExitOK {
		return code
	}
	return 0
}

// runServiceDisable performs PART 23 "Service Disable Logic": stop and
// disable only — the service file, config, data, and user all stay.
func runServiceDisable(binaryName string, mgr svcmgr.Manager) int {
	if err := svcmgr.Disable(mgr); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.service.disabled_kept"))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.prompt.reenable_service"))); code != ExitOK {
		return code
	}
	return 0
}

// confirmUninstall asks the mandatory PART 23 confirmation question and
// reports whether the operator agreed. Anything other than an explicit
// yes cancels.
func confirmUninstall(binaryName string) bool {
	answer, err := promptLine(cliT("cli.prompt.uninstall"))
	if err != nil || !isAffirmative(answer) {
		fmt.Fprintln(os.Stderr, cliT("cli.service.uninstall_cancelled"))
		return false
	}
	return true
}

// runServiceUninstall performs PART 23 "Service Uninstall Logic" steps
// 1-6. The confirmation gate has already been passed by this point.
func runServiceUninstall(binaryName string, mgr svcmgr.Manager, params svcmgr.Params) int {
	result, err := svcmgr.Uninstall(mgr, params)
	for _, path := range result.RemovedPaths {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.service.removed_path", map[string]string{"path": path}))); code != ExitOK {
			return code
		}
	}
	if result.RemovedUser {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.service.removed_user", map[string]string{"name": result.UserName}))); code != ExitOK {
			return code
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.service.uninstalled", map[string]string{"path": params.BinaryPath}))); code != ExitOK {
		return code
	}
	return 0
}
