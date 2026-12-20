package updater

import "errors"

// serviceName is the frozen `{internal_name}` used for the systemd unit,
// the rc.d script, and the Windows service (AI.md PART 24). plistName is
// the derived macOS bundle id, `io.github.{project_org}.{internal_name}`.
const (
	serviceName = "qurvynex"
	plistName   = "io.github." + repoOwner + "." + serviceName
)

// ErrNoSupervisor means the install has no service manager to restart it;
// the one-shot attempt marker remains for the next manual start.
var ErrNoSupervisor = errors.New("updater: no service supervisor is installed")

// Restart brings the freshly installed binary into service from inside the
// running process, per AI.md PART 22 "Update Flow" step 5. A supervised
// process is handed back to its service manager (which starts the new
// binary); an unsupervised one re-executes itself in place.
func Restart() error {
	if UnderServiceManager() {
		return RestartService()
	}
	return restartSelf()
}

// RestartService restarts the installed service through the platform's
// service manager, per AI.md PART 22 "Service-Aware Update". It is also
// the path a CLI `--update yes` takes when it updated the binary of a
// server that is running as a separate process.
func RestartService() error {
	return restartService()
}

// WindowsServiceInstall reports whether this host has the system Windows
// service registered; other platforms always return false.
func WindowsServiceInstall() bool { return windowsServiceInstall() }

// StopUpdateService stops the registered Windows service before replacing
// its executable. It is a no-op for other install types and platforms.
func StopUpdateService() error { return stopUpdateService() }

// StartUpdateService starts the registered Windows service after replacement.
func StartUpdateService() error { return startUpdateService() }

// UnderServiceManager reports whether this process was started by the
// platform's service manager rather than run directly from a shell.
func UnderServiceManager() bool {
	return underServiceManager()
}
