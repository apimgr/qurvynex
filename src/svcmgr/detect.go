// Init-system detection. See AI.md PART 23 "Service Installation Logic"
// step 1 and PART 24's per-manager "Installation path" / "Detection"
// notes. Detection follows the running host init, not installed tools.
package svcmgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// InitSystem identifies a detected platform service manager.
type InitSystem string

// The service managers PART 24 requires support for.
const (
	Systemd        InitSystem = "systemd"
	OpenRC         InitSystem = "openrc"
	SysVinit       InitSystem = "sysvinit"
	Runit          InitSystem = "runit"
	S6             InitSystem = "s6"
	RCd            InitSystem = "rcd"
	Launchd        InitSystem = "launchd"
	WindowsService InitSystem = "windows"
	UnknownInit    InitSystem = "unknown"
)

// probe abstracts the PATH and filesystem lookups the detection rules
// depend on, so those rules are testable without a live init system.
type probe struct {
	goos           string
	lookPath       func(string) (string, error)
	exists         func(string) bool
	processRunning func(string) bool
}

// hostProbe probes the real machine.
func hostProbe() probe {
	return probe{
		goos:     runtime.GOOS,
		lookPath: exec.LookPath,
		processRunning: func(name string) bool {
			return s6ScanProcess(name) != "" || exec.Command("pgrep", "-x", name).Run() == nil
		},
		exists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
	}
}

// has reports whether a binary is on PATH.
func (p probe) has(name string) bool {
	if p.lookPath == nil {
		return false
	}
	_, err := p.lookPath(name)
	return err == nil
}

// Detect returns the service manager for the running host.
func Detect() InitSystem {
	return hostProbe().detect()
}

// DetectName returns the detected service manager as a display string.
func DetectName() string {
	return string(Detect())
}

// detect implements PART 23's host-init detection order.
func (p probe) detect() InitSystem {
	switch p.goos {
	case "darwin":
		return Launchd
	case "windows":
		return WindowsService
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return RCd
	}

	if p.exists("/run/systemd/system") {
		return Systemd
	}
	if p.exists("/sbin/openrc-run") && p.exists("/run/openrc") {
		return OpenRC
	}
	if p.exists("/etc/runit") || p.has("sv") {
		return Runit
	}
	if p.has("s6-svc") && p.processRunning != nil && p.processRunning("s6-svscan") {
		return S6
	}
	if p.exists("/etc/init.d") &&
		(p.has("update-rc.d") || p.has("chkconfig")) {
		return SysVinit
	}
	return UnknownInit
}

func s6ScanProcess(name string) string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
		if len(args) == 0 || filepath.Base(args[0]) != name {
			continue
		}
		for _, arg := range args[1:] {
			if filepath.IsAbs(arg) {
				return arg
			}
		}
		return "/run/service"
	}
	return ""
}

func s6Scandir() string {
	if path := s6ScanProcess("s6-svscan"); path != "" {
		return path
	}
	return "/run/service"
}
