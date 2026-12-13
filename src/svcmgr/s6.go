// s6 service manager. See AI.md PART 24 "s6 (Linux)" for service files,
// the active scan directory, and control commands.
package svcmgr

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type s6Manager struct {
	p Params
}

func (m *s6Manager) Name() string { return string(S6) }

func (m *s6Manager) scanDir() string {
	if m.p.Scandir != "" {
		return m.p.Scandir
	}
	return s6Scandir()
}

func (m *s6Manager) serviceDir() string {
	root := m.p.S6ServiceRoot
	if root == "" {
		root = "/etc/s6/sv"
	}
	return filepath.Join(root, m.p.InternalName)
}

func (m *s6Manager) activeLink() string {
	return filepath.Join(m.scanDir(), m.p.InternalName)
}

func (m *s6Manager) Files() []string {
	return []string{m.serviceDir(), m.activeLink()}
}

func (m *s6Manager) Install() error {
	if err := writeFile(filepath.Join(m.serviceDir(), "run"), s6RunScript(m.p), 0o755); err != nil {
		return err
	}
	return writeFile(filepath.Join(m.serviceDir(), "log", "run"), s6LogRunScript(m.p), 0o755)
}

func (m *s6Manager) Remove() error {
	return removeFiles(m.activeLink(), m.serviceDir())
}

func (m *s6Manager) Enable() error {
	if !fileExists(filepath.Join(m.serviceDir(), "run")) {
		return fmt.Errorf("service: s6 definition %s is not installed", m.serviceDir())
	}
	link := m.activeLink()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return fmt.Errorf("service: create s6 scan directory: %w", err)
	}
	if info, err := os.Lstat(link); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("service: s6 activation path %s is not a symlink", link)
		}
		target, err := os.Readlink(link)
		if err != nil {
			return fmt.Errorf("service: read s6 activation link: %w", err)
		}
		if target != m.serviceDir() {
			return fmt.Errorf("service: s6 activation path %s points to another definition", link)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("service: inspect s6 activation path: %w", err)
	} else if err := os.Symlink(m.serviceDir(), link); err != nil {
		return fmt.Errorf("service: activate s6 service: %w", err)
	}
	return run("s6-svscanctl", "-a", m.scanDir())
}

func (m *s6Manager) Disable() error {
	if m.Status().State == "running" {
		if err := run("s6-svc", "-d", m.activeLink()); err != nil {
			return fmt.Errorf("service: stop s6 service before disable: %w", err)
		}
	}
	if err := removeFiles(m.activeLink()); err != nil {
		return err
	}
	return run("s6-svscanctl", "-a", m.scanDir())
}

func (m *s6Manager) Start() error   { return run("s6-svc", "-u", m.activeLink()) }
func (m *s6Manager) Stop() error    { return run("s6-svc", "-d", m.activeLink()) }
func (m *s6Manager) Restart() error { return run("s6-svc", "-r", m.activeLink()) }
func (m *s6Manager) Reload() error  { return run("s6-svc", "-h", m.activeLink()) }

func (m *s6Manager) Status() Status {
	st := Status{Installed: fileExists(filepath.Join(m.serviceDir(), "run")), State: "stopped"}
	if !st.Installed {
		return st
	}
	info, err := os.Lstat(m.activeLink())
	st.AutoStart = err == nil && info.Mode()&os.ModeSymlink != 0
	if st.AutoStart {
		if output, err := runOutput("s6-svstat", m.activeLink()); err == nil {
			fields := strings.Fields(output)
			if len(fields) > 0 && fields[0] == "up" {
				st.State = "running"
				for i, field := range fields {
					if field == "(pid" && i+1 < len(fields) {
						pidText := strings.TrimSuffix(fields[i+1], ")")
						if pid, err := strconv.Atoi(pidText); err == nil && pid > 0 {
							st.PID = pid
						}
					}
				}
			}
		}
	} else {
		st.State = "disabled"
	}
	return st
}
