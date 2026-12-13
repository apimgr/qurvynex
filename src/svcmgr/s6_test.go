package svcmgr

import (
	"os"
	"path/filepath"
	"testing"
)

func TestS6InstallEnableDisableAndRemove(t *testing.T) {
	root := t.TempDir()
	p := templateParams()
	p.Scandir = filepath.Join(root, "scan")
	p.S6ServiceRoot = filepath.Join(root, "definitions")
	m := &s6Manager{p: p}
	recorder := &recorder{}
	recorder.install(t)

	if err := m.Install(); err != nil {
		t.Fatalf("Install: %v", err)
	}
	for _, path := range []string{filepath.Join(m.serviceDir(), "run"), filepath.Join(m.serviceDir(), "log", "run")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Errorf("mode for %s = %o, want 755", path, info.Mode().Perm())
		}
	}
	if err := m.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	target, err := os.Readlink(m.activeLink())
	if err != nil || target != m.serviceDir() {
		t.Fatalf("active link target = %q, %v; want %q", target, err, m.serviceDir())
	}
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, err := os.Lstat(m.activeLink()); !os.IsNotExist(err) {
		t.Errorf("active link remains after disable: %v", err)
	}
	if err := m.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(m.serviceDir()); !os.IsNotExist(err) {
		t.Errorf("service definition remains after remove: %v", err)
	}
	if !recorder.ran("s6-svscanctl -a " + p.Scandir) {
		t.Errorf("commands = %v, want scan notification", recorder.commands)
	}
}

func TestS6StatusParsesPID(t *testing.T) {
	root := t.TempDir()
	p := templateParams()
	p.Scandir = filepath.Join(root, "scan")
	p.S6ServiceRoot = filepath.Join(root, "definitions")
	m := &s6Manager{p: p}
	if err := writeFile(filepath.Join(m.serviceDir(), "run"), "#!/bin/sh\n", 0o755); err != nil {
		t.Fatalf("write run: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.activeLink()), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Symlink(m.serviceDir(), m.activeLink()); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	recorder := &recorder{output: map[string]string{"s6-svstat " + m.activeLink(): "up (pid 1234) 5 seconds"}}
	recorder.install(t)
	status := m.Status()
	if !status.Installed || !status.AutoStart || status.State != "running" || status.PID != 1234 {
		t.Fatalf("Status() = %+v", status)
	}
}
