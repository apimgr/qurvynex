package svcmgr

import (
	"strings"
	"testing"
)

// templateParams is a fixed parameter set so the rendered templates are
// deterministic.
func templateParams() Params {
	return Params{
		InternalName: "qurvynex",
		InternalOrg:  "apimgr",
		ProjectName:  "qurvynex",
		ProjectOrg:   "apimgr",
		AppName:      "Qurvynex",
		BinaryPath:   "/usr/local/bin/qurvynex",
		ConfigDir:    "/etc/apimgr/qurvynex",
		DataDir:      "/var/lib/apimgr/qurvynex",
		DBDir:        "/var/lib/apimgr/qurvynex/db",
		CacheDir:     "/var/cache/apimgr/qurvynex",
		LogDir:       "/var/log/apimgr/qurvynex",
		BackupDir:    "/var/lib/apimgr/qurvynex/backups",
		PIDFile:      "/var/run/apimgr/qurvynex/qurvynex.pid",
	}
}

// mustContain asserts every fragment is present in the rendered output.
func mustContain(t *testing.T, name, out string, fragments []string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(out, fragment) {
			t.Errorf("%s is missing %q\ngot:\n%s", name, fragment, out)
		}
	}
}

func TestPlistName(t *testing.T) {
	// PART 24 "launchd (macOS)": io.github.{project_org}.{internal_name}.
	if got, want := templateParams().PlistName(), "io.github.apimgr.qurvynex"; got != want {
		t.Errorf("PlistName() = %q, want %q", got, want)
	}
}

func TestSystemdUnit(t *testing.T) {
	out := systemdUnit(templateParams())
	mustContain(t, "systemd unit", out, []string{
		"[Unit]",
		"Description=qurvynex service",
		"After=network-online.target",
		"Wants=network-online.target",
		"[Service]",
		"Type=simple",
		"ExecStart=/usr/local/bin/qurvynex",
		"Restart=on-failure",
		"RestartSec=5",
		"StandardOutput=journal",
		"StandardError=journal",
		"ProtectSystem=true",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"ExecStartPre=+/usr/bin/install -d -m 0755 /etc/apimgr/qurvynex /var/lib/apimgr/qurvynex /var/lib/apimgr/qurvynex/db /var/cache/apimgr/qurvynex /var/log/apimgr/qurvynex /var/lib/apimgr/qurvynex/backups /var/run/apimgr/qurvynex",
		"ReadWritePaths=-/etc/apimgr/qurvynex",
		"ReadWritePaths=-/var/lib/apimgr/qurvynex",
		"ReadWritePaths=-/var/lib/apimgr/qurvynex/db",
		"ReadWritePaths=-/var/cache/apimgr/qurvynex",
		"ReadWritePaths=-/var/log/apimgr/qurvynex",
		"ReadWritePaths=-/var/lib/apimgr/qurvynex/backups",
		"ReadWritePaths=-/var/run/apimgr/qurvynex",
		"ReadWritePaths=-/mnt/Backups/apimgr/qurvynex",
		"ReadWritePaths=-/usr/local/bin",
		"[Install]",
		"WantedBy=multi-user.target",
	})
}

// TestSystemdUnitUserLevel covers the PART 23 user-service fallback: a
// --user unit belongs to default.target, not multi-user.target.
func TestSystemdUnitUserLevel(t *testing.T) {
	p := templateParams()
	p.UserLevel = true
	out := systemdUnit(p)
	if !strings.Contains(out, "WantedBy=default.target") {
		t.Errorf("user unit missing WantedBy=default.target\ngot:\n%s", out)
	}
	if strings.Contains(out, "multi-user.target") {
		t.Errorf("user unit wrongly targets multi-user.target\ngot:\n%s", out)
	}
	if !strings.Contains(out, "ExecStartPre=/usr/bin/install -d -m 0700") || strings.Contains(out, "ExecStartPre=+") {
		t.Errorf("user unit must create its own directories without the system-unit privilege prefix\ngot:\n%s", out)
	}
}

func TestOpenRCScript(t *testing.T) {
	out := openrcScript(templateParams())
	mustContain(t, "OpenRC script", out, []string{
		"#!/sbin/openrc-run",
		`name="qurvynex"`,
		`description="Qurvynex"`,
		`command="/usr/local/bin/qurvynex"`,
		"No command_user: the binary starts as root and drops privileges after setup.",
		`pidfile="/var/run/apimgr-qurvynex.pid"`,
		`retry="SIGTERM/60/SIGKILL/5"`,
		"command_background=true",
		`output_log="/var/log/apimgr/qurvynex/server.log"`,
		`error_log="/var/log/apimgr/qurvynex/error.log"`,
		"depend() {",
		"need net",
		"after firewall",
		"use dns logger",
		"start_pre() {",
		"checkpath -d -m 0755 /var/run/apimgr",
		"checkpath -d -m 0755 /var/log/apimgr",
		"checkpath -d -m 0755 -o qurvynex:qurvynex /var/run/apimgr/qurvynex",
	})
	if strings.Contains(out, "command_user=") {
		t.Errorf("OpenRC service must start as root and let the binary drop privileges\ngot:\n%s", out)
	}
}

func TestSysVinitScript(t *testing.T) {
	out := sysvinitScript(templateParams())
	mustContain(t, "SysVinit script", out, []string{
		"#!/bin/sh",
		"### BEGIN INIT INFO",
		"# Provides:          qurvynex",
		"# Default-Start:     2 3 4 5",
		"# Default-Stop:      0 1 6",
		"### END INIT INFO",
		"NAME=qurvynex",
		"DAEMON=/usr/local/bin/qurvynex",
		"DAEMON_USER=qurvynex",
		"PIDFILE=/var/run/apimgr-qurvynex.pid",
		"LOGFILE=/var/log/apimgr/qurvynex/server.log",
		"start-stop-daemon --start",
		"start-stop-daemon --stop",
		"--pidfile $PIDFILE --exec $DAEMON",
		"Usage: $0 {start|stop|restart|status}",
	})
	if strings.Contains(out, "--chuid") || strings.Contains(out, "dirname $PIDFILE") {
		t.Fatalf("SysVinit script must run the binary elevated and keep the supervisor PID path shared:\n%s", out)
	}
}

func TestRunitScripts(t *testing.T) {
	p := templateParams()
	mustContain(t, "runit run", runitRunScript(p), []string{
		"#!/bin/sh",
		"exec /usr/local/bin/qurvynex 2>&1",
	})
	mustContain(t, "runit log/run", runitLogRunScript(p), []string{
		"#!/bin/sh",
		"exec svlogd -tt /var/log/apimgr/qurvynex",
	})
}

func TestS6Scripts(t *testing.T) {
	p := templateParams()
	mustContain(t, "s6 run", s6RunScript(p), []string{"#!/bin/sh", "exec /usr/local/bin/qurvynex 2>&1"})
	mustContain(t, "s6 log/run", s6LogRunScript(p), []string{"#!/bin/sh", "exec s6-log n10 s1000000 /var/log/apimgr/qurvynex"})
}

func TestRCdScript(t *testing.T) {
	out := rcdScript(templateParams())
	mustContain(t, "rc.d script", out, []string{
		"#!/bin/sh",
		"# PROVIDE: qurvynex",
		"# REQUIRE: NETWORKING",
		"# KEYWORD: shutdown",
		". /etc/rc.subr",
		`name="qurvynex"`,
		`rcvar="qurvynex_enable"`,
		`command="/usr/local/bin/qurvynex"`,
		"load_rc_config $name",
		`run_rc_command "$1"`,
	})
}

func TestLaunchdPlist(t *testing.T) {
	out := launchdPlist(templateParams())
	mustContain(t, "launchd plist", out, []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		`<plist version="1.0">`,
		"<key>Label</key>",
		"<string>io.github.apimgr.qurvynex</string>",
		"<key>ProgramArguments</key>",
		"<string>/usr/local/bin/qurvynex</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
		"<string>/var/log/apimgr/qurvynex/stdout.log</string>",
		"<string>/var/log/apimgr/qurvynex/stderr.log</string>",
		"</plist>",
	})
	// PART 23: the daemon starts as root and drops privileges itself, so
	// the plist must not pin a UserName.
	if strings.Contains(out, "<key>UserName</key>") {
		t.Error("plist wrongly sets UserName")
	}
}

// TestTemplatesEndWithNewline keeps every generated file conforming to
// the single-trailing-newline rule.
func TestTemplatesEndWithNewline(t *testing.T) {
	p := templateParams()
	rendered := map[string]string{
		"systemd":  systemdUnit(p),
		"openrc":   openrcScript(p),
		"sysvinit": sysvinitScript(p),
		"runit":    runitRunScript(p),
		"runitlog": runitLogRunScript(p),
		"rcd":      rcdScript(p),
		"launchd":  launchdPlist(p),
	}
	for name, out := range rendered {
		if !strings.HasSuffix(out, "\n") || strings.HasSuffix(out, "\n\n") {
			t.Errorf("%s template does not end with exactly one newline", name)
		}
	}
}
