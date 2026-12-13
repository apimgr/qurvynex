// System service account management. See AI.md PART 23 "System User
// Requirements", "UID/GID Selection Logic", "Reserved/Well-Known UIDs",
// "Platform-Specific Commands", "macOS Service Account", and "Windows
// Service Account".
//
// Default rule (PART 23 "Platform-Specific Commands"): always create and
// use a dedicated service user/group. The documented exception — a
// project explicitly approved in IDEA.md to run permanently as
// root/Administrator — does not apply here: this project's IDEA.md
// contains no such approval, so the dedicated-account default stands.
package svcmgr

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// reservedIDs lists UIDs/GIDs used by well-known services across distros.
// NEVER use these even if they appear available on the current system.
// Transcribed from AI.md PART 23 "Go Implementation".
var reservedIDs = map[int]bool{
	// nobody
	65534: true,
	// systemd-*, docker
	999: true, 998: true, 997: true, 996: true, 995: true,
	// systemd-*, kvm
	994: true, 993: true, 992: true, 991: true, 990: true,
	// sgx, pipewire, colord
	989: true, 988: true, 987: true, 986: true, 985: true,
	// avahi, rtkit, saned
	984: true, 983: true, 982: true, 981: true, 980: true,
	// Database and common services (101-110, 170-179)
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

// safeIDRange returns the inclusive [low, high] system ID range for an
// OS: 200-899 everywhere (PART 23 "UID/GID Selection Logic"), narrowed to
// 200-399 on macOS (PART 23 "macOS UID/GID Ranges").
func safeIDRange(goos string) (low, high int) {
	if goos == "darwin" {
		return 200, 399
	}
	return 200, 899
}

// idLookup abstracts the passwd/group lookups so the selection logic is
// testable without touching the host's user database.
type idLookup struct {
	uidTaken func(int) bool
	gidTaken func(int) bool
}

// hostIDLookup queries the real system databases.
func hostIDLookup() idLookup {
	return idLookup{
		uidTaken: func(id int) bool {
			_, err := user.LookupId(strconv.Itoa(id))
			return err == nil
		},
		gidTaken: func(id int) bool {
			_, err := user.LookupGroupId(strconv.Itoa(id))
			return err == nil
		},
	}
}

// findAvailableSystemID implements PART 23's selection logic: walk down
// from the top of the OS's safe range, skip reserved IDs, and return the
// first value where BOTH the UID and the GID are free — the UID and GID
// must be the same number.
func findAvailableSystemID(goos string, lookup idLookup) (int, error) {
	low, high := safeIDRange(goos)
	for id := high; id >= low; id-- {
		if reservedIDs[id] {
			continue
		}
		if lookup.uidTaken(id) {
			continue
		}
		if lookup.gidTaken(id) {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("service: no available UID/GID in safe range %d-%d", low, high)
}

// FindAvailableSystemID returns a free matching UID/GID on this host.
func FindAvailableSystemID() (int, error) {
	return findAvailableSystemID(runtime.GOOS, hostIDLookup())
}

// nologinShell returns the first no-login shell that exists on this host,
// per PART 23 "System User Requirements" (/sbin/nologin or
// /usr/sbin/nologin).
func nologinShell() string {
	for _, shell := range []string{"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"} {
		if fileExists(shell) {
			return shell
		}
	}
	return "/sbin/nologin"
}

// AccountExists reports whether the service account is already present.
func AccountExists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

// LegacyMacOSAccountName reports the old underscore-prefixed account when it
// exists. Startup preserves that account and SetRuntimeOwnership transfers
// the managed application paths to the canonical account once.
func LegacyMacOSAccountName(name string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	legacy := "_" + name
	if AccountExists(legacy) {
		return legacy
	}
	return ""
}

// accountMarker is the file recording that this binary created the
// service account, so --service --uninstall only deletes a user it owns
// (PART 23 "Service Uninstall Logic" step 5, "if created by server").
func accountMarker(p Params) string {
	return filepath.Join(p.DataDir, ".service-account")
}

// ownsServiceAccount reports whether the marker records this binary as
// the creator of the service account named in Params.
func ownsServiceAccount(p Params) bool {
	if p.DataDir == "" {
		return false
	}
	data, err := os.ReadFile(accountMarker(p))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == p.InternalName
}

// CreateServiceAccount creates the dedicated {internal_name} system
// user and group with matching UID/GID, a no-login shell, no password,
// and the data directory as its home. It is idempotent: an existing
// account is reused and its UID returned.
//
// Windows needs no account at all — the service runs as its Virtual
// Service Account (NT SERVICE\{internal_name}), created and managed by
// Windows when the service is installed.
func CreateServiceAccount(p Params) (int, error) {
	if runtime.GOOS == "windows" {
		return 0, nil
	}
	if u, err := user.Lookup(p.InternalName); err == nil {
		id, err := validateReusableAccount(u.Uid, u.Gid, accountShell(u.Username))
		if err != nil {
			return 0, fmt.Errorf("service: existing account %s is not reusable: %w", p.InternalName, err)
		}
		return id, nil
	}

	id, err := FindAvailableSystemID()
	if err != nil {
		return 0, err
	}

	// PART 23 "System User Requirements": the account home is the data
	// directory, and account creation must not create that directory.
	home := p.DataDir
	if home == "" {
		home = p.ConfigDir
	}

	if err := createAccount(p, id, home); err != nil {
		return 0, err
	}
	if p.DataDir != "" {
		if err := os.MkdirAll(p.DataDir, 0o755); err != nil {
			return 0, fmt.Errorf("service: create data directory for account marker: %w", err)
		}
		if err := os.WriteFile(accountMarker(p), []byte(p.InternalName+"\n"), 0o600); err != nil {
			return 0, fmt.Errorf("service: record created service account: %w", err)
		}
	}
	return id, nil
}

func validateReusableAccount(uidText, gidText, shell string) (int, error) {
	uid, err := strconv.Atoi(uidText)
	if err != nil {
		return 0, fmt.Errorf("non-numeric UID %q", uidText)
	}
	gid, err := strconv.Atoi(gidText)
	if err != nil {
		return 0, fmt.Errorf("non-numeric primary GID %q", gidText)
	}
	if uid < 1 || uid > 999 || gid < 1 || gid > 999 {
		return 0, fmt.Errorf("UID/GID must each be in 1-999 (uid=%d gid=%d)", uid, gid)
	}
	if shell == "/bin/false" || shell == "/usr/bin/false" || shell == "/sbin/nologin" || shell == "/usr/sbin/nologin" {
		return uid, nil
	}
	return 0, fmt.Errorf("login shell %q is not permitted", shell)
}

func accountShell(name string) string {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return ""
		}
		fields := strings.Fields(string(out))
		if len(fields) == 2 && fields[0] == "UserShell:" {
			return fields[1]
		}
		return ""
	}
	paths := []string{"/etc/passwd"}
	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" || runtime.GOOS == "dragonfly" {
		paths = append([]string{"/etc/master.passwd"}, paths...)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			fields := strings.Split(scanner.Text(), ":")
			if len(fields) >= 7 && fields[0] == name {
				return fields[6]
			}
		}
	}
	if hasBinary("getent") {
		output, err := exec.Command("getent", "passwd", name).Output()
		if err == nil {
			fields := strings.Split(strings.TrimSpace(string(output)), ":")
			if len(fields) >= 7 && fields[0] == name {
				return fields[6]
			}
		}
	}
	return ""
}

// createAccount runs the per-OS account creation commands from PART 23
// "Platform-Specific Commands", "macOS Service Account", and the FreeBSD
// block.
func createAccount(p Params, id int, home string) error {
	name := p.InternalName
	gecos := name + " service account"

	switch runtime.GOOS {
	case "darwin":
		return createDarwinAccount(name, id, home)
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		if err := run("pw", "groupadd", "-n", name, "-g", strconv.Itoa(id)); err != nil {
			return err
		}
		return run("pw", "useradd", "-n", name, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id),
			"-d", home, "-s", nologinShell(), "-c", gecos)
	default:
		commands, err := linuxAccountCommands(name, id, home, nologinShell(), gecos, exec.LookPath)
		if err != nil {
			return err
		}
		for _, command := range commands {
			if command[0] == "groupdel" || command[0] == "delgroup" {
				if _, err := user.LookupGroup(name); err != nil {
					continue
				}
			}
			if err := run(command[0], command[1:]...); err != nil {
				return err
			}
		}
		return nil
	}
}

func linuxAccountCommands(name string, id int, home, shell, gecos string, lookPath func(string) (string, error)) ([][]string, error) {
	idText := strconv.Itoa(id)
	if _, groupErr := lookPath("groupadd"); groupErr == nil {
		if _, userErr := lookPath("useradd"); userErr == nil {
			return [][]string{
				{"groupadd", "--system", "--gid", idText, name},
				{"useradd", "--system", "--uid", idText, "--gid", idText, "--home-dir", home, "--no-create-home", "--shell", shell, "--comment", gecos, name},
			}, nil
		}
	}
	if _, groupErr := lookPath("addgroup"); groupErr == nil {
		if _, userErr := lookPath("adduser"); userErr == nil {
			return [][]string{
				{"addgroup", "-S", "-g", idText, name},
				{"adduser", "-S", "-D", "-H", "-u", idText, "-G", name, "-h", home, "-s", shell, "-g", gecos, name},
			}, nil
		}
	}
	return nil, fmt.Errorf("service: no supported account tools found (need groupadd/useradd or addgroup/adduser)")
}

// createDarwinAccount runs the dscl sequence from PART 23 "macOS Service
// Account" verbatim, including IsHidden so the account never appears on
// the login window.
func createDarwinAccount(name string, id int, home string) error {
	idStr := strconv.Itoa(id)
	commands := [][]string{
		// Create group
		{"dscl", ".", "-create", "/Groups/" + name},
		{"dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", idStr},
		{"dscl", ".", "-create", "/Groups/" + name, "Password", "*"},
		// Create user
		{"dscl", ".", "-create", "/Users/" + name},
		{"dscl", ".", "-create", "/Users/" + name, "UniqueID", idStr},
		{"dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", idStr},
		{"dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", "/Users/" + name, "RealName", name + " service account"},
		{"dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", home},
		{"dscl", ".", "-create", "/Users/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name, "IsHidden", "1"},
	}
	for _, cmd := range commands {
		if err := run(cmd[0], cmd[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// DeleteServiceAccount removes the dedicated user and group created by
// CreateServiceAccount (PART 23 "Service Uninstall Logic" step 5).
// Windows Virtual Service Accounts are removed by Windows together with
// the service, so there is nothing to delete there.
func DeleteServiceAccount(name string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if !AccountExists(name) {
		return nil
	}

	switch runtime.GOOS {
	case "darwin":
		if err := run("dscl", ".", "-delete", "/Users/"+name); err != nil {
			return err
		}
		if _, err := user.LookupGroup(name); err == nil {
			if err := run("dscl", ".", "-delete", "/Groups/"+name); err != nil {
				return err
			}
		}
		return nil
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		if err := run("pw", "userdel", "-n", name); err != nil {
			return err
		}
		if _, err := user.LookupGroup(name); err == nil {
			if err := run("pw", "groupdel", "-n", name); err != nil {
				return err
			}
		}
		return nil
	default:
		commands, err := linuxAccountRemovalCommands(name, exec.LookPath)
		if err != nil {
			return err
		}
		return removeLinuxServiceAccount(name, commands, func(group string) bool {
			_, lookupErr := user.LookupGroup(group)
			return lookupErr == nil
		}, run)
	}
}

func removeLinuxServiceAccount(name string, commands [][]string, groupExists func(string) bool, runCommand func(string, ...string) error) error {
	for _, command := range commands {
		if command[0] == "groupdel" || command[0] == "delgroup" {
			if !groupExists(name) {
				continue
			}
		}
		if err := runCommand(command[0], command[1:]...); err != nil {
			if (command[0] == "groupdel" || command[0] == "delgroup") && !groupExists(name) {
				continue
			}
			return err
		}
	}
	return nil
}

func linuxAccountRemovalCommands(name string, lookPath func(string) (string, error)) ([][]string, error) {
	if _, userErr := lookPath("userdel"); userErr == nil {
		if _, groupErr := lookPath("groupdel"); groupErr == nil {
			return [][]string{{"userdel", name}, {"groupdel", name}}, nil
		}
	}
	if _, userErr := lookPath("deluser"); userErr == nil {
		if _, groupErr := lookPath("delgroup"); groupErr == nil {
			return [][]string{{"deluser", name}, {"delgroup", name}}, nil
		}
	}
	return nil, fmt.Errorf("service: no supported account removal tools found (need userdel/groupdel or deluser/delgroup)")
}
