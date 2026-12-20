package svcmgr

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// takenSet builds an idLookup where the listed IDs are already in use.
func takenSet(ids ...int) idLookup {
	taken := map[int]bool{}
	for _, id := range ids {
		taken[id] = true
	}
	return idLookup{
		uidTaken: func(id int) bool { return taken[id] },
		gidTaken: func(id int) bool { return taken[id] },
	}
}

func TestSafeIDRange(t *testing.T) {
	// AI.md PART 23 "macOS UID/GID Ranges".
	if low, high := safeIDRange("darwin"); low != 200 || high != 399 {
		t.Errorf("safeIDRange(darwin) = %d-%d, want 200-399", low, high)
	}
	// AI.md PART 23 "UID/GID Selection Logic".
	for _, goos := range []string{"linux", "freebsd", "openbsd"} {
		if low, high := safeIDRange(goos); low != 200 || high != 899 {
			t.Errorf("safeIDRange(%s) = %d-%d, want 200-899", goos, low, high)
		}
	}
}

func TestFindAvailableSystemIDPicksTopOfRange(t *testing.T) {
	got, err := findAvailableSystemID("linux", takenSet())
	if err != nil {
		t.Fatalf("findAvailableSystemID: %v", err)
	}
	if got != 899 {
		t.Errorf("id = %d, want 899 (top of the safe range)", got)
	}
}

func TestFindAvailableSystemIDSkipsTakenIDs(t *testing.T) {
	got, err := findAvailableSystemID("linux", takenSet(899, 898, 897))
	if err != nil {
		t.Fatalf("findAvailableSystemID: %v", err)
	}
	if got != 896 {
		t.Errorf("id = %d, want 896", got)
	}
}

// TestFindAvailableSystemIDNeverReturnsReserved walks the whole safe
// range one free ID at a time and proves the result is never a reserved
// value and never leaves the range. The PART 23 safe range and the
// reserved list happen not to overlap today (see
// TestReservedIDsOutsideSafeRange), so the reserved check is
// defense-in-depth against a future range change — this test is what
// keeps it honest.
func TestFindAvailableSystemIDNeverReturnsReserved(t *testing.T) {
	low, high := safeIDRange("linux")
	for free := low; free <= high; free++ {
		lookup := idLookup{
			uidTaken: func(id int) bool { return id != free },
			gidTaken: func(id int) bool { return id != free },
		}
		got, err := findAvailableSystemID("linux", lookup)
		if reservedIDs[free] {
			if err == nil {
				t.Fatalf("free id %d is reserved but findAvailableSystemID returned %d", free, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("free id %d: %v", free, err)
		}
		if got != free {
			t.Fatalf("free id %d: got %d", free, got)
		}
		if got < low || got > high {
			t.Fatalf("id %d is outside the safe range %d-%d", got, low, high)
		}
	}
}

// TestReservedIDsOutsideSafeRange documents why the reserved list and
// the safe range coexist: every reserved ID sits below or above the
// 200-899 window PART 23 selects from.
func TestReservedIDsOutsideSafeRange(t *testing.T) {
	low, high := safeIDRange("linux")
	for id := range reservedIDs {
		if id >= low && id <= high {
			t.Errorf("reserved id %d falls inside the safe range %d-%d", id, low, high)
		}
	}
}

// TestFindAvailableSystemIDMatchingUIDGID proves the UID and the GID must
// both be free at the same number: a taken GID disqualifies the ID even
// when the UID is available.
func TestFindAvailableSystemIDMatchingUIDGID(t *testing.T) {
	lookup := idLookup{
		uidTaken: func(int) bool { return false },
		gidTaken: func(id int) bool { return id > 500 },
	}
	got, err := findAvailableSystemID("linux", lookup)
	if err != nil {
		t.Fatalf("findAvailableSystemID: %v", err)
	}
	if got != 500 {
		t.Errorf("id = %d, want 500", got)
	}
}

func TestFindAvailableSystemIDExhausted(t *testing.T) {
	lookup := idLookup{
		uidTaken: func(int) bool { return true },
		gidTaken: func(int) bool { return true },
	}
	if _, err := findAvailableSystemID("linux", lookup); err == nil {
		t.Fatal("expected an error when no ID is available")
	}
}

func TestFindAvailableSystemIDDarwinRange(t *testing.T) {
	got, err := findAvailableSystemID("darwin", takenSet())
	if err != nil {
		t.Fatalf("findAvailableSystemID: %v", err)
	}
	if got != 399 {
		t.Errorf("id = %d, want 399 (top of the macOS safe range)", got)
	}
}

// TestReservedIDsMatchSpec spot-checks the values transcribed from AI.md
// PART 23 "Go Implementation".
func TestReservedIDsMatchSpec(t *testing.T) {
	for _, id := range []int{65534, 999, 990, 980, 101, 110, 170, 179} {
		if !reservedIDs[id] {
			t.Errorf("reservedIDs is missing %d", id)
		}
	}
	for _, id := range []int{200, 500, 899, 100, 111, 169, 180} {
		if reservedIDs[id] {
			t.Errorf("reservedIDs wrongly contains %d", id)
		}
	}
}

func TestOwnsServiceAccount(t *testing.T) {
	p := Params{InternalName: "qurvynex", DataDir: t.TempDir()}
	if ownsServiceAccount(p) {
		t.Error("ownsServiceAccount = true with no marker file present")
	}

	if err := writeFile(accountMarker(p), "qurvynex\n", 0o644); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	if !ownsServiceAccount(p) {
		t.Error("ownsServiceAccount = false after the marker was written")
	}

	if err := writeFile(accountMarker(p), "someone-else\n", 0o644); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	if ownsServiceAccount(p) {
		t.Error("ownsServiceAccount = true for a marker naming a different account")
	}
}

func TestNologinShell(t *testing.T) {
	// The chosen shell is host dependent, but it must always be one of
	// the PART 23 no-login shells.
	got := nologinShell()
	known := map[string]bool{
		"/sbin/nologin": true, "/usr/sbin/nologin": true,
		"/bin/false": true, "/usr/bin/false": true,
	}
	if !known[got] {
		t.Errorf("nologinShell() = %q, not a known no-login shell", got)
	}
}

func TestValidateReusableAccountPreservesExistingIDs(t *testing.T) {
	uid, err := validateReusableAccount("640", "33", "/usr/sbin/nologin")
	if err != nil {
		t.Fatalf("validateReusableAccount: %v", err)
	}
	if uid != 640 {
		t.Fatalf("uid = %d, want existing UID 640", uid)
	}
	for _, tc := range []struct {
		uid, gid, shell string
	}{
		{"0", "0", "/usr/sbin/nologin"},
		{"1000", "33", "/usr/sbin/nologin"},
		{"640", "1000", "/usr/sbin/nologin"},
		{"640", "33", "/bin/sh"},
	} {
		if _, err := validateReusableAccount(tc.uid, tc.gid, tc.shell); err == nil {
			t.Errorf("validateReusableAccount(%q, %q, %q) accepted an unsafe account", tc.uid, tc.gid, tc.shell)
		}
	}
}

// TestCreateServiceAccountLinux drives the PART 23 account creation with
// the external commands stubbed out — creating a real system user is not
// something a test may do, so the assertion is on the exact command
// lines and on the ownership marker.
func TestCreateServiceAccountLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the groupadd/useradd path is Linux only")
	}
	if AccountExists("qurvynex-test-account") {
		t.Skip("a real account with the test name exists on this host")
	}

	root := t.TempDir()
	p := Params{
		InternalName: "qurvynex-test-account",
		ConfigDir:    root + "/config",
		DataDir:      root + "/data",
	}

	var commands []string
	dataDirExistedAtAccountCreation := false
	original := run
	t.Cleanup(func() { run = original })
	run = func(name string, args ...string) error {
		if name == "groupadd" || name == "addgroup" || name == "useradd" || name == "adduser" {
			dataDirExistedAtAccountCreation = fileExists(p.DataDir)
		}
		commands = append(commands, name+" "+strings.Join(args, " "))
		return nil
	}

	id, err := CreateServiceAccount(p)
	if err != nil {
		t.Fatalf("CreateServiceAccount: %v", err)
	}
	low, high := safeIDRange(runtime.GOOS)
	if id < low || id > high {
		t.Errorf("uid = %d, outside the safe range %d-%d", id, low, high)
	}
	if reservedIDs[id] {
		t.Errorf("uid = %d, which is reserved", id)
	}

	joined := strings.Join(commands, "\n")
	for _, want := range []string{
		"groupadd --system --gid",
		"useradd --system --uid",
		"--home-dir " + p.DataDir,
		"--no-create-home",
		"--shell ",
		p.InternalName,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("commands %q missing %q", joined, want)
		}
	}
	if dataDirExistedAtAccountCreation {
		t.Error("the account creation command ran after creating its home directory")
	}
	if !fileExists(p.DataDir) {
		t.Error("the data directory was not created after account creation")
	}
	if !ownsServiceAccount(p) {
		t.Error("the ownership marker was not written")
	}
}

func TestLinuxAccountCommands(t *testing.T) {
	const (
		name  = "qurvynex"
		home  = "/var/lib/apimgr/qurvynex"
		shell = "/sbin/nologin"
		gecos = "qurvynex service account"
	)

	tests := []struct {
		name       string
		available  map[string]bool
		wantFirst  string
		wantSecond string
		wantErr    bool
	}{
		{
			name:       "shadow account tools take precedence",
			available:  map[string]bool{"groupadd": true, "useradd": true, "addgroup": true, "adduser": true},
			wantFirst:  "groupadd --system --gid 899 qurvynex",
			wantSecond: "useradd --system --uid 899 --gid 899 --home-dir /var/lib/apimgr/qurvynex --no-create-home --shell /sbin/nologin --comment qurvynex service account qurvynex",
		},
		{
			name:       "BusyBox account tools are used without shadow",
			available:  map[string]bool{"addgroup": true, "adduser": true},
			wantFirst:  "addgroup -S -g 899 qurvynex",
			wantSecond: "adduser -S -D -H -u 899 -G qurvynex -h /var/lib/apimgr/qurvynex -s /sbin/nologin -g qurvynex service account qurvynex",
		},
		{
			name:      "unsupported account tools fail",
			available: map[string]bool{},
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			commands, err := linuxAccountCommands(name, 899, home, shell, gecos, func(command string) (string, error) {
				if tt.available[command] {
					return "/usr/sbin/" + command, nil
				}
				return "", exec.ErrNotFound
			})
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error when no supported account tools are available")
				}
				return
			}
			if err != nil {
				t.Fatalf("linuxAccountCommands: %v", err)
			}
			gotFirst := strings.Join(commands[0], " ")
			gotSecond := strings.Join(commands[1], " ")
			if gotFirst != tt.wantFirst {
				t.Errorf("first command = %q, want %q", gotFirst, tt.wantFirst)
			}
			if gotSecond != tt.wantSecond {
				t.Errorf("second command = %q, want %q", gotSecond, tt.wantSecond)
			}
		})
	}
}

func TestLinuxAccountRemovalCommands(t *testing.T) {
	tests := []struct {
		name      string
		available map[string]bool
		want      []string
		wantErr   bool
	}{
		{
			name:      "shadow account tools take precedence",
			available: map[string]bool{"userdel": true, "groupdel": true, "deluser": true, "delgroup": true},
			want:      []string{"userdel qurvynex", "groupdel qurvynex"},
		},
		{
			name:      "BusyBox account tools are used without shadow",
			available: map[string]bool{"deluser": true, "delgroup": true},
			want:      []string{"deluser qurvynex", "delgroup qurvynex"},
		},
		{
			name:      "unsupported account tools fail",
			available: map[string]bool{},
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			commands, err := linuxAccountRemovalCommands("qurvynex", func(command string) (string, error) {
				if tt.available[command] {
					return "/usr/sbin/" + command, nil
				}
				return "", exec.ErrNotFound
			})
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error when no supported account removal tools are available")
				}
				return
			}
			if err != nil {
				t.Fatalf("linuxAccountRemovalCommands: %v", err)
			}
			got := make([]string, len(commands))
			for index, command := range commands {
				got[index] = strings.Join(command, " ")
			}
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("commands = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRemoveLinuxServiceAccountBusyBoxGroupRemovedWithUser(t *testing.T) {
	groupPresent := true
	var called []string
	commands := [][]string{{"deluser", "qurvynex"}, {"delgroup", "qurvynex"}}
	err := removeLinuxServiceAccount("qurvynex", commands, func(string) bool {
		return groupPresent
	}, func(command string, args ...string) error {
		called = append(called, command+" "+strings.Join(args, " "))
		if command == "deluser" {
			groupPresent = false
		}
		return nil
	})
	if err != nil {
		t.Fatalf("removeLinuxServiceAccount: %v", err)
	}
	if got, want := strings.Join(called, "\n"), "deluser qurvynex"; got != want {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

func TestRemoveLinuxServiceAccountToleratesAlreadyRemovedBusyBoxGroup(t *testing.T) {
	var called []string
	err := removeLinuxServiceAccount("qurvynex", [][]string{{"deluser", "qurvynex"}, {"delgroup", "qurvynex"}}, func(string) bool {
		return false
	}, func(command string, args ...string) error {
		called = append(called, command+" "+strings.Join(args, " "))
		return nil
	})
	if err != nil {
		t.Fatalf("removeLinuxServiceAccount: %v", err)
	}
	if got, want := strings.Join(called, "\n"), "deluser qurvynex"; got != want {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

// TestDeleteServiceAccountMissing proves uninstall is a no-op for an
// account that is not there.
func TestDeleteServiceAccountMissing(t *testing.T) {
	var called bool
	original := run
	t.Cleanup(func() { run = original })
	run = func(string, ...string) error {
		called = true
		return nil
	}
	if err := DeleteServiceAccount("qurvynex-absent-account"); err != nil {
		t.Fatalf("DeleteServiceAccount: %v", err)
	}
	if called {
		t.Error("a deletion command ran for a non-existent account")
	}
}
