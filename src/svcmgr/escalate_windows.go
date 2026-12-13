//go:build windows

// Windows Administrators-group membership check. See AI.md PART 5
// "Binary Implementation" item 1 (`isInAdminGroup`): a user who is in the
// Administrators group can elevate through UAC even when the current
// token is not elevated.
package svcmgr

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"github.com/apimgr/shortner/src/paths"
	"golang.org/x/sys/windows"
)

const (
	stdInputHandle        = ^uintptr(9)
	stdOutputHandle       = ^uintptr(10)
	stdErrorHandle        = ^uintptr(11)
	seeMaskNoCloseProcess = 0x00000040
	showNormal            = 1
)

var (
	shell32DLL                   = windows.NewLazySystemDLL("shell32.dll")
	shellExecuteExProc           = shell32DLL.NewProc("ShellExecuteExW")
	user32DLL                    = windows.NewLazySystemDLL("user32.dll")
	getProcessWindowStationProc  = user32DLL.NewProc("GetProcessWindowStation")
	getUserObjectInformationProc = user32DLL.NewProc("GetUserObjectInformationW")
	kernel32DLL                  = windows.NewLazySystemDLL("kernel32.dll")
	getStdHandleProc             = kernel32DLL.NewProc("GetStdHandle")
	getConsoleModeProc           = kernel32DLL.NewProc("GetConsoleMode")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

// windowsInteractiveDesktop is true only for a process attached to a
// visible window station in an interactive user session. A service session
// or hidden window station cannot trigger UAC.
func windowsInteractiveDesktop() bool {
	var session uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session) != nil || session == 0 {
		return false
	}
	station, _, _ := getProcessWindowStationProc.Call()
	if station == 0 {
		return false
	}
	const uoiFlags = 1
	var flags [12]byte
	var needed uint32
	result, _, _ := getUserObjectInformationProc.Call(station, uoiFlags, uintptr(unsafe.Pointer(&flags[0])), uintptr(len(flags)), uintptr(unsafe.Pointer(&needed)))
	return result != 0 && binary.LittleEndian.Uint32(flags[8:12])&1 != 0
}

// windowsInteractiveConsole verifies that standard input is an attached
// console buffer. Redirected pipes and background processes do not qualify.
func windowsInteractiveConsole() bool {
	for _, id := range []uintptr{stdInputHandle, stdOutputHandle, stdErrorHandle} {
		handle, _, _ := getStdHandleProc.Call(id)
		if handle == 0 || handle == uintptr(windows.InvalidHandle) {
			return false
		}
		var mode uint32
		ok, _, _ := getConsoleModeProc.Call(handle, uintptr(unsafe.Pointer(&mode)))
		if ok == 0 {
			return false
		}
	}
	return true
}

// WindowsInteractiveDesktop and WindowsInteractiveConsole expose only the
// environment checks needed to select a safe escalation prompt.
func WindowsInteractiveDesktop() bool { return windowsInteractiveDesktop() }

func WindowsInteractiveConsole() bool { return windowsInteractiveConsole() }

// inWindowsAdminGroup reports Administrators membership from the process
// token, including a filtered UAC token that can request elevation.
func inWindowsAdminGroup() bool {
	var sid *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	); err != nil {
		return false
	}
	defer windows.FreeSid(sid)

	groups, err := windows.Token(0).GetTokenGroups()
	if err != nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if windows.EqualSid(group.Sid, sid) {
			return true
		}
	}
	return false
}

func execElevatedWindows(args []string, useRunas bool, targetAccount ...string) error {
	if paths.IsAdministrator() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("service: resolve executable path: %w", err)
	}
	if useRunas {
		account := ""
		if len(targetAccount) > 0 {
			account = targetAccount[0]
		}
		cmd, err := runasCommand(account, exe, args)
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	if !windowsInteractiveDesktop() || !inWindowsAdminGroup() {
		return fmt.Errorf("service: UAC elevation requires an interactive desktop and an administrator account")
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	parameters, err := windows.UTF16PtrFromString(windowsCommandLine(args))
	if err != nil {
		return err
	}
	info := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: parameters,
		nShow:        showNormal,
	}
	ok, _, callErr := shellExecuteExProc.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if callErr != syscall.Errno(0) {
			return fmt.Errorf("service: UAC prompt failed: %w", callErr)
		}
		return fmt.Errorf("service: UAC prompt failed")
	}
	defer windows.CloseHandle(info.hProcess)
	if _, err := windows.WaitForSingleObject(info.hProcess, windows.INFINITE); err != nil {
		return fmt.Errorf("service: wait for elevated command: %w", err)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &exitCode); err != nil {
		return fmt.Errorf("service: read elevated command status: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("service: elevated command exited with status %d", exitCode)
	}
	return nil
}
