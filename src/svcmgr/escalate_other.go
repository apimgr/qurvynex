//go:build !windows

// Windows interactive-session checks are unavailable on other platforms.
package svcmgr

import "fmt"

func windowsInteractiveDesktop() bool { return false }

func windowsInteractiveConsole() bool { return false }

func WindowsInteractiveDesktop() bool { return false }

func WindowsInteractiveConsole() bool { return false }

func execElevatedWindows([]string, bool, ...string) error {
	return fmt.Errorf("service: Windows elevation is unavailable on this platform")
}
