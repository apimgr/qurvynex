//go:build !windows

package paths

func windowsIsService() bool { return false }
