//go:build windows

package paths

import "golang.org/x/sys/windows/svc"

func windowsIsService() bool {
	service, err := svc.IsWindowsService()
	return err == nil && service
}
