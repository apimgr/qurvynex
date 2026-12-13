//go:build windows

package updater

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func verifyStagedFileOwner(staged *os.File, dataDir string) error {
	dirPath, err := windows.UTF16PtrFromString(dataDir)
	if err != nil {
		return err
	}
	dirHandle, err := windows.CreateFile(dirPath, windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dirHandle)
	fileInfo, err := staged.Stat()
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("updater: staged binary is not a regular file")
	}
	fileSecurity, err := windows.GetSecurityInfo(windows.Handle(staged.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dirSecurity, err := windows.GetSecurityInfo(dirHandle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	fileOwner, _, err := fileSecurity.Owner()
	if err != nil {
		return err
	}
	dirOwner, _, err := dirSecurity.Owner()
	if err != nil || !fileOwner.Equals(dirOwner) {
		return errors.New("updater: staged binary is not owned by the expected service user")
	}
	return nil
}
