//go:build !windows

package updater

import (
	"errors"
	"os"
	"syscall"
)

func verifyStagedFileOwner(staged *os.File, dataDir string) error {
	dirInfo, err := os.Lstat(dataDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("updater: staging directory is missing or unsafe")
	}
	fileInfo, err := staged.Stat()
	if err != nil {
		return err
	}
	fileOwner, fileOK := fileInfo.Sys().(*syscall.Stat_t)
	dirOwner, dirOK := dirInfo.Sys().(*syscall.Stat_t)
	if !fileOK || !dirOK || fileOwner.Uid != dirOwner.Uid {
		return errors.New("updater: staged binary is not owned by the expected service user")
	}
	return nil
}
