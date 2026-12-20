//go:build !windows

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckManualUpdatePathOwnershipAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "qurvynex")
	if err := os.WriteFile(path, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkManualUpdatePath(path, os.Geteuid()); err != nil {
		t.Fatalf("owned writable executable rejected: %v", err)
	}
	link := filepath.Join(dir, "qurvynex-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := checkManualUpdatePath(link, os.Geteuid()); err == nil {
		t.Fatal("symlink executable path was accepted")
	}
	if err := checkManualUpdatePath(path, os.Geteuid()+1); err == nil {
		t.Fatal("executable owned by another user was accepted")
	}
}
