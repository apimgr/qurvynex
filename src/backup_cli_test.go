package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/backup"
	"github.com/apimgr/qurvynex/src/svcmgr"
)

func TestResolveRestoreArchiveDefaultsToNewestFull(t *testing.T) {
	dir := t.TempDir()
	for _, date := range []string{"2026-12-11", "2026-12-12"} {
		path := filepath.Join(dir, "qurvynex_backup_"+date+".tar.gz")
		if err := os.WriteFile(path, []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	incremental := filepath.Join(dir, "qurvynex-daily.tar.gz")
	if err := os.WriteFile(incremental, []byte("incremental"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, selectedDefault, err := resolveRestoreArchive(dir, "qurvynex", "")
	if err != nil {
		t.Fatalf("resolveRestoreArchive() error = %v", err)
	}
	want := filepath.Join(dir, "qurvynex_backup_2026-12-12.tar.gz")
	if got != want || !selectedDefault {
		t.Errorf("resolveRestoreArchive() = (%q, %v), want (%q, true)", got, selectedDefault, want)
	}
}

func TestResolveRestoreArchiveRequiresFullBackupWhenDefaulting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, backup.FileName("qurvynex", backup.KindDaily, time.Now(), false))
	if err := os.WriteFile(path, []byte("incremental"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, selectedDefault, err := resolveRestoreArchive(dir, "qurvynex", ""); err == nil || !selectedDefault {
		t.Errorf("resolveRestoreArchive() error/default = %v/%v, want error and true", err, selectedDefault)
	}
}

type fakeRestoreService struct {
	status svcmgr.Status
}

func TestPrintRestoreCompletion(t *testing.T) {
	for _, tc := range []struct {
		name             string
		token            string
		serviceInstalled bool
		want             []string
		avoid            []string
	}{
		{name: "new token and installed service", token: "generated-test-token", serviceInstalled: true, want: []string{"New operator token (shown once): generated-test-token", "qurvynex --service start"}},
		{name: "existing token is never disclosed", serviceInstalled: true, want: []string{"qurvynex --service start"}, avoid: []string{"operator token"}},
		{name: "no installed service is reported", token: "generated-test-token", want: []string{"generated-test-token", "No installed service was detected"}, avoid: []string{"--service start"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := printRestoreCompletion(&out, "qurvynex", tc.token, tc.serviceInstalled); err != nil {
				t.Fatalf("printRestoreCompletion() error = %v", err)
			}
			got := out.String()
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("output %q does not contain %q", got, want)
				}
			}
			for _, avoid := range tc.avoid {
				if strings.Contains(got, avoid) {
					t.Errorf("output %q unexpectedly contains %q", got, avoid)
				}
			}
		})
	}
}

func (f *fakeRestoreService) Status() svcmgr.Status { return f.status }

func TestRequireStoppedService(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  svcmgr.Status
		wantErr bool
	}{
		{name: "running service is rejected", status: svcmgr.Status{Installed: true, State: "running"}, wantErr: true},
		{name: "stopped service is accepted", status: svcmgr.Status{Installed: true, State: "stopped"}},
		{name: "missing service is accepted", status: svcmgr.Status{State: "stopped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requireStoppedService(&fakeRestoreService{status: tc.status})
			if (err != nil) != tc.wantErr {
				t.Fatalf("requireStoppedService() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
