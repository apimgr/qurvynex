package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadCacheSyncIsRemoteAuthoritative(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("closing remote store: %v", err)
		}
	})
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("closing local store: %v", err)
		}
	})
	if err := EnsureSchema(ctx, remote); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "remote-owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO ip_blocks(ip,reason,blocked_at,expires_at) VALUES(?,?,?,?)`, "192.0.2.1", "test", 100, 200); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO update_check_state(id,channel,current_version,latest_version,available,checked_at) VALUES(?,?,?,?,?,?)`, "server", "stable", "1.0.0", "1.1.0", 1, 300); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "stale-owner"); err != nil {
		t.Fatal(err)
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour}
	if err := c.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='remote-owner'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("remote row count = %d, err = %v", count, err)
	}
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='stale-owner'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale row count = %d, err = %v", count, err)
	}
	var reason string
	if err := local.r.QueryRowContext(ctx, `SELECT reason FROM ip_blocks WHERE ip=?`, "192.0.2.1").Scan(&reason); err != nil || reason != "test" {
		t.Fatalf("mirrored ip block reason = %q, err = %v", reason, err)
	}
	var latestVersion string
	if err := local.r.QueryRowContext(ctx, `SELECT latest_version FROM update_check_state WHERE id=?`, "server").Scan(&latestVersion); err != nil || latestVersion != "1.1.0" {
		t.Fatalf("mirrored update version = %q, err = %v", latestVersion, err)
	}
}

func TestStaleMirrorReadFallsBackWhenRemoteFails(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "cached-owner"); err != nil {
		t.Fatal(err)
	}
	cache := &readCache{
		db: local.r, writer: local.w, maxAge: time.Minute, root: remote,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	close(cache.done)
	remote.cache = cache
	if err := cache.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	cache.usable.Store(true)
	cache.lastSync.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	if err := remote.r.Close(); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := remote.Read(ctx).QueryRowContext(ctx, `SELECT id FROM owners`).Scan(&owner); err != nil {
		t.Fatalf("stale read did not retry against the mirror: %v", err)
	}
	if owner != "cached-owner" {
		t.Fatalf("mirror owner = %q, want cached-owner", owner)
	}
	if !cache.remoteUnavailable.Load() {
		t.Fatal("failed remote probe did not switch the store to degraded mode")
	}
}

func TestDirtyAndSyncingReadsFallBackWhenRemotePingFails(t *testing.T) {
	for _, test := range []struct {
		name       string
		dirty      bool
		syncing    bool
		cacheReady bool
	}{
		{name: "dirty", dirty: true, cacheReady: true},
		{name: "syncing", syncing: true, cacheReady: true},
		{name: "unusable mirror", dirty: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = remote.Close() })
			local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = local.Close() })
			for _, store := range []*Store{remote, local} {
				if err := EnsureSchema(ctx, store); err != nil {
					t.Fatal(err)
				}
			}
			if err := prepareMirrorJournal(ctx, local); err != nil {
				t.Fatal(err)
			}
			for _, store := range []*Store{remote, local} {
				if _, err := store.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "cached-owner"); err != nil {
					t.Fatal(err)
				}
			}
			cache := &readCache{
				db: local.r, writer: local.w, root: remote,
				stop: make(chan struct{}), done: make(chan struct{}),
			}
			close(cache.done)
			cache.usable.Store(test.cacheReady)
			cache.dirty.Store(test.dirty)
			cache.syncing.Store(test.syncing)
			if test.syncing {
				cache.remoteStore = remote
			}
			remote.cache = cache
			if err := remote.r.Close(); err != nil {
				t.Fatal(err)
			}

			readDB := cache.reader(ctx, remote.r)
			if test.cacheReady {
				if readDB != local.r {
					t.Fatal("read did not fall back to the usable mirror")
				}
				var owner string
				if err := readDB.QueryRowContext(ctx, `SELECT id FROM owners`).Scan(&owner); err != nil || owner != "cached-owner" {
					t.Fatalf("mirror read owner = %q, err = %v", owner, err)
				}
				if !cache.remoteUnavailable.Load() {
					t.Fatal("failed remote ping did not switch the store to degraded mode")
				}
				return
			}
			if readDB != remote.r {
				t.Fatal("read used an unusable mirror instead of preserving the remote error")
			}
			if remote.route.Load() != nil {
				t.Fatal("unusable mirror changed the store route")
			}
			var owner string
			if err := readDB.QueryRowContext(ctx, `SELECT id FROM owners`).Scan(&owner); err == nil {
				t.Fatal("closed remote read unexpectedly succeeded")
			}
		})
	}
}

func TestMirrorJournalReplaysCommittedInsert(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "mirror.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExecContext(ctx, `INSERT INTO owners(id) VALUES('journal-owner')`); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("pending journal entries = %d, err=%v", pending, err)
	}
	cache := &readCache{db: local.r, writer: local.w}
	if err := cache.replayJournal(ctx, remote.w); err != nil {
		t.Fatal(err)
	}
	var found int
	if err := remote.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='journal-owner'`).Scan(&found); err != nil || found != 1 {
		t.Fatalf("replayed owner count = %d, err=%v", found, err)
	}
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("remaining journal entries = %d, err=%v", pending, err)
	}
}

func TestMirrorJournalConflictsOnChangedRowWithoutTimestamp(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote store: %v", err)
		}
	})
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "mirror.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("close local mirror: %v", err)
		}
	})
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ExecContext(ctx, `INSERT INTO owners(id,created_at,last_seen_at) VALUES('owner',1,10)`); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExecContext(ctx, `UPDATE owners SET last_seen_at=20 WHERE id='owner'`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `UPDATE owners SET last_seen_at=30 WHERE id='owner'`); err != nil {
		t.Fatal(err)
	}
	cache := &readCache{db: local.r, writer: local.w}
	if err := cache.replayJournal(ctx, remote.w); err != nil {
		t.Fatal(err)
	}
	var got int64
	if err := remote.r.QueryRowContext(ctx, `SELECT last_seen_at FROM owners WHERE id='owner'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != 30 {
		t.Fatalf("remote value = %d, want remote conflict value 30", got)
	}
	var pending int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending journal entries = %d, err=%v", pending, err)
	}
}

func TestWritesDuringJournalReplayAreReplayedBeforeFullSync(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		remote.cache = nil
		_ = remote.Close()
	})
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "mirror.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*Store{remote, local} {
		if _, err := store.ExecContext(ctx, `INSERT INTO owners(id,created_at,last_seen_at) VALUES('conflict-owner',1,10)`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := local.ExecContext(ctx, `UPDATE owners SET last_seen_at=20 WHERE id='conflict-owner'`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `UPDATE owners SET last_seen_at=30 WHERE id='conflict-owner'`); err != nil {
		t.Fatal(err)
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour, root: remote}
	remote.cache = c
	c.usable.Store(true)
	c.remoteUnavailable.Store(true)
	c.offline.Store(true)
	offlineStore := &Store{w: local.w, r: local.r, cache: c}
	remote.route.Store(offlineStore)
	entered := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	c.conflictHook = func(string, string, string, string) {
		hookOnce.Do(func() {
			close(entered)
			<-release
		})
	}
	syncDone := make(chan error, 1)
	go func() { syncDone <- c.syncRemote(ctx, remote) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("journal replay did not reach conflict hook")
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- remote.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('during-replay')`)
			return err
		})
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write during replay: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("write during journal replay waited for the full replay pass")
	}
	close(release)
	select {
	case err := <-syncDone:
		if err != nil {
			t.Fatalf("sync after replay write: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("journal replay and full sync did not complete")
	}
	var count int
	if err := remote.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='during-replay'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("replayed during-replay row count = %d, err=%v", count, err)
	}
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("journal entries after full sync = %d, err=%v", count, err)
	}
	if remote.Offline() {
		t.Fatal("database remained degraded after journal replay and full sync")
	}
}

func TestReadCacheExcludesSecretsMirrorsAuditAndSyncsChangedRows(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("closing remote store: %v", err)
		}
	})
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("closing local store: %v", err)
		}
	})
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('master_key','secret',?)`, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO audit_log(category,action) VALUES('auth','login')`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO security_reports(tracking_id,id_window,severity,component,updated_at) VALUES('sec_one',1,'low','api',1)`); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour, mirrorKey: key}
	if err := c.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	for _, table := range excludedCacheTables {
		var count int
		if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteSQLIdentifier(table)).Scan(&count); err != nil || count != 0 {
			t.Fatalf("excluded table %s has %d rows, err=%v", table, count, err)
		}
	}
	var storedSecret string
	if err := local.r.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='master_key'`).Scan(&storedSecret); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedSecret, "secret") || !strings.HasPrefix(storedSecret, "enc:v1:") {
		t.Fatalf("mirrored app_secret is not encrypted: %q", storedSecret)
	}
	if got, err := decryptMirrorSecret(key, storedSecret); err != nil || got != "secret" {
		t.Fatalf("decrypt mirrored app_secret = %q, err=%v", got, err)
	}
	c.remoteUnavailable.Store(true)
	offlineStore := &Store{w: local.w, r: local.r, cache: c}
	if got, err := GetSecret(ctx, offlineStore, "master_key"); err != nil || got != "secret" {
		t.Fatalf("GetSecret from encrypted mirror = %q, err=%v", got, err)
	}
	if _, err := offlineStore.ExecContext(ctx, `UPDATE app_secrets SET value='plaintext' WHERE name='master_key'`); err == nil {
		t.Fatal("degraded app_secrets write was accepted")
	}
	var auditCount int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE category='auth'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("mirrored audit count = %d, err=%v", auditCount, err)
	}
	var status string
	if err := local.r.QueryRowContext(ctx, `SELECT status FROM security_reports WHERE tracking_id='sec_one'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `UPDATE security_reports SET status='triaged',updated_at=2 WHERE tracking_id='sec_one'`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES('thanks_one','Researcher','low','2026-01-01')`); err != nil {
		t.Fatal(err)
	}
	if err := c.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	if err := local.r.QueryRowContext(ctx, `SELECT status FROM security_reports WHERE tracking_id='sec_one'`).Scan(&status); err != nil || status != "triaged" {
		t.Fatalf("incremental security report status = %q, err=%v", status, err)
	}
	if _, err := remote.ExecContext(ctx, `DELETE FROM security_thanks WHERE tracking_id='thanks_one'`); err != nil {
		t.Fatal(err)
	}
	if err := c.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("deleted row remains in cache: count=%d err=%v", count, err)
	}
	var syncedAt int64
	var watermark string
	if err := local.r.QueryRowContext(ctx, `SELECT synced_at,watermark FROM cache_meta WHERE table_name='security_reports'`).Scan(&syncedAt, &watermark); err != nil || syncedAt <= 0 || watermark != "2" {
		t.Fatalf("security report cache metadata = (%d,%q), err=%v", syncedAt, watermark, err)
	}
}

func TestRemoteWriteQueuesCacheRefreshAndBypassesDirtyCache(t *testing.T) {
	ctx := context.Background()
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("closing remote store: %v", err)
		}
	})
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("closing local store: %v", err)
		}
	})
	for _, store := range []*Store{remote, local} {
		if err := EnsureSchema(ctx, store); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour, syncRequested: make(chan struct{}, 1), root: remote}
	remote.cache = c
	defer func() { remote.cache = nil }()
	if err := c.syncRemote(ctx, remote); err != nil {
		t.Fatal(err)
	}

	if err := remote.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "queued-owner")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !c.dirty.Load() {
		t.Fatal("cache was not marked dirty after a committed remote write")
	}
	select {
	case <-c.syncRequested:
	default:
		t.Fatal("committed remote write did not queue a cache refresh")
	}
	if got := remote.Read(ctx); got != remote.r {
		t.Fatal("dirty cache read did not bypass the local replica")
	}
	var count int
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='queued-owner'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("local cache was synchronously reconciled: count=%d err=%v", count, err)
	}
	if err := c.syncRemote(ctx, remote); err != nil {
		t.Fatal(err)
	}
	if c.dirty.Load() {
		t.Fatal("successful cache reconciliation left the cache dirty")
	}
	if err := local.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='queued-owner'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("remote write was not applied to cache: count=%d err=%v", count, err)
	}

	c.dirty.Store(true)
	c.offline.Store(true)
	c.remoteUnavailable.Store(true)
	c.usable.Store(true)
	remote.route.Store(&Store{w: c.writer, r: c.db, readOnly: true, cache: c})
	if got := remote.Read(ctx); got != local.r {
		t.Fatal("degraded read did not use the usable local mirror")
	}
}

func TestRemoteOutageUsesStaleMirrorReads(t *testing.T) {
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := local.Close(); err != nil {
			t.Errorf("closing local store: %v", err)
		}
	})
	remote, err := OpenSQLite(filepath.Join(t.TempDir(), "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("closing remote store: %v", err)
		}
	})
	c := &readCache{db: local.r, maxAge: time.Minute}
	c.lastSync.Store(time.Now().UnixNano())
	c.remoteUnavailable.Store(true)
	if got := c.reader(context.Background(), remote.r); got != local.r {
		t.Fatal("fresh mirror was not preferred")
	}
	c.lastSync.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	if got := c.reader(context.Background(), remote.r); got != local.r {
		t.Fatal("remote outage did not use the stale mirror")
	}
}

func TestOfflineStoreRoutesWritesToRemoteAfterReconnect(t *testing.T) {
	ctx := context.Background()
	remotePath := filepath.Join(t.TempDir(), "remote.db")
	remote, err := OpenSQLite(remotePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(ctx, remote); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO owners(id) VALUES('remote-before-reconnect')`); err != nil {
		t.Fatal(err)
	}
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExecContext(ctx, `INSERT INTO owners(id) VALUES('cached')`); err != nil {
		t.Fatal(err)
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour, stop: make(chan struct{}), done: make(chan struct{}), syncRequested: make(chan struct{}, 1), openRemote: func() (*Store, error) {
		reopened, err := OpenSQLite(remotePath, 1)
		if err != nil {
			return nil, err
		}
		if err := EnsureSchema(ctx, reopened); err != nil {
			_ = reopened.Close()
			return nil, err
		}
		return reopened, nil
	}}
	c.offline.Store(true)
	c.remoteUnavailable.Store(true)
	c.lastSync.Store(time.Now().UnixNano())
	store := &Store{w: local.w, r: local.r, readOnly: true, cache: c}
	c.root = store
	go c.loop(nil, 100*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for store.current() == store && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if store.current() == store {
		t.Fatalf("store did not route to remote after reconciliation: %+v", store.RecoveryStatus())
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('remote-write')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	waitForCachedOwner(t, local.r, "remote-write")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteSyncRestoresRoutingAfterDegradedWrite(t *testing.T) {
	ctx := context.Background()
	remotePath := filepath.Join(t.TempDir(), "remote.db")
	remote, err := OpenSQLite(remotePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(ctx, remote); err != nil {
		t.Fatal(err)
	}
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		t.Fatal(err)
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: time.Hour, stop: make(chan struct{}), done: make(chan struct{}), syncRequested: make(chan struct{}, 1), root: remote}
	remote.cache = c
	if err := c.sync(ctx, remote.r); err != nil {
		t.Fatal(err)
	}
	c.usable.Store(true)
	c.openRemote = func() (*Store, error) {
		reopened, err := OpenSQLite(remotePath, 1)
		if err != nil {
			return nil, err
		}
		if err := EnsureSchema(ctx, reopened); err != nil {
			_ = reopened.Close()
			return nil, err
		}
		return reopened, nil
	}
	failedRemote := remote.r
	remote.r = sql.OpenDB(unavailablePingConnector{})
	if err := failedRemote.Close(); err != nil {
		t.Fatal(err)
	}
	go c.loop(remote, 100*time.Millisecond)
	offlineDeadline := time.Now().Add(5 * time.Second)
	for (remote.current() == remote || !c.remoteUnavailable.Load()) && time.Now().Before(offlineDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if remote.current() == remote || !c.remoteUnavailable.Load() {
		t.Fatal("closed remote was not routed to the local mirror")
	}
	if err := remote.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('queued-during-outage')`)
		return err
	}); err != nil {
		t.Fatalf("degraded write was not accepted by the local mirror: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for (remote.current() == remote || c.offline.Load()) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if remote.current() == remote || c.offline.Load() {
		t.Fatalf("successful reconciliation did not restore remote routing: %+v", remote.RecoveryStatus())
	}
	var count int
	if err := remote.current().r.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='queued-during-outage'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("degraded write replay count = %d, err=%v", count, err)
	}
	if err := remote.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('after-recovery')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	waitForCachedOwner(t, local.r, "after-recovery")
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
}

type unavailablePingConnector struct{}

func (unavailablePingConnector) Connect(context.Context) (driver.Conn, error) {
	return unavailablePingConn{}, nil
}

func (unavailablePingConnector) Driver() driver.Driver { return unavailablePingDriver{} }

type unavailablePingDriver struct{}

func (unavailablePingDriver) Open(string) (driver.Conn, error) {
	return unavailablePingConn{}, nil
}

type unavailablePingConn struct{}

func (unavailablePingConn) Prepare(string) (driver.Stmt, error) {
	return nil, driver.ErrBadConn
}

func (unavailablePingConn) Close() error { return nil }

func (unavailablePingConn) Begin() (driver.Tx, error) { return nil, driver.ErrBadConn }

func (unavailablePingConn) Ping(context.Context) error { return driver.ErrBadConn }

func (unavailablePingConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, driver.ErrBadConn
}

func (unavailablePingConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return nil, driver.ErrBadConn
}

func waitForCachedOwner(t *testing.T, cache *sql.DB, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		if err := cache.QueryRow(`SELECT COUNT(*) FROM owners WHERE id=?`, id).Scan(&count); err == nil && count == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("owner %q was not applied to the read cache after reconciliation", id)
}

func TestOpenWithCacheFallsBackToEncryptedWritableMirrorWhenOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	key := make([]byte, 32)
	local, err := OpenSQLite(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(context.Background(), local); err != nil {
		t.Fatal(err)
	}
	if _, err := local.w.Exec(`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at INTEGER NOT NULL, watermark TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	for _, table := range cacheTables {
		if _, err := local.w.Exec(`INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?)`, table, time.Now().Unix(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := local.w.Exec(`INSERT INTO owners(id) VALUES('cached-owner')`); err != nil {
		t.Fatal(err)
	}
	sealed, err := encryptMirrorSecret(key, "cached-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.w.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('key',?,?)`, sealed, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := local.w.Exec(`INSERT INTO audit_log(category,action) VALUES('auth','cached')`); err != nil {
		t.Fatal(err)
	}
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenWithCacheRecoveryKey("libsql://invalid.invalid", DefaultPool(), nil, path, time.Hour, time.Hour, time.Hour, 0, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("closing store: %v", err)
		}
	})
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache file mode = %04o, want 0600", info.Mode().Perm())
	}
	var owner string
	if err := store.Read(context.Background()).QueryRow(`SELECT id FROM owners`).Scan(&owner); err != nil || owner != "cached-owner" {
		t.Fatalf("offline cached owner = %q, err = %v", owner, err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO owners(id) VALUES('journaled-owner')`)
		return err
	}); err != nil {
		t.Fatalf("offline mirror rejected a journaled write: %v", err)
	}
	var secret string
	if err := store.Read(context.Background()).QueryRow(`SELECT value FROM app_secrets WHERE name='key'`).Scan(&secret); err != nil || !strings.HasPrefix(secret, "enc:v1:") {
		t.Fatalf("offline app_secret storage = %q, err=%v", secret, err)
	}
	if value, err := GetSecret(context.Background(), store, "key"); err != nil || value != "cached-secret" {
		t.Fatalf("offline GetSecret = %q, err=%v", value, err)
	}
	var pending int
	if err := store.r.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil || pending == 0 {
		t.Fatalf("offline write journal count = %d, err=%v", pending, err)
	}
	if err := store.PingContext(context.Background()); err == nil {
		t.Fatal("offline cache reported the remote database as reachable")
	}
	if err := store.Probe(context.Background()); err == nil {
		t.Fatal("offline cache probe reported the remote database as reachable")
	}
}

func TestOpenInMaintenanceDoesNotServeLocalData(t *testing.T) {
	store, err := OpenInMaintenance("libsql://127.0.0.1:1", DefaultPool(), nil, filepath.Join(t.TempDir(), "maintenance.db"), time.Hour)
	if err != nil {
		t.Fatalf("OpenInMaintenance() error = %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	if !store.Offline() || store.CacheUsable() {
		t.Fatalf("recovery status = %+v, want offline maintenance without fallback reads", store.RecoveryStatus())
	}
	if _, err := store.Exec("INSERT INTO owners(id) VALUES(?)", "must-not-write"); err == nil {
		t.Fatal("maintenance state accepted a local write")
	}
	var count int
	if err := store.QueryRow(`SELECT COUNT(*) FROM owners WHERE id <> 'system'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("maintenance store read = (%d, %v), want only the reserved system owner", count, err)
	}
}

func TestOpenInMaintenanceRetriesLocalSQLiteDatabase(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "server.db")
	if err := os.Mkdir(databasePath, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenInMaintenanceWithPolicy(databasePath, DefaultPool(), nil, filepath.Join(t.TempDir(), "maintenance.db"), 20*time.Millisecond, 0)
	if err != nil {
		t.Fatalf("OpenInMaintenanceWithPolicy() error = %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	store.SetRecoveryHook(func(context.Context) error { return nil })
	if !store.Offline() {
		t.Fatal("store started online while the configured SQLite path was a directory")
	}
	if err := os.Remove(databasePath); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for store.Offline() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if store.Offline() {
		t.Fatal("store did not recover after the configured SQLite path became available")
	}
	if store.current() == store {
		t.Fatal("store did not route to the configured SQLite database")
	}
}

func TestMaintenanceReconnectWaitsForRecoveryHook(t *testing.T) {
	local, err := OpenSQLite(filepath.Join(t.TempDir(), "maintenance.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	remotePath := filepath.Join(t.TempDir(), "remote.db")
	var calls atomic.Int32
	c := &readCache{
		db: local.r, writer: local.w, stop: make(chan struct{}), done: make(chan struct{}),
		maintenanceOnly: true, retryInterval: 20 * time.Millisecond,
	}
	store := &Store{w: local.w, r: local.r, readOnly: true, cache: c}
	c.root = store
	c.openRemote = func() (*Store, error) { return OpenSQLite(remotePath, 1) }
	c.offline.Store(true)
	c.remoteUnavailable.Store(true)
	c.offlineSince.Store(time.Now().UTC().Unix())
	c.recoveryPending.Store(true)
	store.SetRecoveryHook(func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("secrets are not initialized")
		}
		return nil
	})
	go c.loop(nil, c.retryInterval)
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close maintenance store: %v", err)
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for store.Offline() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if store.Offline() {
		t.Fatalf("store remained offline after recovery hook succeeded; hook calls=%d", calls.Load())
	}
	if calls.Load() < 2 {
		t.Fatalf("recovery hook calls = %d, want retry after first failure", calls.Load())
	}
	if store.current() == store {
		t.Fatal("store did not route to the recovered remote database")
	}
}
