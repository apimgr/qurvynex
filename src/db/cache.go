package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// readCache is a local disposable mirror of a remote database.
type readCache struct {
	db                 *sql.DB
	writer             *sql.DB
	maxAge             time.Duration
	retryInterval      time.Duration
	maxAttempts        uint64
	lastSync           atomic.Int64
	dirty              atomic.Bool
	writeEpoch         atomic.Uint64
	syncRequested      chan struct{}
	syncFailureLogged  atomic.Bool
	stop               chan struct{}
	done               chan struct{}
	once               sync.Once
	openRemote         func() (*Store, error)
	offline            atomic.Bool
	remoteUnavailable  atomic.Bool
	usable             atomic.Bool
	offlineSince       atomic.Int64
	retryAttempts      atomic.Uint64
	recoveryExhausted  atomic.Bool
	lastAttempt        atomic.Int64
	root               *Store
	remoteMu           sync.Mutex
	remoteStore        *Store
	recoveryMu         sync.RWMutex
	recoveryHook       func(context.Context) error
	lastError          string
	recoveryPending    atomic.Bool
	exhaustionHook     func(uint64)
	exhaustionReported atomic.Bool
	maintenanceHook    func(bool, RecoveryStatus)
	maintenanceOnly    bool
	journalMu          sync.Mutex
	mirrorKey          []byte
	syncing            atomic.Bool
	outageReplayed     atomic.Uint64
	outageConflicts    atomic.Uint64
	conflictHook       func(table, rowKey, localStamp, remoteStamp string)
}

var cacheTables = []string{"ip_blocks", "server_stats", "server_stats_hourly", "owners", "links", "clicks", "api_tokens", "token_view_nonces", "captcha_challenges", "app_secrets", "scheduler_tasks", "scheduler_history", "backups", "security_reports", "security_thanks", "pgp_keys", "server_state", "update_check_state", "audit_log"}

var excludedCacheTables = []string{}

func attachReadCache(remote *Store, path string, interval, maxAge, retryInterval time.Duration, maxAttempts int, mirrorKey []byte, openRemote func() (*Store, error)) error {
	local, err := openLocalCache(path, 2)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := prepareCache(ctx, local); err != nil {
		_ = local.Close()
		return err
	}
	if err := prepareMirrorJournal(ctx, local); err != nil {
		_ = local.Close()
		return err
	}
	c := &readCache{db: local.r, writer: local.w, maxAge: maxAge, retryInterval: retryInterval, maxAttempts: uint64(maxAttempts), stop: make(chan struct{}), done: make(chan struct{}), syncRequested: make(chan struct{}, 1), openRemote: openRemote, root: remote, mirrorKey: append([]byte(nil), mirrorKey...)}
	remote.cache = c
	if err := c.sync(ctx, remote.r); err != nil {
		remote.cache = nil
		_ = local.Close()
		return err
	}
	c.usable.Store(true)
	go c.loop(remote, interval)
	return nil
}

func openLocalCache(path string, readers int) (*Store, error) {
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return nil, err
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	return OpenSQLite(path, readers)
}

func (c *readCache) reader(ctx context.Context, remote *sql.DB) *sql.DB {
	if c.syncing.Load() {
		c.remoteMu.Lock()
		current := c.remoteStore
		c.remoteMu.Unlock()
		if current != nil {
			return c.remoteOrMirror(ctx, current.r)
		}
	}
	if c.offline.Load() {
		if c.usable.Load() {
			return c.db
		}
		return remote
	}
	if c.dirty.Load() {
		if remote == c.db && c.root != nil {
			return c.remoteOrMirror(ctx, c.root.r)
		}
		return c.remoteOrMirror(ctx, remote)
	}
	if remote == c.db {
		return c.db
	}
	stale := time.Since(time.Unix(0, c.lastSync.Load())) > c.maxAge
	if !stale || c.root == nil {
		return c.db
	}
	if c.syncing.Load() {
		return remote
	}
	if ctx == nil {
		ctx = context.Background()
	}
	refreshCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	err := c.syncRemote(refreshCtx, c.root)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return remote
		}
		pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
		pingErr := c.root.r.PingContext(pingCtx)
		pingCancel()
		if pingErr != nil {
			c.setOffline(pingErr)
		}
		if c.remoteUnavailable.Load() && c.usable.Load() {
			return c.db
		}
		return remote
	}
	if c.remoteUnavailable.Load() && c.usable.Load() {
		return c.db
	}
	if c.dirty.Load() {
		return remote
	}
	return c.db
}

func (c *readCache) remoteOrMirror(ctx context.Context, remote *sql.DB) *sql.DB {
	if c.remoteUnavailable.Load() {
		if c.usable.Load() {
			return c.db
		}
		return remote
	}
	if ctx == nil {
		ctx = context.Background()
	} else if ctx.Err() != nil {
		return remote
	}
	pingCtx, cancel := context.WithTimeout(ctx, time.Second)
	err := remote.PingContext(pingCtx)
	cancel()
	if err == nil {
		return remote
	}
	c.setOffline(err)
	if c.usable.Load() {
		return c.db
	}
	return remote
}

func (c *readCache) requestSync() {
	if c.syncRequested == nil {
		return
	}
	select {
	case c.syncRequested <- struct{}{}:
	default:
	}
}

func (c *readCache) syncRemote(ctx context.Context, remote *Store) error {
	forceFullSync := c.remoteUnavailable.Load()
	if forceFullSync {
		if err := c.replayJournal(ctx, remote.w); err != nil {
			return err
		}
		for {
			c.journalMu.Lock()
			var pending int
			if err := c.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
				c.journalMu.Unlock()
				return err
			}
			if pending > 0 {
				c.journalMu.Unlock()
				if err := c.replayJournal(ctx, remote.w); err != nil {
					return err
				}
				continue
			}
			c.syncing.Store(true)
			wasOffline := c.remoteUnavailable.Load()
			err := c.syncFullTables(ctx, remote.r)
			if err == nil && !c.recoveryPending.Load() {
				c.finishOnlineState(remote)
			}
			c.syncing.Store(false)
			c.journalMu.Unlock()
			if err != nil {
				return err
			}
			if wasOffline && !c.remoteUnavailable.Load() {
				c.notifyMaintenance(false)
			}
			break
		}
	} else {
		c.journalMu.Lock()
		defer c.journalMu.Unlock()
	}
	epoch := c.writeEpoch.Load()
	var syncErr error
	if !forceFullSync {
		syncErr = c.sync(ctx, remote.r)
		if syncErr != nil {
			return syncErr
		}
	}
	if c.writeEpoch.Load() != epoch {
		c.dirty.Store(true)
		c.requestSync()
	}
	c.syncFailureLogged.Store(false)
	return nil
}

func (c *readCache) syncOnce(remote *Store, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	err := c.syncRemote(ctx, remote)
	cancel()
	if err != nil {
		c.dirty.Store(true)
		c.setSyncError(err)
		pingCtx, pingCancel := context.WithTimeout(context.Background(), time.Second)
		pingErr := remote.r.PingContext(pingCtx)
		pingCancel()
		if pingErr != nil {
			c.setOffline(pingErr)
			return false
		}
		if c.syncFailureLogged.CompareAndSwap(false, true) {
			log.Print("WARN: database cache reconciliation failed")
		}
		return true
	}
	return true
}

func (c *readCache) setOffline(err error) {
	if err != nil {
		c.recoveryMu.Lock()
		c.lastError = RedactDatabaseError(err)
		c.recoveryMu.Unlock()
	}
	wasOffline := c.remoteUnavailable.Swap(true)
	if c.offlineSince.Load() == 0 {
		c.offlineSince.Store(time.Now().UTC().Unix())
	}
	c.offline.Store(true)
	if c.root != nil && c.usable.Load() {
		c.root.route.Store(&Store{w: c.writer, r: c.db, cache: c})
	}
	if !wasOffline {
		c.outageReplayed.Store(0)
		c.outageConflicts.Store(0)
		c.notifyMaintenance(true)
	}
}

func (c *readCache) setOnline() {
	wasOffline := c.remoteUnavailable.Load()
	c.finishOnlineState(nil)
	if wasOffline {
		c.notifyMaintenance(false)
	}
}

func (c *readCache) finishOnlineState(fallback *Store) {
	c.remoteMu.Lock()
	remote := c.remoteStore
	c.remoteMu.Unlock()
	if remote == nil {
		remote = fallback
	}
	if c.root != nil {
		if remote != nil {
			c.root.route.Store(remote)
		} else {
			c.root.route.Store(c.root)
		}
	}
	c.remoteUnavailable.Store(false)
	c.offline.Store(false)
	c.usable.Store(true)
	c.offlineSince.Store(0)
	c.retryAttempts.Store(0)
	c.lastAttempt.Store(0)
	c.recoveryMu.Lock()
	c.lastError = ""
	c.recoveryMu.Unlock()
	c.recoveryExhausted.Store(false)
}

func (c *readCache) notifyMaintenance(offline bool) {
	c.recoveryMu.RLock()
	hook := c.maintenanceHook
	c.recoveryMu.RUnlock()
	if hook != nil && c.root != nil {
		hook(offline, c.root.RecoveryStatus())
	}
}

func (c *readCache) markRecoveryExhausted() {
	c.recoveryExhausted.Store(true)
	c.recoveryMu.RLock()
	hook := c.exhaustionHook
	c.recoveryMu.RUnlock()
	if hook != nil && c.exhaustionReported.CompareAndSwap(false, true) {
		hook(c.retryAttempts.Load())
	}
}

func (c *readCache) loop(remote *Store, interval time.Duration) {
	defer close(c.done)
	if interval <= 0 {
		interval = 30 * time.Second
	}
	retryInterval := c.retryInterval
	if retryInterval <= 0 {
		retryInterval = interval
	}
	syncTicker := time.NewTicker(interval)
	retryTicker := time.NewTicker(retryInterval)
	defer syncTicker.Stop()
	defer retryTicker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-c.syncRequested:
			if remote != nil && !c.maintenanceOnly && !c.syncOnce(remote, max(interval, 30*time.Second)) {
				remote = nil
			}
		case <-syncTicker.C:
			if remote == nil || c.maintenanceOnly {
				continue
			}
			if !c.syncOnce(remote, interval) {
				remote = nil
			}
		case <-retryTicker.C:
			if c.recoveryExhausted.Load() {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), max(retryInterval, 30*time.Second))
			if c.remoteUnavailable.Load() {
				if c.maxAttempts > 0 && c.retryAttempts.Load() >= c.maxAttempts {
					c.markRecoveryExhausted()
					cancel()
					continue
				}
				c.retryAttempts.Add(1)
				c.lastAttempt.Store(time.Now().UTC().Unix())
			}
			if remote == nil {
				if reopened, err := c.openRemote(); err == nil {
					if !c.maintenanceOnly {
						err = c.syncRemote(ctx, reopened)
					}
					if err == nil {
						reopened.cache = c
						c.remoteMu.Lock()
						if c.remoteStore != nil {
							c.remoteStore.cache = nil
							_ = c.remoteStore.Close()
						}
						c.remoteStore = reopened
						c.remoteMu.Unlock()
						remote = reopened
					} else {
						_ = reopened.Close()
						c.dirty.Store(true)
						c.setSyncError(err)
						if c.syncFailureLogged.CompareAndSwap(false, true) {
							log.Print("WARN: database cache reconciliation failed")
						}
					}
				}
			}
			if remote != nil && c.remoteUnavailable.Load() {
				if !c.maintenanceOnly {
					if err := remote.r.PingContext(ctx); err != nil {
						cancel()
						continue
					}
				}
				if c.recoveryPending.Load() {
					if err := c.recover(ctx); err != nil {
						cancel()
						continue
					}
					c.recoveryPending.Store(false)
				}
				if c.maintenanceOnly {
					c.setOnline()
				} else if err := c.syncRemote(ctx, remote); err != nil {
					c.dirty.Store(true)
					c.setSyncError(err)
					if c.syncFailureLogged.CompareAndSwap(false, true) {
						log.Print("WARN: database cache reconciliation failed")
					}
				}
			}
			cancel()
		}
	}
}

func (c *readCache) setSyncError(err error) {
	if c == nil || err == nil {
		return
	}
	c.recoveryMu.Lock()
	c.lastError = RedactDatabaseError(err)
	c.recoveryMu.Unlock()
}

func (c *readCache) recover(ctx context.Context) error {
	c.recoveryMu.RLock()
	hook := c.recoveryHook
	c.recoveryMu.RUnlock()
	if hook == nil {
		return errors.New("db: recovery initialization is not ready")
	}
	return hook(ctx)
}

func (c *readCache) sync(ctx context.Context, remote *sql.DB) (resultErr error) {
	return c.syncMode(ctx, remote, false)
}

func (c *readCache) syncFullTables(ctx context.Context, remote *sql.DB) (resultErr error) {
	c.dirty.Store(true)
	conn, err := c.writer.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, conn.Close()) }()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, resetErr := conn.ExecContext(resetCtx, `PRAGMA foreign_keys=ON`)
		resultErr = errors.Join(resultErr, resetErr)
	}()
	if _, err := conn.ExecContext(ctx, `UPDATE mirror_control SET suppress=1 WHERE id=1`); err != nil {
		return fmt.Errorf("db: enable mirror journal suppression: %w", err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, resetErr := conn.ExecContext(resetCtx, `UPDATE mirror_control SET suppress=0 WHERE id=1`)
		resultErr = errors.Join(resultErr, resetErr)
	}()
	remoteTx, err := remote.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err := remoteTx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: rollback full mirror source snapshot: %w", err))
		}
	}()
	oldestSync := time.Now().UTC().Unix()
	for _, table := range cacheTables {
		columns, keys, err := sqliteTableColumns(ctx, c.db, table)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return fmt.Errorf("db: mirror table %s has no primary key", table)
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("db: begin full mirror transaction for %s: %w", table, err)
		}
		committed := false
		func() {
			defer func() {
				if !committed {
					resultErr = errors.Join(resultErr, tx.Rollback())
				}
			}()
			if err := ensureCacheMetadata(ctx, tx); err != nil {
				resultErr = errors.Join(resultErr, err)
				return
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteSQLIdentifier(table)); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("db: clear full mirror table %s: %w", table, err))
				return
			}
			projection := make([]string, len(columns))
			for i, column := range columns {
				projection[i] = quoteSQLIdentifier(column)
			}
			rows, err := remoteTx.QueryContext(ctx, `SELECT `+strings.Join(projection, ",")+` FROM `+quoteSQLIdentifier(table))
			if err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("db: full mirror query failed for %s: %w", table, err))
				return
			}
			if err := applyCacheRows(ctx, tx, rows, table, columns, keys, c.mirrorKey); err != nil {
				resultErr = errors.Join(resultErr, err)
				return
			}
			watermark := ""
			for _, column := range columns {
				if column == "updated_at" {
					var value any
					if err := remoteTx.QueryRowContext(ctx, `SELECT MAX("updated_at") FROM `+quoteSQLIdentifier(table)).Scan(&value); err != nil {
						resultErr = errors.Join(resultErr, err)
						return
					}
					if value != nil {
						watermark = fmt.Sprint(value)
					}
				}
			}
			now := time.Now().UTC().Unix()
			if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table, now, watermark); err != nil {
				resultErr = errors.Join(resultErr, err)
				return
			}
			if err := tx.Commit(); err != nil {
				resultErr = errors.Join(resultErr, err)
				return
			}
			committed = true
			if now < oldestSync {
				oldestSync = now
			}
		}()
		if resultErr != nil {
			return resultErr
		}
	}
	c.lastSync.Store(time.Unix(oldestSync, 0).UnixNano())
	c.dirty.Store(false)
	return nil
}

func (c *readCache) syncMode(ctx context.Context, remote *sql.DB, forceFull bool) (resultErr error) {
	tx, err := c.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: rollback local cache sync: %w", err))
		}
	}()
	remoteTx, err := remote.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: begin cache source snapshot: %w", err)
	}
	defer func() {
		if err := remoteTx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: rollback cache source snapshot: %w", err))
		}
	}()
	if err := ensureCacheMetadata(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET suppress=1 WHERE id=1`); err != nil {
		return err
	}
	for _, table := range excludedCacheTables {
		present, err := sqliteTableExists(ctx, c.db, table, false)
		if err != nil {
			return err
		}
		if present {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteSQLIdentifier(table)); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS _cache_metadata`); err != nil {
		return err
	}
	columnsByTable := make(map[string][]string, len(cacheTables))
	updatedByTable := make(map[string]bool, len(cacheTables))
	keysByTable := make(map[string][]string, len(cacheTables))
	watermarks := make(map[string]sql.NullString, len(cacheTables))
	for _, table := range cacheTables {
		columns, keys, err := sqliteTableColumns(ctx, c.db, table)
		if err != nil {
			return err
		}
		columnsByTable[table], keysByTable[table] = columns, keys
		for _, column := range columns {
			if column == "updated_at" {
				updatedByTable[table] = true
			}
		}
		var watermark string
		err = tx.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name=?`, table).Scan(&watermark)
		if err == nil {
			watermarks[table] = sql.NullString{String: watermark, Valid: true}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	for i := len(cacheTables) - 1; i >= 0; i-- {
		table := cacheTables[i]
		if forceFull || !updatedByTable[table] || !watermarks[table].Valid {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteSQLIdentifier(table)); err != nil {
				return err
			}
		}
	}
	oldestSync := time.Now().UTC().Unix()
	for _, table := range cacheTables {
		columns, keys := columnsByTable[table], keysByTable[table]
		if len(keys) == 0 {
			return fmt.Errorf("db: cache table %s has no primary key", table)
		}
		projection := make([]string, len(columns))
		for i, column := range columns {
			projection[i] = quoteSQLIdentifier(column)
		}
		query := `SELECT ` + strings.Join(projection, ",") + ` FROM ` + quoteSQLIdentifier(table)
		incremental := !forceFull && updatedByTable[table] && watermarks[table].Valid
		if incremental {
			query += ` WHERE "updated_at" >= ? ORDER BY "updated_at"`
		}
		args := []any{}
		if incremental {
			args = append(args, watermarks[table].String)
		}
		rows, err := remoteTx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("db: cache changed-row query failed for %s: %w", table, err)
		}
		if err := applyCacheRows(ctx, tx, rows, table, columns, keys, c.mirrorKey); err != nil {
			return err
		}
		if err := reconcileCacheDeletes(ctx, tx, remoteTx, table, keys); err != nil {
			return err
		}
		watermark := ""
		if updatedByTable[table] {
			var value any
			if err := remoteTx.QueryRowContext(ctx, `SELECT MAX("updated_at") FROM `+quoteSQLIdentifier(table)).Scan(&value); err != nil {
				return fmt.Errorf("db: read cache watermark for %s: %w", table, err)
			}
			if value != nil {
				watermark = fmt.Sprint(value)
			}
		}
		now := time.Now().UTC().Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table, now, watermark); err != nil {
			return err
		}
		if now < oldestSync {
			oldestSync = now
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET suppress=0 WHERE id=1`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	c.lastSync.Store(time.Unix(oldestSync, 0).UnixNano())
	c.dirty.Store(false)
	return nil
}

func prepareCache(ctx context.Context, local *Store) (resultErr error) {
	if err := EnsureSchema(ctx, local); err != nil {
		return err
	}
	tx, err := local.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: rollback cache preparation: %w", err))
		}
	}()
	if err := ensureCacheMetadata(ctx, tx); err != nil {
		return err
	}
	for _, table := range excludedCacheTables {
		present, err := sqliteTableExists(ctx, local.r, table, false)
		if err != nil {
			return err
		}
		if present {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteSQLIdentifier(table)); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS _cache_metadata`); err != nil {
		return err
	}
	return tx.Commit()
}

func ensureCacheMetadata(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at INTEGER NOT NULL, watermark TEXT NOT NULL DEFAULT '')`)
	return err
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, table string) (columns []string, primary []string, resultErr error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+quoteSQLIdentifier(table)+`)`)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: close cache table columns for %s: %w", table, err))
		}
	}()
	type columnInfo struct {
		name string
		pk   int
	}
	var keys []columnInfo
	for rows.Next() {
		var cid, notnull, pk int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notnull, &defaultValue, &pk); err != nil {
			return nil, nil, err
		}
		columns = append(columns, name)
		if pk > 0 {
			keys = append(keys, columnInfo{name: name, pk: pk})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].pk < keys[j].pk })
	primary = make([]string, len(keys))
	for i := range keys {
		primary[i] = keys[i].name
	}
	return columns, primary, nil
}

func applyCacheRows(ctx context.Context, tx *sql.Tx, rows *sql.Rows, table string, columns, keys []string, mirrorKey []byte) (resultErr error) {
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: close cache rows for %s: %w", table, err))
		}
	}()
	quotedColumns := make([]string, len(columns))
	for i, column := range columns {
		quotedColumns[i] = quoteSQLIdentifier(column)
	}
	quotedKeys := make([]string, len(keys))
	keySet := make(map[string]bool, len(keys))
	for i, key := range keys {
		quotedKeys[i] = quoteSQLIdentifier(key)
		keySet[key] = true
	}
	updates := make([]string, 0, len(columns)-len(keys))
	for _, column := range columns {
		if !keySet[column] {
			quoted := quoteSQLIdentifier(column)
			updates = append(updates, quoted+`=excluded.`+quoted)
		}
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",")
	statement := `INSERT INTO ` + quoteSQLIdentifier(table) + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + marks + `) ON CONFLICT (` + strings.Join(quotedKeys, ",") + `) DO UPDATE SET ` + strings.Join(updates, ",")
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		for i, value := range values {
			blob, emptyBlob := value.([]byte)
			if table == "security_reports" && columns[i] == "body_enc" && (value == nil || (emptyBlob && blob == nil)) {
				values[i] = []byte{}
			}
			if table == "app_secrets" && columns[i] == "value" {
				if len(mirrorKey) != 32 {
					return errors.New("db: encrypted app_secrets mirror requires a 32-byte key")
				}
				plain, ok := value.(string)
				if !ok {
					return errors.New("db: app_secrets value has an invalid type")
				}
				nameIndex := -1
				for columnIndex, column := range columns {
					if column == "name" {
						nameIndex = columnIndex
						break
					}
				}
				if nameIndex < 0 {
					return errors.New("db: app_secrets schema has no name key")
				}
				var existing string
				lookupErr := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, values[nameIndex]).Scan(&existing)
				if lookupErr == nil {
					if previous, decryptErr := decryptMirrorSecret(mirrorKey, existing); decryptErr == nil && previous == plain {
						values[i] = existing
						continue
					}
				} else if !errors.Is(lookupErr, sql.ErrNoRows) {
					return lookupErr
				}
				sealed, err := encryptMirrorSecret(mirrorKey, plain)
				if err != nil {
					return fmt.Errorf("db: encrypt mirrored app_secret")
				}
				values[i] = sealed
			}
		}
		if _, err := tx.ExecContext(ctx, statement, values...); err != nil {
			return fmt.Errorf("db: apply cache row for %s: %w", table, err)
		}
	}
	return rows.Err()
}

func reconcileCacheDeletes(ctx context.Context, tx *sql.Tx, remote *sql.Tx, table string, keys []string) error {
	quoted := make([]string, len(keys))
	for i, key := range keys {
		quoted[i] = quoteSQLIdentifier(key)
	}
	selectKeys := `SELECT ` + strings.Join(quoted, ",") + ` FROM ` + quoteSQLIdentifier(table)
	remoteRows, err := remote.QueryContext(ctx, selectKeys)
	if err != nil {
		return err
	}
	remoteKeys := make(map[string]struct{})
	for remoteRows.Next() {
		values := make([]any, len(keys))
		dest := make([]any, len(keys))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := remoteRows.Scan(dest...); err != nil {
			_ = remoteRows.Close()
			return err
		}
		remoteKeys[cacheRowKey(values)] = struct{}{}
	}
	if err := remoteRows.Err(); err != nil {
		_ = remoteRows.Close()
		return err
	}
	if err := remoteRows.Close(); err != nil {
		return err
	}
	localRows, err := tx.QueryContext(ctx, selectKeys)
	if err != nil {
		return err
	}
	var deleted [][]any
	for localRows.Next() {
		values := make([]any, len(keys))
		dest := make([]any, len(keys))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := localRows.Scan(dest...); err != nil {
			_ = localRows.Close()
			return err
		}
		if _, exists := remoteKeys[cacheRowKey(values)]; !exists {
			deleted = append(deleted, values)
		}
	}
	if err := localRows.Err(); err != nil {
		_ = localRows.Close()
		return err
	}
	if err := localRows.Close(); err != nil {
		return err
	}
	where := make([]string, len(keys))
	for i, key := range keys {
		where[i] = quoteSQLIdentifier(key) + `=?`
	}
	statement := `DELETE FROM ` + quoteSQLIdentifier(table) + ` WHERE ` + strings.Join(where, ` AND `)
	for _, values := range deleted {
		if _, err := tx.ExecContext(ctx, statement, values...); err != nil {
			return err
		}
	}
	return nil
}

func cacheRowKey(values []any) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf("%T:%v", value, value)
	}
	return strings.Join(parts, "\x00")
}

func sqliteTableExists(ctx context.Context, db *sql.DB, table string, remote bool) (bool, error) {
	for _, name := range []string{table, "srv_" + table} {
		var found int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&found)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if !remote {
			break
		}
	}
	return false, nil
}

func (c *readCache) close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() { close(c.stop); <-c.done })
	c.remoteMu.Lock()
	var remoteErr error
	if c.remoteStore != nil {
		c.remoteStore.cache = nil
		remoteErr = c.remoteStore.Close()
		c.remoteStore = nil
	}
	c.remoteMu.Unlock()
	return errors.Join(remoteErr, c.db.Close(), c.writer.Close())
}
