package db

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/shortner/src/metrics"
)

// Store owns the independent read and write pools for a database.
type Store struct {
	w               *sql.DB
	r               *sql.DB
	dialect         sqlDialect
	busyObserver    func(time.Duration, string)
	readOnly        bool
	cache           *readCache
	route           atomic.Pointer[Store]
	anomalous       atomic.Bool
	hookMu          sync.RWMutex
	maintenanceHook func(bool, RecoveryStatus)
}

const sqlServerIntegrityCheck = "DBCC CHECKDB WITH NO_INFOMSGS, TABLERESULTS"

func (s *Store) current() *Store {
	if s == nil {
		return nil
	}
	if routed := s.route.Load(); routed != nil {
		return routed
	}
	return s
}

// SetBusyObserver connects wait telemetry without coupling storage to logging.
func (s *Store) SetBusyObserver(observer func(time.Duration, string)) {
	if observer == nil {
		return
	}
	previous := s.busyObserver
	s.busyObserver = func(wait time.Duration, caller string) {
		if previous != nil {
			previous(wait, caller)
		}
		observer(wait, caller)
	}
}

// Handle is the query surface accepted by legacy model helpers. New code should
// use Store.Read and Store.Write so reads and mutations choose the right pool.
type Handle interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	PingContext(context.Context) error
}

type transactionBeginner interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

// ExecContext routes single-statement mutations through the serialized writer.
func (s *Store) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

// Exec is a convenience wrapper for code that does not carry a context.
func (s *Store) Exec(query string, args ...any) (sql.Result, error) {
	return s.ExecContext(context.Background(), query, args...)
}

// QueryContext reads from the query-only pool.
func (s *Store) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.Read(ctx).QueryContext(ctx, query, args...)
}

// Query is a convenience wrapper for code that does not carry a context.
func (s *Store) Query(query string, args ...any) (*sql.Rows, error) {
	return s.QueryContext(context.Background(), query, args...)
}

// QueryRowContext reads from the query-only pool.
func (s *Store) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return s.Read(ctx).QueryRowContext(ctx, query, args...)
}

// QueryRow is a convenience wrapper for code that does not carry a context.
func (s *Store) QueryRow(query string, args ...any) *sql.Row {
	return s.QueryRowContext(context.Background(), query, args...)
}

// PingContext verifies the query-only pool can reach the SQLite file.
func (s *Store) PingContext(ctx context.Context) error {
	s = s.current()
	if s.cache != nil && s.cache.remoteUnavailable.Load() {
		return errors.New("db: remote database unavailable")
	}
	return s.r.PingContext(ctx)
}

// Offline reports that the remote database connection is unavailable.
func (s *Store) Offline() bool {
	s = s.current()
	return s != nil && (s.anomalous.Load() || s.cache != nil && s.cache.remoteUnavailable.Load())
}

// RecoveryStatus exposes public-safe retry state for health reporting.
type RecoveryStatus struct {
	Offline       bool
	CacheUsable   bool
	Enabled       bool
	Exhausted     bool
	Since         time.Time
	Attempts      uint64
	LastAttempt   time.Time
	RetryInterval time.Duration
	Replayed      uint64
	Conflicts     uint64
	LastError     string
}

// RecoveryStatus reports remote database availability and retry progress.
func (s *Store) RecoveryStatus() RecoveryStatus {
	s = s.current()
	if s == nil {
		return RecoveryStatus{}
	}
	status := RecoveryStatus{
		Offline:     s.anomalous.Load() || s.cache != nil && s.cache.remoteUnavailable.Load(),
		CacheUsable: s.cache != nil && s.cache.usable.Load(),
		Enabled:     s.cache == nil || !s.cache.recoveryExhausted.Load(),
		Exhausted:   s.cache != nil && s.cache.recoveryExhausted.Load(),
	}
	if s.cache != nil {
		status.Replayed = s.cache.outageReplayed.Load()
		status.Conflicts = s.cache.outageConflicts.Load()
		status.Attempts = s.cache.retryAttempts.Load()
		s.cache.recoveryMu.RLock()
		status.LastError = s.cache.lastError
		s.cache.recoveryMu.RUnlock()
		if seconds := s.cache.offlineSince.Load(); seconds > 0 {
			status.Since = time.Unix(seconds, 0).UTC()
		}
		if seconds := s.cache.lastAttempt.Load(); seconds > 0 {
			status.LastAttempt = time.Unix(seconds, 0).UTC()
		}
		status.RetryInterval = s.cache.retryInterval
	}
	return status
}

// SetMirrorConflictHook installs a callback for remote-wins journal conflicts.
func (s *Store) SetMirrorConflictHook(hook func(table, rowKey, localStamp, remoteStamp string)) {
	s = s.current()
	if s == nil || s.cache == nil {
		return
	}
	s.cache.recoveryMu.Lock()
	s.cache.conflictHook = hook
	s.cache.recoveryMu.Unlock()
}

func (s *Store) enterAnomaly() {
	s = s.current()
	if s == nil || !s.anomalous.CompareAndSwap(false, true) {
		return
	}
	s.hookMu.RLock()
	hook := s.maintenanceHook
	s.hookMu.RUnlock()
	if hook != nil {
		hook(true, s.RecoveryStatus())
	}
}

// CheckIntegrity runs the scheduled integrity and foreign-key checks. Any
// non-ok integrity row or foreign-key violation permanently gates writes
// until the process restarts after repair.
func (s *Store) CheckIntegrity(ctx context.Context) error {
	s = s.current()
	if s == nil {
		return errors.New("db: store unavailable")
	}
	switch s.dialect {
	case dialectPostgres:
		return nil
	case dialectMySQL:
		return s.checkMySQLIntegrity(ctx)
	case dialectSQLServer:
		rows, err := s.w.QueryContext(ctx, sqlServerIntegrityCheck)
		if err != nil {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		foundError := false
		for {
			for rows.Next() {
				foundError = true
				break
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				s.enterAnomaly()
				return errors.Join(ErrDatabaseMaintenance, err)
			}
			if !rows.NextResultSet() {
				break
			}
		}
		if err := rows.Close(); err != nil {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		if foundError {
			s.enterAnomaly()
			return ErrDatabaseMaintenance
		}
		return nil
	}
	rows, err := s.w.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		if IsDatabaseAnomaly(err) {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		return err
	}
	valid := true
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			_ = rows.Close()
			return err
		}
		if result != "ok" {
			valid = false
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if !valid {
		s.enterAnomaly()
		return ErrDatabaseMaintenance
	}
	rows, err = s.w.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		if IsDatabaseAnomaly(err) {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		return err
	}
	violation := rows.Next()
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if violation {
		s.enterAnomaly()
		return ErrDatabaseMaintenance
	}
	return nil
}

func (s *Store) checkMySQLIntegrity(ctx context.Context) error {
	for _, statement := range mysqlIntegrityCheckStatements() {
		rows, err := s.w.QueryContext(ctx, statement)
		if err != nil {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		valid, found := true, false
		for rows.Next() {
			var tableName, operation, messageType, message string
			if err := rows.Scan(&tableName, &operation, &messageType, &message); err != nil {
				_ = rows.Close()
				s.enterAnomaly()
				return errors.Join(ErrDatabaseMaintenance, err)
			}
			found = true
			if !mysqlCheckTableHealthy(messageType, message) {
				valid = false
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			s.enterAnomaly()
			return errors.Join(ErrDatabaseMaintenance, err)
		}
		if !found || !valid {
			s.enterAnomaly()
			return ErrDatabaseMaintenance
		}
	}
	return nil
}

func mysqlIntegrityCheckStatements() []string {
	schema := expectedSchema()
	tables := make([]string, 0, len(schema))
	for table := range schema {
		tables = append(tables, table)
	}
	sort.Strings(tables)
	statements := make([]string, 0, len(tables))
	for _, table := range tables {
		statements = append(statements, `CHECK TABLE `+quoteSQLIdentifier("srv_"+table))
	}
	return statements
}

func mysqlCheckTableHealthy(messageType, message string) bool {
	return strings.EqualFold(messageType, "status") && strings.EqualFold(message, "OK")
}

// CacheUsable reports whether the local mirror has a successful snapshot.
func (s *Store) CacheUsable() bool {
	s = s.current()
	return s != nil && s.cache != nil && s.cache.usable.Load()
}

// Syncing reports whether a reconnect full synchronization is in progress.
func (s *Store) Syncing() bool {
	s = s.current()
	return s != nil && s.cache != nil && s.cache.syncing.Load()
}

// HasLocalMirror reports whether this store has a configured local mirror.
func (s *Store) HasLocalMirror() bool {
	s = s.current()
	return s != nil && s.cache != nil
}

// MirrorFallback reports whether a usable mirror currently serves an outage.
func (s *Store) MirrorFallback() bool {
	s = s.current()
	return s != nil && s.cache != nil && s.cache.remoteUnavailable.Load() && s.cache.usable.Load()
}

// SetRecoveryHook installs the initialization that must finish before a
// database that started offline can leave maintenance mode.
func (s *Store) SetRecoveryHook(hook func(context.Context) error) {
	s = s.current()
	if s == nil || s.cache == nil {
		return
	}
	s.cache.recoveryMu.Lock()
	s.cache.recoveryHook = hook
	s.cache.recoveryMu.Unlock()
}

// SetMaintenanceHook observes entry to and recovery from database maintenance.
func (s *Store) SetMaintenanceHook(hook func(bool, RecoveryStatus)) {
	s = s.current()
	if s == nil {
		return
	}
	s.hookMu.Lock()
	s.maintenanceHook = hook
	s.hookMu.Unlock()
	if s.cache == nil {
		if hook != nil && s.Offline() {
			hook(true, s.RecoveryStatus())
		}
		return
	}
	s.cache.recoveryMu.Lock()
	s.cache.maintenanceHook = hook
	s.cache.recoveryMu.Unlock()
	if hook != nil && s.Offline() {
		hook(true, s.RecoveryStatus())
	}
}

// SetRecoveryExhaustedHook installs the one-time max-attempt notification.
func (s *Store) SetRecoveryExhaustedHook(hook func(uint64)) {
	s = s.current()
	if s == nil || s.cache == nil {
		return
	}
	s.cache.recoveryMu.Lock()
	s.cache.exhaustionHook = hook
	s.cache.recoveryMu.Unlock()
	if hook != nil && s.cache.recoveryExhausted.Load() {
		s.cache.markRecoveryExhausted()
	}
}

// Probe verifies a trivial query succeeds through both independently pooled
// database handles, so a read-only cache cannot mask a failed writer.
func (s *Store) Probe(ctx context.Context) error {
	s = s.current()
	if s.cache != nil && s.cache.remoteUnavailable.Load() {
		return errors.New("db: remote database unavailable")
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 5*time.Second)
	var writeValue int
	err := s.w.QueryRowContext(writeCtx, `SELECT 1`).Scan(&writeValue)
	cancelWrite()
	if err != nil {
		if s.cache != nil {
			s.cache.setOffline(err)
		}
		return fmt.Errorf("write handle probe failed: %w", err)
	}
	readCtx, cancelRead := context.WithTimeout(ctx, 5*time.Second)
	defer cancelRead()
	var readValue int
	if err := s.r.QueryRowContext(readCtx, `SELECT 1`).Scan(&readValue); err != nil {
		return fmt.Errorf("read handle probe failed: %w", err)
	}
	if s.cache != nil {
		if err := s.cache.db.QueryRowContext(readCtx, `SELECT 1`).Scan(&readValue); err != nil {
			return fmt.Errorf("cache handle probe failed: %w", err)
		}
	}
	return nil
}

// IssueCaptchaChallenge persists only the answer digest for a single-use challenge.
func (s *Store) IssueCaptchaChallenge(ctx context.Context, id, answerHash string, createdAt, expiresAt time.Time) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO captcha_challenges(id,answer_hash,created_at,expires_at) VALUES(?,?,?,?)`, id, answerHash, createdAt.UTC().Unix(), expiresAt.UTC().Unix())
		return err
	})
}

// ConsumeCaptchaChallenge atomically consumes a valid, unexpired challenge.
func (s *Store) ConsumeCaptchaChallenge(ctx context.Context, id, answerHash string, now time.Time) (bool, error) {
	consumed := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		consumed = false
		var stored string
		var expiry int64
		err := tx.QueryRowContext(ctx, `SELECT answer_hash,expires_at FROM captcha_challenges WHERE id=?`, id).Scan(&stored, &expiry)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		found := err == nil
		if _, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id=?`, id); err != nil {
			return err
		}
		if found && expiry > now.UTC().Unix() && len(stored) == len(answerHash) {
			consumed = subtle.ConstantTimeCompare([]byte(stored), []byte(answerHash)) == 1
		}
		return nil
	})
	return consumed, err
}

// PruneCaptchaChallenges deletes expired rows in bounded batches.
func (s *Store) PruneCaptchaChallenges(ctx context.Context, now time.Time, limit int) (int64, error) {
	if limit < 1 || limit > 500 {
		limit = 500
	}
	var deleted int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id IN (SELECT id FROM captcha_challenges WHERE expires_at<=? ORDER BY expires_at LIMIT ?)`, now.UTC().Unix(), limit)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

// OpenSQLite opens a SQLite store with separate read and write handles.
func OpenSQLite(path string, readers int) (*Store, error) {
	return openSQLiteWithDriver(path, readers, "sqlite")
}

func openSQLiteWithMetrics(path string, readers int, m *metrics.Metrics) (*Store, error) {
	driverName := "sqlite"
	if m != nil {
		tmp, err := sql.Open("sqlite", "file::memory:")
		if err == nil {
			driverName = m.RegisterInstrumentedDriver("sqlite", tmp.Driver())
			_ = tmp.Close()
		}
	}
	s, err := openSQLiteWithDriver(path, readers, driverName)
	if err != nil {
		return nil, err
	}
	if m != nil {
		s.SetBusyObserver(func(wait time.Duration, _ string) {
			m.DBBusyTotal.Inc()
			m.DBWriteWaitSeconds.Observe(wait.Seconds())
		})
	}
	return s, nil
}

// OpenReadOnlySQLite opens two independent read-only handles without changing
// the database journal mode. It is intended for backup validation and restore
// authorization, where opening the supplied file must not mutate it.
func OpenReadOnlySQLite(path string, readers int) (*Store, error) {
	if readers < 1 {
		readers = 1
	}
	base := "file:" + escapeDSNPath(path) + "?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"
	w, err := sql.Open("sqlite", base)
	if err != nil {
		return nil, fmt.Errorf("db: open read-only handle %s: %w", path, err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	r, err := sql.Open("sqlite", base)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("db: open read pool %s: %w", path, err)
	}
	r.SetMaxOpenConns(readers)
	r.SetMaxIdleConns(readers)
	r.SetConnMaxLifetime(0)
	s := &Store{w: w, r: r, readOnly: true, dialect: dialectSQLite}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, handle := range []*sql.DB{w, r} {
		var queryOnly, busyTimeout int
		if err := handle.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil || queryOnly != 1 {
			_ = s.Close()
			if err != nil {
				return nil, fmt.Errorf("db: query-only check for %s: %w", path, err)
			}
			return nil, fmt.Errorf("db: handle for %s is not query-only", path)
		}
		if err := handle.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout != 10000 {
			_ = s.Close()
			if err != nil {
				return nil, fmt.Errorf("db: busy timeout check for %s: %w", path, err)
			}
			return nil, fmt.Errorf("db: busy timeout for %s is %d ms, want 10000", path, busyTimeout)
		}
	}
	return s, nil
}

func openSQLiteWithDriver(path string, readers int, driverName string) (*Store, error) {
	if readers < 1 {
		readers = 1
	}
	base := "file:" + escapeDSNPath(path) + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	w, err := sql.Open(driverName, base+"&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("db: open write handle %s: %w", path, err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	r, err := sql.Open(driverName, base+"&_pragma=query_only(1)")
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("db: open read handle %s: %w", path, err)
	}
	r.SetMaxOpenConns(readers)
	r.SetMaxIdleConns(readers)
	r.SetConnMaxLifetime(0)
	s := &Store{w: w, r: r, dialect: dialectSQLite}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var mode string
	if err := w.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
		_ = s.Close()
		if err != nil {
			return nil, fmt.Errorf("db: journal mode check for %s: %w", path, err)
		}
		return nil, fmt.Errorf("db: journal mode for %s is %q, want wal", path, mode)
	}
	var queryOnly int
	if err := r.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil || queryOnly != 1 {
		_ = s.Close()
		if err != nil {
			return nil, fmt.Errorf("db: query-only check for %s: %w", path, err)
		}
		return nil, fmt.Errorf("db: read handle for %s is not query-only", path)
	}
	for _, handle := range []*sql.DB{w, r} {
		var busyTimeout, synchronous int
		if err := handle.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("db: busy timeout check for %s: %w", path, err)
		}
		if busyTimeout != 10000 {
			_ = s.Close()
			return nil, fmt.Errorf("db: busy timeout for %s is %d ms, want 10000", path, busyTimeout)
		}
		if err := handle.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("db: synchronous mode check for %s: %w", path, err)
		}
		if synchronous != 1 {
			_ = s.Close()
			return nil, fmt.Errorf("db: synchronous mode for %s is %d, want NORMAL", path, synchronous)
		}
	}
	return s, nil
}

// SnapshotSQLite produces a consistent SQLite snapshot with VACUUM INTO.
func SnapshotSQLite(ctx context.Context, source, destination string) error {
	s, err := OpenSQLite(source, 1)
	if err != nil {
		return err
	}
	resultErr := s.VacuumInto(ctx, destination)
	if err := s.Close(); err != nil {
		resultErr = errors.Join(resultErr, fmt.Errorf("db: close snapshot source: %w", err))
	}
	return resultErr
}

// Read returns the query-only database handle. Callers must issue only reads.
func (s *Store) Read(ctx context.Context) *sql.DB {
	s = s.current()
	if s.cache != nil {
		return s.cache.reader(ctx, s.r)
	}
	return s.r
}

// Write runs a callback in a bounded immediate transaction, retrying lock errors.
func (s *Store) Write(parent context.Context, fn func(*sql.Tx) error) error {
	return s.writeWithTimeout(parent, 10*time.Second, fn)
}

func (s *Store) writeWithTimeout(parent context.Context, timeout time.Duration, fn func(*sql.Tx) error) error {
	if target := s.current(); target != s {
		return target.Write(parent, fn)
	}
	if s.cache != nil && s.cache.root != nil {
		if target := s.cache.root.current(); target != s {
			return target.Write(parent, fn)
		}
	}
	if s.cache != nil && s.cache.syncing.Load() {
		return errors.New("db: writes are temporarily unavailable during mirror synchronization")
	}
	if s.cache != nil && s.cache.remoteUnavailable.Load() {
		s.cache.journalMu.Lock()
		if s.cache.syncing.Load() {
			s.cache.journalMu.Unlock()
			return errors.New("db: writes are temporarily unavailable during mirror synchronization")
		}
		if s.cache.root != nil {
			target := s.cache.root.current()
			if target != s {
				s.cache.journalMu.Unlock()
				return target.Write(parent, fn)
			}
		}
		defer s.cache.journalMu.Unlock()
	}
	if s.readOnly {
		return errors.New("db: write attempted on read-only store")
	}
	if s.anomalous.Load() {
		return ErrDatabaseMaintenance
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var busyWait time.Duration
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		attemptStarted := time.Now()
		err = s.writeOnce(ctx, fn)
		if isBusy(err) {
			busyWait += time.Since(attemptStarted)
		}
		if !isBusy(err) || ctx.Err() != nil {
			if busyWait > 0 && s.busyObserver != nil {
				s.busyObserver(busyWait, writeCaller())
			}
			if ctx.Err() != nil && err != nil {
				return ctx.Err()
			}
			if IsDatabaseAnomaly(err) {
				s.enterAnomaly()
				return errors.Join(ErrDatabaseMaintenance, err)
			}
			if err == nil && s.cache != nil {
				s.cache.writeEpoch.Add(1)
				s.cache.dirty.Store(true)
				s.cache.requestSync()
			}
			if err != nil && s.cache != nil {
				pingCtx, pingCancel := context.WithTimeout(context.Background(), time.Second)
				pingErr := s.r.PingContext(pingCtx)
				pingCancel()
				if pingErr != nil {
					s.cache.setOffline(pingErr)
					if s.cache.usable.Load() {
						if s.cache.syncing.Load() {
							return errors.New("db: writes are temporarily unavailable during mirror synchronization")
						}
						local := &Store{w: s.cache.writer, r: s.cache.db, cache: s.cache}
						return local.writeWithTimeout(ctx, timeout, fn)
					}
				}
			}
			return err
		}
		wait := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			if busyWait > 0 && s.busyObserver != nil {
				s.busyObserver(busyWait, writeCaller())
			}
			return ctx.Err()
		}
	}
	if busyWait > 0 && s.busyObserver != nil {
		s.busyObserver(busyWait, writeCaller())
	}
	return err
}

func writeCaller() string {
	pcs := make([]uintptr, 12)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if !strings.Contains(frame.File, "/src/db/store.go") {
			return fmt.Sprintf("%s:%d", frame.File, frame.Line)
		}
		if !more {
			break
		}
	}
	return "unknown"
}

func (s *Store) writeOnce(ctx context.Context, fn func(*sql.Tx) error) (writeErr error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			writeErr = errors.Join(writeErr, fmt.Errorf("db: rollback write transaction: %w", rollbackErr))
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: commit write transaction: %w", err)
	}
	return nil
}

// Checkpoint truncates the WAL after request draining.
func (s *Store) Checkpoint(ctx context.Context) error {
	current := s.current()
	if current.dialect != "" && current.dialect != dialectSQLite {
		return nil
	}
	return current.w.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(new(int), new(int), new(int))
}

// VacuumInto creates a consistent standalone snapshot through SQLite.
func (s *Store) VacuumInto(ctx context.Context, destination string) error {
	_, err := s.current().w.ExecContext(ctx, "VACUUM INTO ?", destination)
	return err
}

// Close shuts down the read pool before the write pool.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var cerr error
	if s.cache != nil {
		cerr = s.cache.close()
	}
	rerr := s.r.Close()
	werr := s.w.Close()
	return errors.Join(cerr, rerr, werr)
}

// isBusy recognizes SQLite primary and extended busy/locked errors.
func isBusy(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToUpper(err.Error())
	return strings.Contains(text, "SQLITE_BUSY") || strings.Contains(text, "SQLITE_LOCKED") || strings.Contains(text, "DATABASE IS LOCKED")
}
