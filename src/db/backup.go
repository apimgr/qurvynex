package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var sqliteIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// BackupMetadata contains the history fields required by AI.md PART 10's
// backups table. Checksum is the SHA-256 digest of the resulting archive.
type BackupMetadata struct {
	Filename  string
	Filepath  string
	SizeBytes int64
	Type      string
	CreatedAt time.Time
	Checksum  string
	Notes     string
}

// RecordBackupAt writes metadata into the server database. It creates only
// the backup schema here so it can safely update an existing database from
// before that table was added without attempting unrelated migrations.
func RecordBackupAt(ctx context.Context, dbPath string, record BackupMetadata) (resultErr error) {
	if dbPath == "" || record.Filename == "" || filepath.Base(record.Filename) != record.Filename || record.Filepath == "" || record.SizeBytes < 0 {
		return fmt.Errorf("db: invalid backup metadata")
	}
	if record.Type == "" {
		record.Type = "auto"
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	sqlDB, err := OpenSQLite(dbPath, 1)
	if err != nil {
		return fmt.Errorf("db: open backup metadata database: %w", err)
	}
	defer func() {
		if err := sqlDB.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: close backup metadata database: %w", err))
		}
	}()
	if err := sqlDB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS backups (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		filename TEXT NOT NULL UNIQUE,
		filepath TEXT NOT NULL,
		size_bytes INTEGER NOT NULL,
		type TEXT NOT NULL DEFAULT 'auto',
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		checksum TEXT,
		notes TEXT
	)`)
		return err
	}); err != nil {
		return fmt.Errorf("db: create backup metadata table: %w", err)
	}
	if err := sqlDB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`)
		return err
	}); err != nil {
		return fmt.Errorf("db: create backup history index: %w", err)
	}
	if err := sqlDB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO backups(filename, filepath, size_bytes, type, created_at, checksum, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(filename) DO UPDATE SET filepath=excluded.filepath, size_bytes=excluded.size_bytes,
			type=excluded.type, created_at=excluded.created_at, checksum=excluded.checksum, notes=excluded.notes`,
			record.Filename, record.Filepath, record.SizeBytes, record.Type, record.CreatedAt.UTC().Unix(), nullableString(record.Checksum), nullableString(record.Notes))
		return err
	}); err != nil {
		return fmt.Errorf("db: record backup metadata: %w", err)
	}
	return nil
}

// RecordBackupOnHandle writes backup history through the active server
// database, including a remote libSQL database.
func RecordBackupOnHandle(ctx context.Context, handle Handle, record BackupMetadata) error {
	if handle == nil || record.Filename == "" || filepath.Base(record.Filename) != record.Filename || record.Filepath == "" || record.SizeBytes < 0 {
		return fmt.Errorf("db: invalid backup metadata")
	}
	if record.Type == "" {
		record.Type = "auto"
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	_, err := handle.ExecContext(ctx, `INSERT INTO backups(filename, filepath, size_bytes, type, created_at, checksum, notes)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(filename) DO UPDATE SET filepath=excluded.filepath, size_bytes=excluded.size_bytes,
			type=excluded.type, created_at=excluded.created_at, checksum=excluded.checksum, notes=excluded.notes`,
		record.Filename, record.Filepath, record.SizeBytes, record.Type, record.CreatedAt.UTC().Unix(), nullableString(record.Checksum), nullableString(record.Notes))
	if err != nil {
		return fmt.Errorf("db: record backup metadata: %w", err)
	}
	return nil
}

// SeedEmptyFromSQLite copies an archived SQLite database into an empty
// remote store. It leaves any database containing application state intact.
func SeedEmptyFromSQLite(ctx context.Context, handle Handle, sqlitePath string, appSecrets ...[]AppSecretRecord) (seeded bool, resultErr error) {
	store, ok := handle.(*Store)
	if !ok || sqlitePath == "" {
		return false, errors.New("db: remote seed requires a database store and SQLite source")
	}
	sourceStore, err := OpenReadOnlySQLite(sqlitePath, 1)
	if err != nil {
		return false, fmt.Errorf("db: open SQLite seed: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, sourceStore.Close()) }()
	source := sourceStore.Read(ctx)
	tables, err := source.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return false, fmt.Errorf("db: list SQLite seed tables: %w", err)
	}
	var names []string
	for tables.Next() {
		var name string
		if err := tables.Scan(&name); err != nil {
			_ = tables.Close()
			return false, err
		}
		if !sqliteIdentifier.MatchString(name) {
			_ = tables.Close()
			return false, errors.New("db: SQLite seed contains an invalid table name")
		}
		names = append(names, name)
	}
	if err := tables.Err(); err != nil {
		_ = tables.Close()
		return false, err
	}
	if err := tables.Close(); err != nil {
		return false, err
	}
	sort.SliceStable(names, func(i, j int) bool {
		priority := func(name string) int {
			switch name {
			case "owners":
				return 0
			case "links":
				return 1
			case "api_tokens":
				return 2
			case "clicks":
				return 3
			default:
				return 4
			}
		}
		if priority(names[i]) != priority(names[j]) {
			return priority(names[i]) < priority(names[j])
		}
		return names[i] < names[j]
	})
	seeded = false
	err = store.Write(ctx, func(tx *sql.Tx) error {
		remoteTables, err := tx.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			return err
		}
		var remoteNames []string
		for remoteTables.Next() {
			var name string
			if err := remoteTables.Scan(&name); err != nil || !sqliteIdentifier.MatchString(name) {
				_ = remoteTables.Close()
				return errors.New("db: remote database contains an invalid table name")
			}
			remoteNames = append(remoteNames, name)
		}
		if err := remoteTables.Err(); err != nil {
			_ = remoteTables.Close()
			return err
		}
		if err := remoteTables.Close(); err != nil {
			return err
		}
		for _, table := range remoteNames {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM "`+table+`"`).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return nil
			}
		}
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
			return err
		}
		for _, table := range names {
			quotedTable := `"` + table + `"`
			columns, err := source.QueryContext(ctx, `PRAGMA table_info(`+quotedTable+`)`)
			if err != nil {
				return err
			}
			var columnNames []string
			for columns.Next() {
				var cid, notNull, primaryKey int
				var name, dataType string
				var defaultValue any
				if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = columns.Close()
					return err
				}
				if !sqliteIdentifier.MatchString(name) {
					_ = columns.Close()
					return errors.New("db: SQLite seed contains an invalid column name")
				}
				columnNames = append(columnNames, name)
			}
			if err := columns.Err(); err != nil {
				_ = columns.Close()
				return err
			}
			if err := columns.Close(); err != nil {
				return err
			}
			if len(columnNames) == 0 {
				return fmt.Errorf("db: SQLite seed table %s has no columns", table)
			}
			quotedColumns := make([]string, len(columnNames))
			placeholders := make([]string, len(columnNames))
			for i, column := range columnNames {
				quotedColumns[i] = `"` + column + `"`
				placeholders[i] = "?"
			}
			rows, err := source.QueryContext(ctx, `SELECT `+strings.Join(quotedColumns, ",")+` FROM `+quotedTable)
			if err != nil {
				return err
			}
			insert := `INSERT INTO ` + quotedTable + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
			for rows.Next() {
				values := make([]any, len(columnNames))
				pointers := make([]any, len(columnNames))
				for i := range values {
					pointers[i] = &values[i]
				}
				if err := rows.Scan(pointers...); err != nil {
					_ = rows.Close()
					return err
				}
				if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
					_ = rows.Close()
					return err
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
		}
		if len(appSecrets) > 0 {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				seen := make(map[string]struct{}, len(appSecrets[0]))
				for _, secret := range appSecrets[0] {
					if strings.TrimSpace(secret.Name) == "" || secret.Value == "" || secret.Version < 1 || secret.UpdatedAt == "" {
						return errors.New("db: invalid app_secrets archive record")
					}
					if _, exists := seen[secret.Name]; exists {
						return errors.New("db: duplicate app_secrets archive record")
					}
					seen[secret.Name] = struct{}{}
					if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
						return err
					}
				}
			}
		}
		seeded = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("db: seed remote database from SQLite: %w", err)
	}
	return seeded, nil
}
