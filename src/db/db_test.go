package db

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/pgp"
	"github.com/apimgr/qurvynex/src/security"
)

func openTestDB(t *testing.T) *Store {
	t.Helper()
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate DB test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../.."))
	idea, err := os.ReadFile(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md for temp namespace: %v", err)
	}
	projectOrg := ""
	internalName := ""
	for _, line := range strings.Split(string(idea), "\n") {
		if strings.HasPrefix(line, "project_org:") {
			projectOrg = strings.TrimSpace(strings.TrimPrefix(line, "project_org:"))
		}
		if strings.HasPrefix(line, "internal_name:") {
			internalName = strings.TrimSpace(strings.TrimPrefix(line, "internal_name:"))
		}
	}
	if projectOrg == "" || internalName == "" {
		t.Fatal("IDEA.md does not define project_org and internal_name")
	}
	base := filepath.Join(os.TempDir(), projectOrg)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatalf("create temp namespace: %v", err)
	}
	tempDir, err := os.MkdirTemp(base, internalName+"-")
	if err != nil {
		t.Fatalf("create temp database directory: %v", err)
	}
	sqlDB, err := Open(filepath.Join(tempDir, "server.db"), DefaultPool(), nil)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Errorf("close test Store: %v", err)
		}
		if err := os.RemoveAll(tempDir); err != nil {
			t.Errorf("remove test database directory: %v", err)
		}
	})
	return sqlDB
}

func TestOpenCreatesSchema(t *testing.T) {
	sqlDB := openTestDB(t)
	for _, table := range []string{"links", "clicks", "api_tokens", "app_secrets", "rate_limits", "ip_blocks"} {
		var name string
		err := sqlDB.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			t.Errorf("table %s missing: %v", table, err)
		}
	}
}

func TestEnsureSchemaRenamesCanonicalSchedulerColumnsWithoutChangingKeys(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "legacy-scheduler.db"), 5)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE scheduler_tasks (task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE scheduler_history (id TEXT PRIMARY KEY, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
		`INSERT INTO scheduler_tasks(task_id,task_name,schedule) VALUES('daily','Daily','@daily')`,
		`INSERT INTO scheduler_history(id,task_id,ran_at,status) VALUES('history-key','daily',123,'success')`,
	} {
		if _, err := store.ExecContext(ctx, statement); err != nil {
			t.Fatalf("create legacy scheduler schema: %v", err)
		}
	}
	if err := EnsureSchema(ctx, store); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	for table, columns := range map[string][]string{
		"scheduler_tasks":   {"id", "name", "locked_by", "locked_at"},
		"scheduler_history": {"started_at", "finished_at"},
	} {
		for _, column := range columns {
			if !columnExists(ctx, store, table, column) {
				t.Errorf("%s.%s missing after schema adoption", table, column)
			}
		}
	}
	for _, legacy := range []struct{ table, column string }{{"scheduler_tasks", "task_id"}, {"scheduler_tasks", "task_name"}, {"scheduler_history", "ran_at"}} {
		if columnExists(ctx, store, legacy.table, legacy.column) {
			t.Errorf("legacy column %s.%s remains after schema adoption", legacy.table, legacy.column)
		}
	}
	var taskIDType, historyIDType, retainedValue string
	if err := store.QueryRowContext(ctx, `SELECT type FROM pragma_table_info('scheduler_tasks') WHERE name='id'`).Scan(&taskIDType); err != nil {
		t.Fatal(err)
	}
	if err := store.QueryRowContext(ctx, `SELECT type FROM pragma_table_info('scheduler_history') WHERE name='id'`).Scan(&historyIDType); err != nil {
		t.Fatal(err)
	}
	if taskIDType != "TEXT" || historyIDType != "TEXT" {
		t.Fatalf("scheduler id types = %q and %q, want preserved TEXT keys", taskIDType, historyIDType)
	}
	if err := store.QueryRowContext(ctx, `SELECT id FROM scheduler_history WHERE task_id='daily'`).Scan(&retainedValue); err != nil || retainedValue != "history-key" {
		t.Fatalf("history key = %q, err=%v", retainedValue, err)
	}
	history, err := SchedulerHistory(ctx, store, "daily", 10)
	if err != nil || len(history) != 1 || history[0].ID != "history-key" {
		t.Fatalf("SchedulerHistory() = %#v, err=%v; want opaque text key", history, err)
	}
}

func TestOpenAtResolvesSQLiteFileURLAndRelativePath(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	absolute := filepath.Join(dbDir, "server.db")
	fromURL, err := OpenAt("file://"+absolute, dbDir, DefaultPool(), nil)
	if err != nil {
		t.Fatalf("OpenAt(file URL) error = %v", err)
	}
	if err := fromURL.Close(); err != nil {
		t.Fatal(err)
	}
	fromPath, err := OpenAt("server.db", dbDir, DefaultPool(), nil)
	if err != nil {
		t.Fatalf("OpenAt(relative path) error = %v", err)
	}
	defer func() {
		if err := fromPath.Close(); err != nil {
			t.Errorf("close relative-path store: %v", err)
		}
	}()
	var count int
	if err := fromPath.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='links'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("relative path opened a different SQLite file: links table count = %d", count)
	}
}

func TestOpenRejectsSQLiteURLQuery(t *testing.T) {
	_, err := OpenAt("file:///tmp/server.db?mode=ro", t.TempDir(), DefaultPool(), nil)
	if err == nil || !strings.Contains(err.Error(), "server.database.url") {
		t.Fatalf("OpenAt query error = %v, want one server.database.url validation error", err)
	}
}

func TestIntegrityCheckAndAnomalyWriteGate(t *testing.T) {
	store := openTestDB(t)
	if err := store.CheckIntegrity(context.Background()); err != nil {
		t.Fatalf("healthy CheckIntegrity() error = %v", err)
	}
	called := 0
	store.SetMaintenanceHook(func(offline bool, status RecoveryStatus) {
		if offline && status.Offline {
			called++
		}
	})
	store.enterAnomaly()
	if !store.Offline() || !store.RecoveryStatus().Offline {
		t.Fatal("database anomaly did not enter maintenance mode")
	}
	if called != 1 {
		t.Fatalf("maintenance hook calls = %d, want 1", called)
	}
	if _, err := store.ExecContext(context.Background(), `INSERT INTO links(short_code, target_url, created_at) VALUES('blocked','https://example.com',?)`, time.Now().Unix()); !errors.Is(err, ErrDatabaseMaintenance) {
		t.Fatalf("write after anomaly error = %v, want maintenance error", err)
	}
}

type testCodedDBError int

func (e testCodedDBError) Error() string { return "opaque" }
func (e testCodedDBError) Code() int     { return int(e) }

func TestIsDatabaseAnomalyUsesOnlyTypedNumericCodes(t *testing.T) {
	for _, test := range []struct {
		code int
		want bool
	}{{10, true}, {11, true}, {26, true}, {2067, false}, {5, false}} {
		if got := IsDatabaseAnomaly(testCodedDBError(test.code)); got != test.want {
			t.Errorf("IsDatabaseAnomaly(%d) = %v, want %v", test.code, got, test.want)
		}
	}
	if IsDatabaseAnomaly(errors.New("SQLITE_CORRUPT")) {
		t.Fatal("error text was classified as an anomaly")
	}
}

func TestRateLimitCountersLoadAndSaveSnapshot(t *testing.T) {
	store := openTestDB(t)
	want := []RateLimitCounter{{Key: strings.Repeat("a", 64), Count: 7, PrevCount: 3, WindowStart: time.Now().Unix()}}
	ctx := context.Background()
	if err := SaveRateLimitCounters(ctx, store, want); err != nil {
		t.Fatalf("SaveRateLimitCounters(): %v", err)
	}
	got, err := LoadRateLimitCounters(ctx, store)
	if err != nil {
		t.Fatalf("LoadRateLimitCounters(): %v", err)
	}
	if len(got) != 1 || got[0].Key != want[0].Key || got[0].Count != want[0].Count || got[0].PrevCount != want[0].PrevCount || got[0].WindowStart != want[0].WindowStart {
		t.Fatalf("loaded counters = %+v, want %+v", got, want)
	}
}

func TestRateLimitCounterCleanupPreservesMaximumWindow(t *testing.T) {
	store := openTestDB(t)
	ctx := context.Background()
	now := time.Now().Unix()
	counters := []RateLimitCounter{
		{Key: strings.Repeat("a", 64), Count: 1, WindowStart: now - int64(47*time.Hour.Seconds())},
		{Key: strings.Repeat("b", 64), Count: 1, WindowStart: now - int64(49*time.Hour.Seconds())},
	}
	if err := SaveRateLimitCounters(ctx, store, counters); err != nil {
		t.Fatalf("SaveRateLimitCounters(): %v", err)
	}
	got, err := LoadRateLimitCounters(ctx, store)
	if err != nil {
		t.Fatalf("LoadRateLimitCounters(): %v", err)
	}
	if len(got) != 1 || got[0].Key != counters[0].Key {
		t.Fatalf("loaded counters = %+v, want only active 23-hour counter", got)
	}
}

func TestEnsureSchemaIdempotent(t *testing.T) {
	sqlDB := openTestDB(t)
	if err := EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Errorf("second EnsureSchema() error = %v", err)
	}
}

func TestPostMigrationSchemaCheckEntersMaintenanceForMissingColumn(t *testing.T) {
	schemaMigrationDegraded.Store(false)
	t.Cleanup(func() { schemaMigrationDegraded.Store(false) })
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate database test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../.."))
	idea, err := os.ReadFile(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	projectOrg, internalName := "", ""
	for _, line := range strings.Split(string(idea), "\n") {
		if strings.HasPrefix(line, "project_org:") {
			projectOrg = strings.TrimSpace(strings.TrimPrefix(line, "project_org:"))
		}
		if strings.HasPrefix(line, "internal_name:") {
			internalName = strings.TrimSpace(strings.TrimPrefix(line, "internal_name:"))
		}
	}
	if projectOrg == "" || internalName == "" {
		t.Fatal("IDEA.md does not define temporary directory namespace")
	}
	base := filepath.Join(os.TempDir(), projectOrg)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	tempDir, err := os.MkdirTemp(base, internalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenSQLite(filepath.Join(tempDir, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close malformed test store: %v", err)
		}
		if err := os.RemoveAll(tempDir); err != nil {
			t.Errorf("remove malformed test store: %v", err)
		}
	})
	if _, err := store.ExecContext(context.Background(), `CREATE TABLE server_stats (id INTEGER PRIMARY KEY CHECK (id = 1))`); err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	store.SetMaintenanceHook(func(offline bool, status RecoveryStatus) { hookCalled = offline && status.Offline })
	if err := EnsureSchema(context.Background(), store); err != nil {
		t.Fatal(err)
	}
	if !SchemaMigrationDegraded() {
		t.Fatal("missing required column did not mark schema migration degraded")
	}
	if !store.Offline() || !hookCalled {
		t.Fatal("missing required column did not enter database maintenance")
	}
	if _, err := store.ExecContext(context.Background(), `INSERT INTO server_stats (id) VALUES (1)`); !errors.Is(err, ErrDatabaseMaintenance) {
		t.Fatalf("write after schema anomaly = %v, want maintenance error", err)
	}
}

func TestEnsureSchemaMigratesLegacySecurityReportBodies(t *testing.T) {
	sqlDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	_, err = sqlDB.Exec(`CREATE TABLE security_reports (
		tracking_id TEXT PRIMARY KEY,
		received_at INTEGER NOT NULL,
		severity TEXT NOT NULL,
		component TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'received',
		sealed TEXT NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}
	legacyPGP := "-----BEGIN PGP MESSAGE-----\nlegacy ciphertext\n-----END PGP MESSAGE-----"
	if _, err := sqlDB.Exec(`INSERT INTO security_reports (tracking_id, received_at, severity, component, sealed) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)`,
		"sec_aaaaaaaaaaaaaaaa", 172801, "high", "api", legacyPGP,
		"sec_bbbbbbbbbbbbbbbb", 345602, "low", "api", "legacy-aes-ciphertext"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	for _, want := range []struct{ id, body, algorithm string }{
		{"sec_aaaaaaaaaaaaaaaa", legacyPGP, "pgp"},
		{"sec_bbbbbbbbbbbbbbbb", "legacy-aes-ciphertext", "aes-256-gcm"},
	} {
		var body []byte
		var algorithm string
		if err := sqlDB.QueryRow(`SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, want.id).Scan(&body, &algorithm); err != nil {
			t.Fatal(err)
		}
		if string(body) != want.body || algorithm != want.algorithm {
			t.Errorf("migrated report %s = (%q, %q), want (%q, %q)", want.id, body, algorithm, want.body, want.algorithm)
		}
	}
	for _, want := range []struct {
		id     string
		window int64
	}{
		{"sec_aaaaaaaaaaaaaaaa", 1},
		{"sec_bbbbbbbbbbbbbbbb", 2},
	} {
		var got int64
		if err := sqlDB.QueryRow(`SELECT id_window FROM security_reports WHERE tracking_id = ?`, want.id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want.window {
			t.Errorf("report %s id_window = %d, want %d", want.id, got, want.window)
		}
	}
	if columnExists(context.Background(), sqlDB, "security_reports", "sealed") {
		t.Log("legacy sealed ciphertext column remains inert after migration")
	} else {
		t.Fatal("schema migration destructively removed the legacy sealed column")
	}
}

func TestEnsureSchemaRejectsUnparseableSecurityReportWindowAtomically(t *testing.T) {
	schemaMigrationDegraded.Store(false)
	t.Cleanup(func() { schemaMigrationDegraded.Store(false) })
	sqlDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if _, err := sqlDB.Exec(`CREATE TABLE security_reports (
		tracking_id TEXT PRIMARY KEY,
		received_at INTEGER NOT NULL,
		created_at TEXT NOT NULL,
		severity TEXT NOT NULL,
		component TEXT NOT NULL,
		sealed TEXT NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.Exec(`INSERT INTO security_reports (tracking_id, received_at, created_at, severity, component, sealed) VALUES ('sec_badcreatedat', 1, 'not-a-time', 'low', 'api', 'ciphertext')`); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("EnsureSchema() returned an error instead of entering maintenance: %v", err)
	}
	if !SchemaMigrationDegraded() {
		t.Fatal("schema migration failure did not mark degraded maintenance")
	}
	if columnExists(context.Background(), sqlDB, "security_reports", "id_window") {
		t.Fatal("failed schema migration left id_window behind; want transactional rollback")
	}
}

func TestReencryptStoredDataRekeysReportBodiesAndContacts(t *testing.T) {
	sqlDB := openTestDB(t)
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	newKey[0] = 1
	body, err := security.Seal(oldKey, []byte("private report"))
	if err != nil {
		t.Fatal(err)
	}
	contact, err := security.Seal(oldKey, []byte(`{"email":"researcher@example.test"}`))
	if err != nil {
		t.Fatal(err)
	}
	pgpBody := "-----BEGIN PGP MESSAGE-----\nnot rekeyed\n-----END PGP MESSAGE-----"
	for _, report := range []SecurityReport{
		{TrackingID: "sec_aaaaaaaaaaaaaaaa", ReceivedAt: time.Now().UTC(), Severity: "high", Component: "api", BodyEnc: []byte(body), BodyAlg: "aes-256-gcm", ContactEnc: []byte(contact)},
		{TrackingID: "sec_bbbbbbbbbbbbbbbb", ReceivedAt: time.Now().UTC(), Severity: "low", Component: "api", BodyEnc: []byte(pgpBody), BodyAlg: "pgp"},
	} {
		if err := InsertSecurityReport(context.Background(), sqlDB, report); err != nil {
			t.Fatal(err)
		}
	}
	if err := ReencryptStoredData(context.Background(), sqlDB, oldKey, newKey); err != nil {
		t.Fatalf("ReencryptStoredData() error = %v", err)
	}
	updated, err := GetSecurityReport(context.Background(), sqlDB, "sec_aaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := security.Open(newKey, string(updated.BodyEnc)); err != nil || string(got) != "private report" {
		t.Fatalf("rotated report body = (%q, %v)", got, err)
	}
	if got, err := security.Open(newKey, string(updated.ContactEnc)); err != nil || string(got) != `{"email":"researcher@example.test"}` {
		t.Fatalf("rotated report contact = (%q, %v)", got, err)
	}
	updatedPGP, err := GetSecurityReport(context.Background(), sqlDB, "sec_bbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	if string(updatedPGP.BodyEnc) != pgpBody {
		t.Fatal("AES-key rotation changed a PGP-encrypted report body")
	}
}

func TestDeleteClosedSecurityReportsBeforePreservesOpenReportsAndThanks(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	cutoff := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	for _, report := range []SecurityReport{
		{TrackingID: "sec_aaaaaaaaaaaaaaaa", ReceivedAt: cutoff.Add(-time.Hour), ClosedAt: cutoff.Add(-time.Hour), Severity: "high", Component: "api", Sealed: "old"},
		{TrackingID: "sec_bbbbbbbbbbbbbbbb", ReceivedAt: cutoff.Add(-time.Hour), Severity: "high", Component: "api", Sealed: "open"},
	} {
		if err := InsertSecurityReport(ctx, sqlDB, report); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sqlDB.Exec(`INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?)`, "sec_aaaaaaaaaaaaaaaa", "Researcher", "high", "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	deleted, err := DeleteClosedSecurityReportsBefore(ctx, sqlDB, cutoff)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteClosedSecurityReportsBefore() = (%d, %v), want (1, nil)", deleted, err)
	}
	if _, err := GetSecurityReport(ctx, sqlDB, "sec_bbbbbbbbbbbbbbbb"); err != nil {
		t.Fatalf("open report was deleted: %v", err)
	}
	var count int
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?`, "sec_aaaaaaaaaaaaaaaa").Scan(&count); err != nil || count != 1 {
		t.Fatalf("security_thanks count = (%d, %v), want (1, nil)", count, err)
	}
}

func TestRotateSecurityReportPGPReencryptsAtomically(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	keyTime := time.Now().UTC().Add(-time.Minute)
	oldKey, err := pgp.Generate("Qurvynex", "security@example.test", keyTime)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := pgp.Generate("Qurvynex", "security@example.test", keyTime.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	oldPublic, err := oldKey.ArmorPublic()
	if err != nil {
		t.Fatal(err)
	}
	recipients, err := pgp.ParsePublic(oldPublic)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := pgp.EncryptArmored(recipients, []byte("report payload"))
	if err != nil {
		t.Fatal(err)
	}
	report := SecurityReport{TrackingID: "sec_aaaaaaaaaaaaaaaa", ReceivedAt: time.Now().UTC(), Severity: "high", Component: "api", BodyEnc: []byte(sealed), BodyAlg: "pgp"}
	if err := InsertSecurityReport(ctx, sqlDB, report); err != nil {
		t.Fatal(err)
	}
	if err := RotateSecurityReportPGP(ctx, sqlDB, oldKey, newKey); err != nil {
		t.Fatalf("RotateSecurityReportPGP() error = %v", err)
	}
	rotated, err := GetSecurityReport(ctx, sqlDB, report.TrackingID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := pgp.DecryptArmored(newKey, string(rotated.BodyEnc))
	if err != nil || string(plain) != "report payload" {
		t.Fatalf("new key decrypt = (%q, %v)", plain, err)
	}
	latest, err := LatestPGPKey(ctx, sqlDB)
	if err != nil {
		t.Fatalf("new active key metadata missing: %v", err)
	} else if latest.Fingerprint != newKey.Fingerprint {
		t.Fatalf("latest key fingerprint = %q, want %q", latest.Fingerprint, newKey.Fingerprint)
	}
}

func TestRotateSecurityReportPGPRollsBackOnUndecryptableReport(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	keyTime := time.Now().UTC().Add(-time.Minute)
	oldKey, err := pgp.Generate("Qurvynex", "security@example.test", keyTime)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := pgp.Generate("Qurvynex", "security@example.test", keyTime.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	report := SecurityReport{TrackingID: "sec_aaaaaaaaaaaaaaaa", ReceivedAt: time.Now().UTC(), Severity: "high", Component: "api", BodyEnc: []byte("not a PGP message"), BodyAlg: "pgp"}
	if err := InsertSecurityReport(ctx, sqlDB, report); err != nil {
		t.Fatal(err)
	}
	if err := RotateSecurityReportPGP(ctx, sqlDB, oldKey, newKey); err == nil {
		t.Fatal("RotateSecurityReportPGP() accepted an undecryptable report")
	}
	unchanged, err := GetSecurityReport(ctx, sqlDB, report.TrackingID)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged.BodyEnc) != "not a PGP message" {
		t.Fatal("failed PGP rotation changed the report body")
	}
	if _, err := LatestPGPKey(ctx, sqlDB); err != ErrNotFound {
		t.Fatalf("failed rotation wrote key metadata: %v", err)
	}
}

func TestEnsureSchemaMigratesResourceTokensToOwners(t *testing.T) {
	sqlDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if _, err := sqlDB.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE links (id INTEGER PRIMARY KEY AUTOINCREMENT, short_code TEXT NOT NULL UNIQUE, destination_url TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER, click_count INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE clicks (id INTEGER PRIMARY KEY AUTOINCREMENT, link_id INTEGER NOT NULL REFERENCES links(id), timestamp INTEGER NOT NULL)`,
		`CREATE TABLE api_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT)`,
		`INSERT INTO links (id, short_code, destination_url) VALUES (1, 'legacy', 'https://example.com')`,
		`INSERT INTO api_tokens (id, token_hash, token_prefix, resource_type, resource_id) VALUES (7, 'hash-value', 'old_prefix', 'link', '1')`,
		`INSERT INTO api_tokens (id, token_hash, token_prefix, resource_type, resource_id) VALUES (8, 'second-hash', 'second_prefix', 'link', '1')`,
	} {
		if _, err := sqlDB.Exec(statement); err != nil {
			t.Fatalf("legacy schema/data: %v", err)
		}
	}
	if err := EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("EnsureSchema migration: %v", err)
	}
	var linkOwner, tokenOwner, kind, tokenEnc, publicID, tokenHash string
	if err := sqlDB.QueryRow(`SELECT owner_id FROM links WHERE id = 1`).Scan(&linkOwner); err != nil {
		t.Fatal(err)
	}
	var tokenID int64
	if err := sqlDB.QueryRow(`SELECT id, public_id, owner_id, kind, token_enc, token_hash FROM api_tokens WHERE id = 7`).Scan(&tokenID, &publicID, &tokenOwner, &kind, &tokenEnc, &tokenHash); err != nil {
		t.Fatal(err)
	}
	if linkOwner == "" || tokenOwner != linkOwner || kind != "primary" || tokenEnc != "" || tokenID != 7 || len(publicID) != 36 || tokenHash != "hash-value" {
		t.Fatalf("migrated link/token state = owner %q / %q, kind %q, ciphertext %q, id %d, public id %q, hash %q", linkOwner, tokenOwner, kind, tokenEnc, tokenID, publicID, tokenHash)
	}
	var linkedKind, linkedScope, linkedPublicID string
	if err := sqlDB.QueryRow(`SELECT kind, scope, public_id FROM api_tokens WHERE id = 8`).Scan(&linkedKind, &linkedScope, &linkedPublicID); err != nil {
		t.Fatal(err)
	}
	if linkedKind != "linked" || linkedScope != "read-write" || len(linkedPublicID) != 36 || linkedPublicID == publicID {
		t.Fatalf("migrated linked token = kind %q, scope %q, public id %q", linkedKind, linkedScope, linkedPublicID)
	}
	if err := EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("second EnsureSchema: %v", err)
	}
}

func TestWithTransactionCommitsAndRollsBack(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}

	err = WithTransaction(ctx, sqlDB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE links SET destination_url = ? WHERE id = ?`, "https://updated.example.com", link.ID)
		return err
	})
	if err != nil {
		t.Fatalf("WithTransaction(commit) error = %v", err)
	}
	got, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if got.DestinationURL != "https://updated.example.com" {
		t.Errorf("destination_url = %q, want updated value", got.DestinationURL)
	}

	sentinel := sql.ErrNoRows
	err = WithTransaction(ctx, sqlDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE links SET destination_url = ? WHERE id = ?`, "https://should-not-stick.example.com", link.ID); err != nil {
			return err
		}
		return sentinel
	})
	if err != sentinel {
		t.Errorf("WithTransaction(rollback) error = %v, want sentinel", err)
	}
	got, err = GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if got.DestinationURL != "https://updated.example.com" {
		t.Errorf("destination_url = %q, want rollback to have preserved prior value", got.DestinationURL)
	}
}

func TestWriteRollsBackCallbackAndCommitFailures(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "transactions.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close transaction store: %v", err)
		}
	})
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE transaction_parent(id INTEGER PRIMARY KEY)`,
		`CREATE TABLE transaction_child(parent_id INTEGER REFERENCES transaction_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
	} {
		if _, err := store.w.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := errors.New("callback failure")
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO transaction_parent(id) VALUES(1)`); err != nil {
			return err
		}
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("callback failure = %v, want sentinel", err)
	}
	commitErr := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO transaction_child(parent_id) VALUES(99)`)
		return err
	})
	if commitErr == nil {
		t.Fatal("deferred foreign-key violation unexpectedly committed")
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO transaction_parent(id) VALUES(2)`)
		return err
	}); err != nil {
		t.Fatalf("write after failed callback/commit: %v", err)
	}
	var count int
	if err := store.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM transaction_parent`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("committed parent count = %d, want 1", count)
	}
}

func TestHandleQueryError(t *testing.T) {
	if err := HandleQueryError(nil); err != nil {
		t.Errorf("HandleQueryError(nil) = %v, want nil", err)
	}
	if err := HandleQueryError(sql.ErrNoRows); err != ErrNotFound {
		t.Errorf("HandleQueryError(ErrNoRows) = %v, want ErrNotFound", err)
	}
	if err := HandleQueryError(context.DeadlineExceeded); err == nil {
		t.Errorf("HandleQueryError(DeadlineExceeded) = nil, want error")
	}
}

func TestWithSerializableRetrySucceeds(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}

	err = WithSerializableRetry(ctx, sqlDB, 3, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE links SET click_count = click_count + 1 WHERE id = ?`, link.ID)
		return err
	})
	if err != nil {
		t.Fatalf("WithSerializableRetry() error = %v", err)
	}
	got, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if got.ClickCount != 1 {
		t.Errorf("ClickCount = %d, want 1", got.ClickCount)
	}
}

func TestLinkCreateGetUpdateDelete(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}
	if len(link.ShortCode) != 6 {
		t.Errorf("len(ShortCode) = %d, want 6", len(link.ShortCode))
	}
	if link.IsExpired() {
		t.Errorf("new link with no expiry reports IsExpired() = true")
	}

	byCode, err := GetLinkByShortCode(ctx, sqlDB, link.ShortCode)
	if err != nil {
		t.Fatalf("GetLinkByShortCode() error = %v", err)
	}
	if byCode.ID != link.ID {
		t.Errorf("GetLinkByShortCode ID = %d, want %d", byCode.ID, link.ID)
	}

	if err := UpdateLinkDestination(ctx, sqlDB, link.ID, "https://new.example.com", nil, false); err != nil {
		t.Fatalf("UpdateLinkDestination() error = %v", err)
	}
	updated, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if updated.DestinationURL != "https://new.example.com" {
		t.Errorf("DestinationURL = %q, want updated", updated.DestinationURL)
	}

	past := time.Now().Add(-time.Hour)
	custom, err := CreateLinkCustomSlug(ctx, sqlDB, "my-custom-slug", "https://slug.example.com", &past)
	if err != nil {
		t.Fatalf("CreateLinkCustomSlug() error = %v", err)
	}
	if !custom.IsExpired() {
		t.Errorf("link with past expiry reports IsExpired() = false")
	}

	if _, err := CreateLinkCustomSlug(ctx, sqlDB, "my-custom-slug", "https://dup.example.com", nil); err == nil {
		t.Errorf("CreateLinkCustomSlug(duplicate) error = nil, want ErrSlugTaken")
	}

	if err := DeleteLink(ctx, sqlDB, link.ID); err != nil {
		t.Fatalf("DeleteLink() error = %v", err)
	}
	if _, err := GetLinkByID(ctx, sqlDB, link.ID); err != ErrNotFound {
		t.Errorf("GetLinkByID(deleted) error = %v, want ErrNotFound", err)
	}
	if err := DeleteLink(ctx, sqlDB, link.ID); err != ErrNotFound {
		t.Errorf("DeleteLink(already deleted) error = %v, want ErrNotFound", err)
	}
}

// TestDeleteLinkWithClicksAndToken covers the case that used to fail with
// a FOREIGN KEY constraint error: clicks.link_id references links(id) and
// the connection runs with PRAGMA foreign_keys(1), so a link that has ever
// been clicked could not be deleted at all. Owner identity survives a
// resource deletion because it may own other resources.
func TestDeleteLinkWithClicksAndToken(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}
	if _, err := RecordClick(ctx, sqlDB, link.ID, "203.0.113.42", "agent/1.0", "", "", ""); err != nil {
		t.Fatalf("RecordClick() error = %v", err)
	}
	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatalf("CreateOwner() error = %v", err)
	}
	key := make([]byte, 32)
	raw, _, err := CreatePrimaryToken(ctx, sqlDB, ownerID, key)
	if err != nil {
		t.Fatalf("CreatePrimaryToken() error = %v", err)
	}

	if err := DeleteLink(ctx, sqlDB, link.ID); err != nil {
		t.Fatalf("DeleteLink(link with clicks) error = %v, want nil", err)
	}

	var clicks int
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM clicks WHERE link_id = ?`, link.ID).Scan(&clicks); err != nil {
		t.Fatalf("count clicks: %v", err)
	}
	if clicks != 0 {
		t.Errorf("clicks remaining = %d, want 0", clicks)
	}

	if _, err := LookupTokenByRaw(ctx, sqlDB, raw); err != nil {
		t.Errorf("LookupTokenByRaw(owner token after resource deletion) error = %v, want nil", err)
	}
}

func TestIncrementClickCount(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}
	if err := IncrementClickCount(ctx, sqlDB, link.ID); err != nil {
		t.Fatalf("IncrementClickCount() error = %v", err)
	}
	got, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if got.ClickCount != 1 {
		t.Errorf("ClickCount = %d, want 1", got.ClickCount)
	}
}

func TestListLinks(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	var created []*Link
	for i := 0; i < 5; i++ {
		link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com/"+strconv.Itoa(i), nil)
		if err != nil {
			t.Fatalf("CreateLinkAutoCode() error = %v", err)
		}
		created = append(created, link)
	}

	links, total, err := ListLinks(ctx, sqlDB, 2, 0)
	if err != nil {
		t.Fatalf("ListLinks(limit=2, offset=0) error = %v", err)
	}
	if total != 5 {
		t.Errorf("total = %d, want 5", total)
	}
	if len(links) != 2 {
		t.Fatalf("len(links) = %d, want 2", len(links))
	}
	// Newest-first: the most recently created link (highest ID) comes back
	// first.
	if links[0].ID != created[4].ID {
		t.Errorf("links[0].ID = %d, want %d (newest first)", links[0].ID, created[4].ID)
	}
	if links[1].ID != created[3].ID {
		t.Errorf("links[1].ID = %d, want %d", links[1].ID, created[3].ID)
	}

	page2, total2, err := ListLinks(ctx, sqlDB, 2, 2)
	if err != nil {
		t.Fatalf("ListLinks(limit=2, offset=2) error = %v", err)
	}
	if total2 != 5 {
		t.Errorf("total (page 2) = %d, want 5", total2)
	}
	if len(page2) != 2 || page2[0].ID != created[2].ID {
		t.Fatalf("page 2 = %+v, want IDs [%d, %d]", page2, created[2].ID, created[1].ID)
	}

	empty, _, err := ListLinks(ctx, sqlDB, 10, 100)
	if err != nil {
		t.Fatalf("ListLinks(offset beyond total) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("len(empty) = %d, want 0", len(empty))
	}
	filtered, filteredTotal, err := ListLinksExcludingIDs(ctx, sqlDB, 10, 0, []int64{created[2].ID})
	if err != nil {
		t.Fatalf("ListLinksExcludingIDs() error = %v", err)
	}
	if filteredTotal != 4 || len(filtered) != 4 {
		t.Fatalf("filtered total/items = %d/%d, want 4/4", filteredTotal, len(filtered))
	}
	for _, item := range filtered {
		if item.ID == created[2].ID {
			t.Fatal("restricted ID appeared in filtered links")
		}
	}
}

func TestListLinksFilteredExcludingIDs(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	links := make([]*Link, 0, 3)
	for _, item := range []struct {
		destination string
		expires     *time.Time
	}{
		{"https://example.test/alpha", nil},
		{"https://example.test/beta", &past},
		{"https://example.test/gamma", &future},
	} {
		link, err := CreateLinkAutoCode(ctx, sqlDB, item.destination, item.expires)
		if err != nil {
			t.Fatalf("CreateLinkAutoCode(): %v", err)
		}
		links = append(links, link)
	}
	if err := IncrementClickCount(ctx, sqlDB, links[1].ID); err != nil {
		t.Fatalf("IncrementClickCount(): %v", err)
	}

	search, total, err := ListLinksFilteredExcludingIDs(ctx, sqlDB, 10, 0, nil, "ALPHA", "", "newest")
	if err != nil || total != 1 || len(search) != 1 || search[0].ID != links[0].ID {
		t.Fatalf("search results = (%+v, %d, %v), want alpha only", search, total, err)
	}
	active, activeTotal, err := ListLinksFilteredExcludingIDs(ctx, sqlDB, 10, 0, nil, "", "active", "newest")
	if err != nil || activeTotal != 2 || len(active) != 2 {
		t.Fatalf("active results = (%d items, total %d, %v), want 2", len(active), activeTotal, err)
	}
	expired, expiredTotal, err := ListLinksFilteredExcludingIDs(ctx, sqlDB, 10, 0, nil, "", "expired", "newest")
	if err != nil || expiredTotal != 1 || len(expired) != 1 || expired[0].ID != links[1].ID {
		t.Fatalf("expired results = (%+v, %d, %v), want beta only", expired, expiredTotal, err)
	}
	never, neverTotal, err := ListLinksFilteredExcludingIDs(ctx, sqlDB, 10, 0, nil, "", "never", "newest")
	if err != nil || neverTotal != 1 || len(never) != 1 || never[0].ID != links[0].ID {
		t.Fatalf("never-expiring results = (%+v, %d, %v), want alpha only", never, neverTotal, err)
	}
	popular, _, err := ListLinksFilteredExcludingIDs(ctx, sqlDB, 10, 0, nil, "", "", "clicks")
	if err != nil || len(popular) != 3 || popular[0].ID != links[1].ID {
		t.Fatalf("most-clicked order = %+v, %v", popular, err)
	}
}

func TestRecordClickAndList(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	link, err := CreateLinkAutoCode(ctx, sqlDB, "https://example.com", nil)
	if err != nil {
		t.Fatalf("CreateLinkAutoCode() error = %v", err)
	}

	click, err := RecordClick(ctx, sqlDB, link.ID, "203.0.113.42", "test-agent/1.0", "https://referrer.example.com", "US", "California")
	if err != nil {
		t.Fatalf("RecordClick() error = %v", err)
	}
	if click.IP != "203.0.113.42" {
		t.Errorf("Click.IP = %q, want the full client IP", click.IP)
	}
	if click.UserAgent != "test-agent/1.0" {
		t.Errorf("Click.UserAgent = %q, want test-agent/1.0", click.UserAgent)
	}
	if click.Country != "US" {
		t.Errorf("Click.Country = %q, want US", click.Country)
	}
	if click.Region != "California" {
		t.Errorf("Click.Region = %q, want California", click.Region)
	}

	updated, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil {
		t.Fatalf("GetLinkByID() error = %v", err)
	}
	if updated.ClickCount != 1 {
		t.Errorf("ClickCount = %d, want 1", updated.ClickCount)
	}

	clicks, err := ClicksForLink(ctx, sqlDB, link.ID, 10)
	if err != nil {
		t.Fatalf("ClicksForLink() error = %v", err)
	}
	if len(clicks) != 1 {
		t.Fatalf("len(clicks) = %d, want 1", len(clicks))
	}
	if clicks[0].ID != click.ID {
		t.Errorf("clicks[0].ID = %d, want %d", clicks[0].ID, click.ID)
	}
}

func TestOwnerTokenLifecycle(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatalf("CreateOwner() error = %v", err)
	}
	key := make([]byte, 32)
	raw, tok, err := CreatePrimaryToken(ctx, sqlDB, ownerID, key)
	if err != nil {
		t.Fatalf("CreatePrimaryToken() error = %v", err)
	}
	if raw == "" || tok.ID == "" || tok.PublicID != tok.ID || tok.Scope != "global" {
		t.Fatalf("CreatePrimaryToken() returned empty raw or token")
	}
	if tok.TokenLast4 != raw[len(raw)-4:] || !strings.HasSuffix(MaskAPIToken(tok), tok.TokenLast4) {
		t.Fatalf("created token last4/mask = %q / %q, raw suffix %q", tok.TokenLast4, MaskAPIToken(tok), raw[len(raw)-4:])
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE api_tokens SET token_last4='' WHERE id=?`, tok.ID); err != nil {
		t.Fatal(err)
	}
	skipped, err := BackfillTokenLast4(ctx, sqlDB, key)
	if err != nil || skipped != 0 {
		t.Fatalf("BackfillTokenLast4() = skipped %d, err %v", skipped, err)
	}
	backfilled, err := GetTokenByID(ctx, sqlDB, tok.ID)
	if err != nil || backfilled.TokenLast4 != raw[len(raw)-4:] {
		t.Fatalf("backfilled last4 = %q, err %v", backfilled.TokenLast4, err)
	}
	if !tok.IsActive() {
		t.Errorf("freshly created token IsActive() = false")
	}

	found, err := LookupTokenByRaw(ctx, sqlDB, raw)
	if err != nil {
		t.Fatalf("LookupTokenByRaw() error = %v", err)
	}
	if found.ID != tok.ID {
		t.Errorf("LookupTokenByRaw ID = %q, want %q", found.ID, tok.ID)
	}

	if _, err := LookupTokenByRaw(ctx, sqlDB, "old_"+strings.Repeat("x", 32)); err != ErrNotFound {
		t.Errorf("LookupTokenByRaw(wrong) error = %v, want ErrNotFound", err)
	}

	if err := TouchTokenLastUsed(ctx, sqlDB, tok.ID, ownerID); err != nil {
		t.Fatalf("TouchTokenLastUsed() error = %v", err)
	}
	touched, err := LookupTokenByRaw(ctx, sqlDB, raw)
	if err != nil {
		t.Fatalf("LookupTokenByRaw() error = %v", err)
	}
	if touched.LastUsedAt == nil {
		t.Errorf("LastUsedAt = nil, want set after TouchTokenLastUsed")
	}

	active, err := ListActiveTokens(ctx, sqlDB)
	if err != nil {
		t.Fatalf("ListActiveTokens() error = %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("len(active) = %d, want 1", len(active))
	}

	if err := RevokeToken(ctx, sqlDB, tok.TokenPrefix, "test revoke"); err != nil {
		t.Fatalf("RevokeToken() error = %v", err)
	}
	if _, err := LookupTokenByRaw(ctx, sqlDB, raw); err != ErrNotFound {
		t.Errorf("LookupTokenByRaw(revoked) error = %v, want ErrNotFound", err)
	}
	if err := RevokeToken(ctx, sqlDB, tok.TokenPrefix, "again"); err != ErrNotFound {
		t.Errorf("RevokeToken(already revoked) error = %v, want ErrNotFound", err)
	}

	active, err = ListActiveTokens(ctx, sqlDB)
	if err != nil {
		t.Fatalf("ListActiveTokens() error = %v", err)
	}
	if len(active) != 0 {
		t.Errorf("len(active) after revoke = %d, want 0", len(active))
	}
}

func TestLegacyHashOnlyTokenPreservesAuthenticationAndRecoversOnUse(t *testing.T) {
	ctx := context.Background()
	sqlDB := openTestDB(t)
	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	raw, created, err := CreatePrimaryToken(ctx, sqlDB, ownerID, key)
	if err != nil {
		t.Fatal(err)
	}
	originalHash, originalPrefix := created.TokenHash, created.TokenPrefix
	if _, err := sqlDB.ExecContext(ctx, `UPDATE api_tokens SET token_enc='',token_last4='' WHERE id=?`, created.ID); err != nil {
		t.Fatal(err)
	}
	skipped, err := BackfillTokenLast4(ctx, sqlDB, key)
	if err != nil || skipped != 1 {
		t.Fatalf("BackfillTokenLast4() = skipped %d, err %v; want one unrecoverable row", skipped, err)
	}
	dormant, err := GetTokenByID(ctx, sqlDB, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dormant.TokenLast4 != "" || dormant.TokenEnc != "" {
		t.Fatalf("backfill fabricated legacy metadata: last4=%q enc=%q", dormant.TokenLast4, dormant.TokenEnc)
	}
	if _, err := RevealToken(dormant, key); err == nil {
		t.Fatal("hash-only legacy row was revealable before raw-token recovery")
	}

	withoutKey, err := LookupTokenByRaw(ctx, sqlDB, raw)
	if err != nil {
		t.Fatalf("hash-only credential stopped authenticating: %v", err)
	}
	if withoutKey.OwnerID != ownerID || withoutKey.TokenHash != originalHash || withoutKey.TokenPrefix != originalPrefix {
		t.Fatalf("legacy token identity changed during authentication: %+v", withoutKey)
	}
	if withoutKey.TokenLast4 != raw[len(raw)-4:] || withoutKey.TokenEnc != "" {
		t.Fatalf("no-key lazy metadata = last4 %q, enc %q", withoutKey.TokenLast4, withoutKey.TokenEnc)
	}
	if _, err := RevealToken(withoutKey, key); err == nil {
		t.Fatal("legacy row without ciphertext revealed a value")
	}

	withKey, err := LookupTokenByRaw(ctx, sqlDB, raw, key)
	if err != nil {
		t.Fatalf("token did not authenticate during encrypted recovery: %v", err)
	}
	if withKey.OwnerID != ownerID || withKey.TokenHash != originalHash || withKey.TokenPrefix != originalPrefix || withKey.TokenLast4 != raw[len(raw)-4:] || withKey.TokenEnc == "" {
		t.Fatalf("recovered token metadata = %+v", withKey)
	}
	revealed, err := RevealToken(withKey, key)
	if err != nil || revealed != raw {
		t.Fatalf("recovered token reveal = %q, err %v", revealed, err)
	}
}

func TestTokenMetadataBackfillRejectsCiphertextThatDoesNotMatchHash(t *testing.T) {
	ctx := context.Background()
	sqlDB := openTestDB(t)
	key := make([]byte, 32)
	ownerA, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	rawA, tokenA, err := CreatePrimaryToken(ctx, sqlDB, ownerA, key)
	if err != nil {
		t.Fatal(err)
	}
	ownerB, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	rawB, tokenB, err := CreatePrimaryToken(ctx, sqlDB, ownerB, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE api_tokens SET token_enc=?,token_last4='' WHERE id=?`, tokenB.TokenEnc, tokenA.ID); err != nil {
		t.Fatal(err)
	}

	skipped, err := BackfillTokenLast4(ctx, sqlDB, key)
	if err != nil || skipped != 1 {
		t.Fatalf("BackfillTokenLast4() = skipped %d, err %v; want one unrecoverable mismatch", skipped, err)
	}
	stale, err := GetTokenByID(ctx, sqlDB, tokenA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stale.TokenLast4 != "" {
		t.Fatalf("mismatched ciphertext produced last4 %q", stale.TokenLast4)
	}
	if _, err := RevealToken(stale, key); err == nil {
		t.Fatal("mismatched ciphertext was revealed")
	}

	recovered, err := LookupTokenByRaw(ctx, sqlDB, rawA, key)
	if err != nil {
		t.Fatalf("owner A token stopped authenticating: %v", err)
	}
	if recovered.OwnerID != ownerA || recovered.TokenHash != tokenA.TokenHash || recovered.TokenPrefix != tokenA.TokenPrefix || recovered.TokenLast4 != rawA[len(rawA)-4:] {
		t.Fatalf("owner A recovery changed credential identity or failed suffix recovery: %+v", recovered)
	}
	revealed, err := RevealToken(recovered, key)
	if err != nil || revealed != rawA {
		t.Fatalf("owner A recovered reveal = %q, err %v", revealed, err)
	}
	if _, err := LookupTokenByRaw(ctx, sqlDB, rawB, key); err != nil {
		t.Fatalf("owner B was blocked by owner A metadata: %v", err)
	}
}

func TestSecrets(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	if _, err := GetSecret(ctx, sqlDB, "nope"); err != ErrNotFound {
		t.Errorf("GetSecret(missing) error = %v, want ErrNotFound", err)
	}

	if err := SetSecret(ctx, sqlDB, "custom", "value1"); err != nil {
		t.Fatalf("SetSecret() error = %v", err)
	}
	got, err := GetSecret(ctx, sqlDB, "custom")
	if err != nil {
		t.Fatalf("GetSecret() error = %v", err)
	}
	if got != "value1" {
		t.Errorf("GetSecret = %q, want value1", got)
	}

	if err := SetSecret(ctx, sqlDB, "custom", "value2"); err != nil {
		t.Fatalf("SetSecret(update) error = %v", err)
	}
	got, err = GetSecret(ctx, sqlDB, "custom")
	if err != nil {
		t.Fatalf("GetSecret() error = %v", err)
	}
	if got != "value2" {
		t.Errorf("GetSecret after update = %q, want value2", got)
	}
}

func TestEnsureSecretGeneratesOnce(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	first, err := EnsureSecret(ctx, sqlDB, SecretInstallation)
	if err != nil {
		t.Fatalf("EnsureSecret() error = %v", err)
	}
	if first == "" {
		t.Fatalf("EnsureSecret() returned empty value")
	}

	second, err := EnsureSecret(ctx, sqlDB, SecretInstallation)
	if err != nil {
		t.Fatalf("EnsureSecret() second call error = %v", err)
	}
	if first != second {
		t.Errorf("EnsureSecret() not stable across calls: %q != %q", first, second)
	}
}

func TestEnsureCoreSecrets(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	installation, cookieSigning, csrfToken, err := EnsureCoreSecrets(ctx, sqlDB)
	if err != nil {
		t.Fatalf("EnsureCoreSecrets() error = %v", err)
	}
	if installation == "" || cookieSigning == "" || csrfToken == "" {
		t.Errorf("EnsureCoreSecrets() returned an empty secret")
	}
	if installation == cookieSigning || cookieSigning == csrfToken {
		t.Errorf("EnsureCoreSecrets() returned duplicate values across distinct secrets")
	}
}

func TestPreviousSecretRowsAndWrappedEncryptionKey(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	if _, _, _, err := EnsureCoreSecrets(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	previous := "previous-installation-secret"
	if err := SetGraceSecret(ctx, sqlDB, SecretInstallation, previous, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := GetGraceSecret(ctx, sqlDB, SecretInstallation)
	if err != nil || got != previous {
		t.Fatalf("GetGraceSecret() = (%q,%v), want previous installation secret", got, err)
	}

	oldKey := []byte("old encryption key material")
	newKey := make([]byte, 32)
	if err := SetGraceSecret(ctx, sqlDB, "encryption_key", string(oldKey), time.Now().Add(time.Hour), newKey); err != nil {
		t.Fatal(err)
	}
	stored, err := GetSecret(ctx, sqlDB, "encryption_key_previous")
	if err != nil || stored == string(oldKey) {
		t.Fatalf("previous AES key was stored unwrapped: %q, %v", stored, err)
	}
	got, err = GetPreviousSecret(ctx, sqlDB, "encryption_key", newKey)
	if err != nil || got != string(oldKey) {
		t.Fatalf("GetPreviousSecret(encryption_key) = (%q,%v), want unwrapped previous key", got, err)
	}
}

func TestTryTouchSecurityReportViewConsumesIntervalAtomically(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	report := SecurityReport{
		TrackingID: "sec_0123456789abcdef",
		ReceivedAt: time.Now().UTC(),
		Severity:   "high",
		Component:  "api",
		Sealed:     "encrypted",
	}
	if err := InsertSecurityReport(ctx, sqlDB, report); err != nil {
		t.Fatalf("InsertSecurityReport() error = %v", err)
	}
	now := time.Now().UTC()
	allowed, err := TryTouchSecurityReportView(ctx, sqlDB, report.TrackingID, now, 24*time.Hour)
	if err != nil || !allowed {
		t.Fatalf("first TryTouchSecurityReportView() = (%t, %v), want (true, nil)", allowed, err)
	}
	allowed, err = TryTouchSecurityReportView(ctx, sqlDB, report.TrackingID, now.Add(time.Minute), 24*time.Hour)
	if err != nil || allowed {
		t.Fatalf("second TryTouchSecurityReportView() = (%t, %v), want (false, nil)", allowed, err)
	}
	allowed, err = TryTouchSecurityReportView(ctx, sqlDB, report.TrackingID, now.Add(25*time.Hour), 24*time.Hour)
	if err != nil || !allowed {
		t.Fatalf("TryTouchSecurityReportView() after interval = (%t, %v), want (true, nil)", allowed, err)
	}
}

func TestSecurityReportOperatorWorkflow(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	report := SecurityReport{TrackingID: "sec_0123456789abcdef", ReceivedAt: now.Add(-time.Hour), Severity: "high", Component: "api", Sealed: "ciphertext", ResearcherLanguage: "es"}
	if err := InsertSecurityReport(ctx, sqlDB, report); err != nil {
		t.Fatal(err)
	}
	listed, err := ListSecurityReports(ctx, sqlDB, StatusReceived)
	if err != nil || len(listed) != 1 || listed[0].TrackingID != report.TrackingID {
		t.Fatalf("ListSecurityReports() = (%v, %v)", listed, err)
	}
	next := StatusTriaged
	comment := "We are reviewing this report."
	disclosure := now.AddDate(0, 1, 0)
	cveID := "CVE-2026-1234"
	updated, old, err := UpdateSecurityReport(ctx, sqlDB, report.TrackingID, SecurityReportUpdate{Status: &next, Comments: &comment, DisclosureAt: &disclosure, CVEID: &cveID}, now)
	if err != nil || old != StatusReceived || updated.Status != StatusTriaged || updated.Comments != comment || updated.ResearcherLanguage != "es" || updated.CVEID != cveID || !updated.UpdatedAt.Equal(now) {
		t.Fatalf("UpdateSecurityReport() = (%+v, %q, %v)", updated, old, err)
	}
	back := StatusReceived
	if _, _, err := UpdateSecurityReport(ctx, sqlDB, report.TrackingID, SecurityReportUpdate{Status: &back}, now.Add(time.Minute)); err == nil {
		t.Fatal("backward status transition succeeded")
	}
	if updated.Sealed != "ciphertext" {
		t.Fatal("operator update altered encrypted content")
	}
}

func TestSecurityReportCVEIDValidation(t *testing.T) {
	for _, value := range []string{"CVE-2026-1234", "CVE-2026-123456"} {
		if !IsSecurityReportCVEID(value) {
			t.Errorf("IsSecurityReportCVEID(%q) = false", value)
		}
	}
	for _, value := range []string{"CVE-26-1234", "CVE-2026-123", "cve-2026-1234", "CVE-2026-12A4", "CVE-2026-1234x"} {
		if IsSecurityReportCVEID(value) {
			t.Errorf("IsSecurityReportCVEID(%q) = true", value)
		}
	}
}
