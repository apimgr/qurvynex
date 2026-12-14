package db

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestTranslateRemoteSQL(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		query   string
		want    []string
	}{
		{
			name:    "postgres placeholders and names",
			dialect: dialectPostgres,
			query:   "SELECT * FROM links WHERE owner_id = ? AND short_code = ?",
			want:    []string{"FROM srv_links", "owner_id = $1", "short_code = $2"},
		},
		{
			name:    "mysql insert ignore",
			dialect: dialectMySQL,
			query:   "INSERT OR IGNORE INTO owners(id) VALUES (?)",
			want:    []string{"INSERT IGNORE INTO srv_owners", "VALUES (?)"},
		},
		{
			name:    "mysql index creation",
			dialect: dialectMySQL,
			query:   "CREATE INDEX IF NOT EXISTS idx_links_short_code ON links(short_code)",
			want:    []string{"CREATE INDEX srv_idx_links_short_code ON srv_links(short_code)"},
		},
		{
			name:    "mysql unique index creation",
			dialect: dialectMySQL,
			query:   "CREATE UNIQUE INDEX IF NOT EXISTS idx_links_short_code ON links(short_code)",
			want:    []string{"CREATE UNIQUE INDEX srv_idx_links_short_code ON srv_links(short_code)"},
		},
		{
			name:    "mysql quoted mirror identifiers",
			dialect: dialectMySQL,
			query:   `SELECT "updated_at" FROM "links" WHERE note='literal "value"' -- "comment"`,
			want:    []string{"SELECT `updated_at` FROM `srv_links`", `note='literal "value"'`, `-- "comment"`},
		},
		{
			name:    "sql server create guards",
			dialect: dialectSQLServer,
			query:   "CREATE TABLE IF NOT EXISTS links (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER DEFAULT (strftime('%s', 'now'))) ",
			want:    []string{"OBJECT_ID(N'dbo.srv_links'", "CREATE TABLE dbo.srv_links", "IDENTITY(1,1)", "DATEDIFF_BIG(SECOND"},
		},
		{
			name:    "sql server index guard without unique modifier",
			dialect: dialectSQLServer,
			query:   "CREATE INDEX IF NOT EXISTS idx_links_short_code ON links(short_code)",
			want:    []string{"IF NOT EXISTS (SELECT 1 FROM sys.indexes", "CREATE INDEX srv_idx_links_short_code ON dbo.srv_links(short_code)"},
		},
		{
			name:    "mysql upsert",
			dialect: dialectMySQL,
			query:   "INSERT INTO owners(id) VALUES (?) ON CONFLICT(id) DO UPDATE SET last_seen_at=excluded.last_seen_at",
			want:    []string{"ON DUPLICATE KEY UPDATE", "VALUES(last_seen_at)"},
		},
		{
			name:    "sql server upsert",
			dialect: dialectSQLServer,
			query:   "INSERT INTO owners(id,last_seen_at) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_seen_at=excluded.last_seen_at",
			want:    []string{"MERGE dbo.srv_owners", "target.id = source.id", "source.last_seen_at"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := translateRemoteSQL(test.query, test.dialect)
			for _, want := range test.want {
				if !strings.Contains(got, want) {
					t.Errorf("translateRemoteSQL() = %q, want it to contain %q", got, want)
				}
			}
		})
	}
}

func TestMetadataArgumentsMapBeforeDialectPlaceholders(t *testing.T) {
	query := `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`
	for _, test := range []struct {
		dialect sqlDialect
		want    string
	}{{dialectPostgres, "$1"}, {dialectSQLServer, "@p1"}} {
		translated, args := translateRemoteSQLWithArguments(query, []driver.NamedValue{{Ordinal: 1, Value: "links"}}, test.dialect)
		if !strings.Contains(translated, test.want) {
			t.Errorf("translated query %q does not contain placeholder %q", translated, test.want)
		}
		if got := args[0].Value; got != "srv_links" {
			t.Errorf("mapped table argument = %v, want srv_links", got)
		}
	}
}

type pingTestBaseConn struct{}

func (pingTestBaseConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (pingTestBaseConn) Close() error                       { return nil }
func (pingTestBaseConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

type pingTestConn struct {
	pingTestBaseConn
	called bool
	ctx    context.Context
	err    error
}

func (c *pingTestConn) Ping(ctx context.Context) error {
	c.called = true
	c.ctx = ctx
	return c.err
}

func TestDialectConnPingDelegatesToUnderlyingDriver(t *testing.T) {
	wantErr := errors.New("connection unavailable")
	underlying := &pingTestConn{err: wantErr}
	ctx := context.Background()
	gotErr := (dialectConn{Conn: underlying, dialect: dialectPostgres}).Ping(ctx)
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("Ping() error = %v, want delegated error", gotErr)
	}
	if !underlying.called || underlying.ctx != ctx {
		t.Fatal("Ping() did not delegate the original context to the driver")
	}
}

func TestDialectConnPingReportsUnsupportedDriver(t *testing.T) {
	err := (dialectConn{Conn: pingTestBaseConn{}, dialect: dialectMySQL}).Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not support ping") {
		t.Fatalf("Ping() error = %v, want an explicit unsupported-ping error", err)
	}
}

func TestDuplicateMySQLIndexErrorIsIdempotent(t *testing.T) {
	query := "CREATE INDEX IF NOT EXISTS idx_links_short_code ON links(short_code)"
	if !isDuplicateMySQLIndexError(query, dialectMySQL, &mysql.MySQLError{Number: 1061}) {
		t.Fatal("duplicate MySQL index error was not treated as idempotent")
	}
	if isDuplicateMySQLIndexError(query, dialectMySQL, &mysql.MySQLError{Number: 1060}) {
		t.Fatal("duplicate column error was incorrectly treated as a duplicate index")
	}
	if isDuplicateMySQLIndexError("CREATE TABLE links (id INTEGER)", dialectMySQL, &mysql.MySQLError{Number: 1061}) {
		t.Fatal("duplicate index error was ignored for a non-index statement")
	}
}

func TestMariaDBURLUsesMySQLDSN(t *testing.T) {
	if got := inferDriverName("mariadb://db.example/app"); got != "mysql" {
		t.Fatalf("inferDriverName() = %q, want mysql", got)
	}
	dsn, err := mysqlDSN("mariadb://user@db.example:3306/app")
	if err != nil {
		t.Fatalf("mysqlDSN() error = %v", err)
	}
	parsed, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("mysql.ParseDSN() error = %v", err)
	}
	if parsed.User != "user" || parsed.Addr != "db.example:3306" || parsed.DBName != "app" {
		t.Fatalf("parsed MariaDB URL = %#v", parsed)
	}
}

func TestMySQLTLSURLOptions(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{name: "explicit tls wins", url: "mysql://db.example/app?tls=false&sslmode=require", want: "false"},
		{name: "ssl required", url: "mysql://db.example/app?ssl=required", want: "skip-verify"},
		{name: "ssl optional", url: "mysql://db.example/app?ssl=optional", want: "preferred"},
		{name: "tls verified", url: "mysql://db.example/app?tls=verify-full", want: "true"},
		{name: "tls required unverified", url: "mysql://db.example/app?tls=true", want: "skip-verify"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dsn, err := mysqlDSN(test.url)
			if err != nil {
				t.Fatalf("mysqlDSN() error = %v", err)
			}
			parsed, err := mysql.ParseDSN(dsn)
			if err != nil {
				t.Fatalf("mysql.ParseDSN() error = %v", err)
			}
			if parsed.TLSConfig != test.want {
				t.Errorf("TLSConfig = %q, want %q", parsed.TLSConfig, test.want)
			}
		})
	}
}

func TestMySQLUnixSocketDSNInference(t *testing.T) {
	dsn := "user@unix(/run/mysqld/mysqld.sock)/app?tls=skip-verify"
	if got := inferDriverName(dsn); got != "mysql" {
		t.Fatalf("inferDriverName() = %q, want mysql", got)
	}
	parsedDSN, err := mysqlDSN(dsn)
	if err != nil {
		t.Fatalf("mysqlDSN() error = %v", err)
	}
	parsed, err := mysql.ParseDSN(parsedDSN)
	if err != nil {
		t.Fatalf("mysql.ParseDSN() error = %v", err)
	}
	if parsed.Net != "unix" || parsed.Addr != "/run/mysqld/mysqld.sock" || parsed.DBName != "app" {
		t.Fatalf("parsed MySQL socket DSN = %#v", parsed)
	}
}
