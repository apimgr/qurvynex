package db

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql/driver"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/tursodatabase/libsql-client-go/libsql"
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
func (pingTestBaseConn) Close() error                        { return nil }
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

func TestDatabaseTLSOptionsRequireCertificatePairAndEnabledTLS(t *testing.T) {
	tests := []struct {
		name string
		dsn  string
		want string
	}{
		{name: "certificate without key", dsn: "postgres://db/app?sslcert=/ssl/client.pem", want: "ssl_cert and server.database.ssl_key"},
		{name: "key without certificate", dsn: "postgres://db/app?sslkey=/ssl/client.key", want: "ssl_cert and server.database.ssl_key"},
		{name: "CA with disabled mode", dsn: "postgres://db/app?sslmode=disable&sslrootcert=/ssl/ca.pem", want: "sslmode and server.database.ssl_ca"},
		{name: "client cert with disabled mode", dsn: "postgres://db/app?sslmode=disable&sslcert=/ssl/client.pem&sslkey=/ssl/client.key", want: "sslmode and server.database.ssl_cert"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateDatabaseTLSOptions(test.dsn); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateDatabaseTLSOptions() error = %v, want message containing %q", err, test.want)
			}
		})
	}
	if err := validateDatabaseTLSOptions("postgres://db/app?sslmode=require&sslcert=/ssl/client.pem&sslkey=/ssl/client.key"); err != nil {
		t.Fatalf("valid client TLS options rejected: %v", err)
	}
}

func TestMySQLDSNRejectsIncompleteClientCertificate(t *testing.T) {
	if _, err := mysqlDSN("mysql://db/app?sslcert=/ssl/client.pem"); err == nil || !strings.Contains(err.Error(), "ssl_cert and server.database.ssl_key") {
		t.Fatalf("mysqlDSN() error = %v, want client certificate pair error", err)
	}
}

func TestDatabaseTLSConfigLoadsClientCertificate(t *testing.T) {
	certPath, keyPath := writeDatabaseTLSClientPair(t)
	got, err := makeDatabaseTLSConfig(databaseTLSFiles{cert: certPath, key: keyPath, mode: "require"}, "db.example.test:5432")
	if err != nil {
		t.Fatalf("makeDatabaseTLSConfig() error = %v", err)
	}
	if len(got.Certificates) != 1 || got.MinVersion != tls.VersionTLS12 || !got.InsecureSkipVerify {
		t.Fatalf("TLS config = %#v, want one client cert, TLS 1.2 minimum, and require semantics", got)
	}
	if got.ServerName != "db.example.test" {
		t.Errorf("ServerName = %q, want database host", got.ServerName)
	}
}

func TestSQLServerTLSDriverLoadsClientCertificate(t *testing.T) {
	certPath, keyPath := writeDatabaseTLSClientPair(t)
	dsn := "sqlserver://db.example.test?encrypt=true&sslcert=" + url.QueryEscape(certPath) + "&sslkey=" + url.QueryEscape(keyPath)
	configured, _, applied, err := sqlServerTLSDriver(dsn)
	if err != nil || !applied || configured == nil {
		t.Fatalf("sqlServerTLSDriver() = (%T, applied %t, %v), want configured TLS driver", configured, applied, err)
	}
}

func TestSQLServerADOTLSSettingsAreRemovedBeforeDriverParsing(t *testing.T) {
	files, clean, err := parseSQLServerADO("Server=db.example.test;Database=app;Encrypt=True;ShortnerSSLMode={verify-full};ShortnerSSLCert={/config/ssl/client.pem};ShortnerSSLKey={/config/ssl/client.key}")
	if err != nil {
		t.Fatal(err)
	}
	if files.mode != "verify-full" || files.cert != "/config/ssl/client.pem" || files.key != "/config/ssl/client.key" {
		t.Fatalf("parsed TLS files = %#v", files)
	}
	if strings.Contains(strings.ToLower(clean), "shortnerssl") || !strings.Contains(clean, "Encrypt=True") {
		t.Fatalf("clean SQL Server DSN = %q", clean)
	}
}

func TestLibSQLConnectorAcceptsTLSConfig(t *testing.T) {
	connector, err := libsql.NewConnector("libsql://db.example.test", libsql.WithTls(true), libsql.WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}))
	if err != nil || connector == nil {
		t.Fatalf("NewConnector() = (%v, %v), want connector with TLS configuration", connector, err)
	}
}

func TestLibSQLHTTPTransportSendsClientCertificate(t *testing.T) {
	certPath, keyPath := writeDatabaseTLSClientPair(t)
	clientTLS, err := makeDatabaseTLSConfig(databaseTLSFiles{cert: certPath, key: keyPath, mode: "require"}, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	seenClientCertificate := make(chan bool, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenClientCertificate <- r.TLS != nil && len(r.TLS.PeerCertificates) > 0
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"expected test response"}`))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	connector, err := libsql.NewConnector(server.URL, libsql.WithTls(true), libsql.WithTLSConfig(clientTLS))
	if err != nil {
		t.Fatal(err)
	}
	connection, err := connector.Connect(context.Background())
	if err != nil {
		t.Fatalf("connector.Connect() error = %v", err)
	}
	defer func() {
		if err := connection.Close(); err != nil {
			t.Errorf("connection.Close() error = %v", err)
		}
	}()
	execer, ok := connection.(driver.ExecerContext)
	if !ok {
		t.Fatal("libSQL connection does not implement driver.ExecerContext")
	}
	if _, err := execer.ExecContext(context.Background(), "SELECT 1", nil); err == nil {
		t.Fatal("ExecContext() unexpectedly accepted the test server's error response")
	}
	select {
	case seen := <-seenClientCertificate:
		if !seen {
			t.Fatal("libSQL HTTP transport did not send its client certificate")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("libSQL HTTP transport did not reach the test server")
	}
}

func writeDatabaseTLSClientPair(t *testing.T) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "shortner test client"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	certPath, keyPath := filepath.Join(root, "client.pem"), filepath.Join(root, "client-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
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
