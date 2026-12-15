package db

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

type sqlDialect string

const (
	dialectSQLite    sqlDialect = "sqlite"
	dialectLibSQL    sqlDialect = "libsql"
	dialectPostgres  sqlDialect = "postgres"
	dialectMySQL     sqlDialect = "mysql"
	dialectSQLServer sqlDialect = "sqlserver"
)

type dialectConnector struct {
	driver  driver.Driver
	dsn     string
	dialect sqlDialect
}

func (c dialectConnector) Connect(context.Context) (driver.Conn, error) {
	connection, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return dialectConn{Conn: connection, dialect: c.dialect}, nil
}

func (c dialectConnector) Driver() driver.Driver { return c.driver }

type dialectConn struct {
	driver.Conn
	dialect sqlDialect
}

func (c dialectConn) Ping(ctx context.Context) error {
	pinger, ok := c.Conn.(driver.Pinger)
	if !ok {
		return errors.New("db: underlying SQL driver does not support ping")
	}
	return pinger.Ping(ctx)
}

func (c dialectConn) Prepare(query string) (driver.Stmt, error) {
	return c.prepare(context.Background(), query)
}

func (c dialectConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	return c.prepare(ctx, query)
}

func (c dialectConn) prepare(ctx context.Context, query string) (driver.Stmt, error) {
	query = translateRemoteSQL(query, c.dialect)
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err := conn.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return dialectStmt{Stmt: statement}, nil
	}
	statement, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return dialectStmt{Stmt: statement}, nil
}

func (c dialectConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	originalQuery := query
	query, args = translateRemoteSQLWithArguments(query, args, c.dialect)
	if connection, ok := c.Conn.(driver.ExecerContext); ok {
		result, err := connection.ExecContext(ctx, query, args)
		if isDuplicateMySQLIndexError(originalQuery, c.dialect, err) {
			return driver.RowsAffected(0), nil
		}
		return result, err
	}
	statement, err := c.prepareTranslated(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = statement.Close() }()
	result, err := execDriverStatement(ctx, statement, args)
	if isDuplicateMySQLIndexError(originalQuery, c.dialect, err) {
		return driver.RowsAffected(0), nil
	}
	return result, err
}

func (c dialectConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query, args = translateRemoteSQLWithArguments(query, args, c.dialect)
	if connection, ok := c.Conn.(driver.QueryerContext); ok {
		return connection.QueryContext(ctx, query, args)
	}
	statement, err := c.prepareTranslated(ctx, query)
	if err != nil {
		return nil, err
	}
	rows, err := queryDriverStatement(ctx, statement, args)
	if err != nil {
		_ = statement.Close()
		return nil, err
	}
	return &ownedDriverRows{Rows: rows, statement: statement}, nil
}

func (c dialectConn) prepareTranslated(ctx context.Context, query string) (driver.Stmt, error) {
	if connection, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return connection.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

type dialectStmt struct{ driver.Stmt }

func (s dialectStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return execDriverStatement(ctx, s.Stmt, args)
}

func (s dialectStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return queryDriverStatement(ctx, s.Stmt, args)
}

func execDriverStatement(ctx context.Context, statement driver.Stmt, args []driver.NamedValue) (driver.Result, error) {
	if contextual, ok := statement.(driver.StmtExecContext); ok {
		return contextual.ExecContext(ctx, args)
	}
	return nil, errors.New("db: SQL driver statement does not support contextual execution")
}

func queryDriverStatement(ctx context.Context, statement driver.Stmt, args []driver.NamedValue) (driver.Rows, error) {
	if contextual, ok := statement.(driver.StmtQueryContext); ok {
		return contextual.QueryContext(ctx, args)
	}
	return nil, errors.New("db: SQL driver statement does not support contextual queries")
}

type ownedDriverRows struct {
	driver.Rows
	statement driver.Stmt
}

func (r *ownedDriverRows) Close() error {
	return errors.Join(r.Rows.Close(), r.statement.Close())
}

var (
	sqlUpsertPattern      = regexp.MustCompile(`(?is)^\s*INSERT(?:\s+OR\s+IGNORE)?\s+INTO\s+([^\s(]+)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s*ON\s+CONFLICT(?:\s*\(([^)]*)\))?\s+DO\s+(NOTHING|UPDATE\s+SET\s+(.+?))\s*;?\s*$`)
	sqlCreateTablePattern = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([^\s(]+)(\s*\()`)
	sqlCreateIndexPattern = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([^\s]+)\s+ON\s+([^\s(]+)(\s*\([^)]*\))(\s+WHERE\s+(.+?))?\s*;?\s*$`)
	sqlAddColumnPattern   = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([^\s]+)\s+ADD\s+COLUMN\s+([^\s]+)\s+(.+?)\s*;?\s*$`)
	sqlAutoIDPattern      = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
	sqlEpochPattern       = regexp.MustCompile(`(?i)strftime\(\s*'%s'\s*,\s*'now'\s*\)`)
	sqlISOTimePattern     = regexp.MustCompile(`(?i)strftime\(\s*'%Y-%m-%dT%H:%M:%fZ'\s*,\s*'now'\s*\)`)
	sqlDatePattern        = regexp.MustCompile(`(?i)date\(\s*([a-z_][a-z0-9_.]*)\s*,\s*'unixepoch'\s*\)`)
)

func translateRemoteSQL(query string, dialect sqlDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		if dialect == dialectLibSQL {
			return mapLibSQLQuery(query)
		}
		return query
	}
	query = translateRemoteMetadataQuery(query, dialect)
	query = mapLibSQLQuery(query)
	if dialect == dialectMySQL {
		query = translateMySQLQuotedIdentifiers(query)
	}
	if dialect == dialectSQLServer {
		query = qualifySQLServerTables(query)
	}
	query = translateSchemaStatements(query, dialect)
	query = translateUpsert(query, dialect)
	query = translateSQLiteFunctions(query, dialect)
	query = translatePlaceholders(query, dialect)
	return query
}

func translateRemoteSQLWithArguments(query string, args []driver.NamedValue, dialect sqlDialect) (string, []driver.NamedValue) {
	query = translateRemoteMetadataQuery(query, dialect)
	args = translateRemoteArguments(query, args)
	return translateRemoteSQL(query, dialect), args
}

// translateMySQLQuotedIdentifiers maps the shared SQL builder's ANSI-style
// identifier quotes to MySQL's backtick form while preserving literals and
// comments.
func translateMySQLQuotedIdentifiers(query string) string {
	var out strings.Builder
	out.Grow(len(query))
	for index := 0; index < len(query); {
		if end := sqlQuotedOrCommentEnd(query, index); end > index {
			if query[index] == '"' {
				body := strings.ReplaceAll(query[index+1:end-1], `""`, `"`)
				out.WriteByte('`')
				out.WriteString(strings.ReplaceAll(body, "`", "``"))
				out.WriteByte('`')
			} else {
				out.WriteString(query[index:end])
			}
			index = end
			continue
		}
		out.WriteByte(query[index])
		index++
	}
	return out.String()
}

var (
	sqlTableInfoPattern    = regexp.MustCompile(`(?is)^\s*PRAGMA\s+table_info\s*\(\s*["` + "`" + `\[]?([a-z_][a-z0-9_]*)["` + "`" + `\]]?\s*\)\s*;?\s*$`)
	sqlCatalogTablePattern = regexp.MustCompile(`(?is)^\s*SELECT\s+(COUNT\(\*\)|name|1)\s+FROM\s+sqlite_master\s+WHERE\s+type\s*=\s*'table'\s+AND\s+name\s*=\s*\?`)
)

func translateRemoteMetadataQuery(query string, dialect sqlDialect) string {
	trimmed := strings.TrimSpace(query)
	if strings.EqualFold(trimmed, "PRAGMA integrity_check") {
		return "SELECT 'ok'"
	}
	if strings.EqualFold(trimmed, "PRAGMA foreign_key_check") {
		return "SELECT CAST(NULL AS VARCHAR(1)) WHERE 1 = 0"
	}
	if match := sqlCatalogTablePattern.FindStringSubmatch(trimmed); len(match) == 2 {
		projection := match[1]
		if strings.EqualFold(projection, "name") {
			projection = "table_name AS name"
		}
		schema := "current_schema()"
		switch dialect {
		case dialectMySQL:
			schema = "DATABASE()"
		case dialectSQLServer:
			schema = "'dbo'"
		}
		return "SELECT " + projection + " FROM information_schema.tables WHERE table_name = ? AND table_schema = " + schema
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "PRAGMA TABLE_INFO") {
		match := sqlTableInfoPattern.FindStringSubmatch(trimmed)
		if len(match) != 2 {
			return query
		}
		table := databaseIdentifier(match[1], true)
		schemaFilter := "c.table_schema = current_schema()"
		if dialect == dialectSQLServer {
			schemaFilter = "c.table_schema = 'dbo'"
		}
		return "SELECT c.ordinal_position - 1 AS cid, c.column_name AS name, c.data_type AS type, " +
			"CASE WHEN c.is_nullable = 'NO' THEN 1 ELSE 0 END AS notnull, c.column_default AS dflt_value, " +
			"CASE WHEN EXISTS (SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage ku " +
			"ON tc.constraint_name = ku.constraint_name AND tc.table_schema = ku.table_schema AND tc.table_name = ku.table_name " +
			"WHERE tc.constraint_type = 'PRIMARY KEY' AND ku.column_name = c.column_name AND ku.table_name = c.table_name AND ku.table_schema = c.table_schema) " +
			"THEN 1 ELSE 0 END AS pk FROM information_schema.columns c WHERE c.table_name = '" + strings.ReplaceAll(table, "'", "''") +
			"' AND " + schemaFilter + " ORDER BY c.ordinal_position"
	}
	if strings.Contains(strings.ToLower(trimmed), "sqlite_master") && strings.Contains(strings.ToLower(trimmed), "name") {
		if strings.Contains(strings.ToLower(trimmed), "not like 'sqlite_%'") {
			return "SELECT table_name AS name FROM information_schema.tables WHERE table_type = 'BASE TABLE' ORDER BY table_name"
		}
	}
	return query
}

func translateRemoteArguments(query string, args []driver.NamedValue) []driver.NamedValue {
	match := regexp.MustCompile(`(?i)table_name\s*=\s*\?`).FindStringIndex(query)
	if match == nil || len(args) == 0 {
		return args
	}
	ordinal := strings.Count(query[:match[0]], "?") + 1
	for index := range args {
		if args[index].Ordinal == ordinal {
			if value, ok := args[index].Value.(string); ok {
				args = append([]driver.NamedValue(nil), args...)
				args[index].Value = databaseIdentifier(value, true)
			}
			break
		}
	}
	return args
}

func translateSchemaStatements(query string, dialect sqlDialect) string {
	if dialect == dialectSQLServer {
		rename := regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([^\s]+)\s+RENAME\s+COLUMN\s+([^\s]+)\s+TO\s+([^\s;]+)\s*;?\s*$`).FindStringSubmatch(query)
		if len(rename) == 4 {
			return "EXEC sp_rename N'" + strings.Trim(rename[1], "`\"[]") + "." + strings.Trim(rename[2], "`\"[]") + "', N'" + strings.Trim(rename[3], "`\"[]") + "', 'COLUMN'"
		}
	}
	if match := sqlCreateTablePattern.FindStringSubmatchIndex(query); match != nil && dialect == dialectSQLServer {
		table := strings.Trim(query[match[2]:match[3]], "`\"[]")
		return query[:match[0]] + "IF OBJECT_ID(N'" + strings.ReplaceAll(table, "'", "''") + "', N'U') IS NULL CREATE TABLE " + table + query[match[4]:]
	}
	if match := sqlCreateIndexPattern.FindStringSubmatchIndex(query); match != nil {
		unique := sqlSubmatch(query, match, 1)
		index := sqlSubmatch(query, match, 2)
		table := sqlSubmatch(query, match, 3)
		columns := sqlSubmatch(query, match, 4)
		where := sqlSubmatch(query, match, 5)
		if dialect == dialectMySQL {
			// MySQL has no CREATE INDEX IF NOT EXISTS. ExecContext treats its
			// duplicate-index error as success for this guarded source statement.
			return "CREATE " + unique + "INDEX " + index + " ON " + table + columns
		}
		if dialect == dialectSQLServer {
			return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + strings.ReplaceAll(strings.Trim(index, "`\"[]"), "'", "''") + "' AND object_id = OBJECT_ID(N'" + strings.Trim(table, "`\"[]") + "')) CREATE " + unique + "INDEX " + index + " ON " + table + columns + where
		}
	}
	if match := sqlAddColumnPattern.FindStringSubmatchIndex(query); match != nil {
		table := query[match[2]:match[3]]
		column := query[match[4]:match[5]]
		definition := query[match[6]:match[7]]
		switch dialect {
		case dialectPostgres:
			return "ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS " + column + " " + definition
		case dialectSQLServer:
			qualified := strings.Trim(table, "`\"[]")
			return "IF COL_LENGTH(N'" + strings.ReplaceAll(qualified, "'", "''") + "', N'" + strings.Trim(column, "`\"[]") + "') IS NULL ALTER TABLE " + table + " ADD " + column + " " + definition
		}
	}
	return query
}

func sqlSubmatch(query string, indices []int, group int) string {
	if group < 0 || len(indices) <= group*2+1 {
		return ""
	}
	start, end := indices[group*2], indices[group*2+1]
	if start < 0 || end < start {
		return ""
	}
	return query[start:end]
}

func translateUpsert(query string, dialect sqlDialect) string {
	match := sqlUpsertPattern.FindStringSubmatch(query)
	if match == nil {
		if dialect == dialectMySQL {
			return regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO`).ReplaceAllString(query, "INSERT IGNORE INTO")
		}
		if dialect == dialectSQLServer {
			insert := regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+([^\s(]+)\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)\s*;?\s*$`).FindStringSubmatch(query)
			if len(insert) == 4 {
				return mergeSQLServer(insert[1], insert[2], insert[3], primaryKeyForTable(insert[1]), "")
			}
		}
		return query
	}
	if dialect == dialectPostgres {
		return query
	}
	table, columns, values, keys, action, updates := strings.TrimSpace(match[1]), strings.TrimSpace(match[2]), strings.TrimSpace(match[3]), strings.TrimSpace(match[4]), strings.TrimSpace(match[5]), strings.TrimSpace(match[6])
	if strings.EqualFold(action, "NOTHING") {
		if dialect == dialectMySQL {
			return regexp.MustCompile(`(?is)^\s*INSERT\s+INTO`).ReplaceAllString(query, "INSERT IGNORE INTO")
		}
		return mergeSQLServer(table, columns, values, keys, "")
	}
	if dialect == dialectMySQL {
		updates = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`).ReplaceAllString(updates, "VALUES($1)")
		return "INSERT INTO " + table + " (" + columns + ") VALUES (" + values + ") ON DUPLICATE KEY UPDATE " + updates
	}
	return mergeSQLServer(table, columns, values, keys, updates)
}

func mergeSQLServer(table, columns, values, keys, updates string) string {
	columnNames := splitSQLCSV(columns)
	keyNames := splitSQLCSV(keys)
	if len(columnNames) == 0 || len(keyNames) == 0 {
		return ""
	}
	join := make([]string, 0, len(keyNames))
	for _, key := range keyNames {
		key = strings.TrimSpace(key)
		join = append(join, "target."+key+" = source."+key)
	}
	updates = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`).ReplaceAllString(updates, "source.$1")
	insertValues := make([]string, 0, len(columnNames))
	for _, column := range columnNames {
		insertValues = append(insertValues, "source."+strings.TrimSpace(column))
	}
	merge := "MERGE " + table + " WITH (HOLDLOCK) AS target USING (VALUES (" + values + ")) AS source (" + columns + ") ON " + strings.Join(join, " AND ") + " "
	if updates != "" {
		merge += "WHEN MATCHED THEN UPDATE SET " + updates + " "
	}
	merge += "WHEN NOT MATCHED THEN INSERT (" + columns + ") VALUES (" + strings.Join(insertValues, ", ") + ");"
	return merge
}

func splitSQLCSV(value string) []string {
	parts := strings.Split(value, ",")
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return parts
}

func primaryKeyForTable(table string) string {
	name := strings.ToLower(strings.TrimPrefix(table, "dbo."))
	name = strings.TrimPrefix(name, "srv_")
	switch name {
	case "owners":
		return "id"
	case "token_view_nonces":
		return "nonce"
	default:
		return ""
	}
}

func translateSQLiteFunctions(query string, dialect sqlDialect) string {
	query = sqlEpochPattern.ReplaceAllString(query, epochExpression(dialect))
	query = sqlISOTimePattern.ReplaceAllString(query, isoTimeExpression(dialect))
	query = sqlDatePattern.ReplaceAllStringFunc(query, func(value string) string {
		match := sqlDatePattern.FindStringSubmatch(value)
		if len(match) != 2 {
			return value
		}
		column := match[1]
		switch dialect {
		case dialectPostgres:
			return "TO_CHAR(TO_TIMESTAMP(" + column + ") AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
		case dialectMySQL:
			return "DATE_FORMAT(FROM_UNIXTIME(" + column + "), '%Y-%m-%d')"
		default:
			return "CONVERT(varchar(10), DATEADD(SECOND, " + column + ", '1970-01-01'), 23)"
		}
	})
	switch dialect {
	case dialectPostgres:
		query = sqlAutoIDPattern.ReplaceAllString(query, "BIGSERIAL PRIMARY KEY")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "BYTEA")
		query = regexp.MustCompile(`(?i)\bX''`).ReplaceAllString(query, `decode('', 'hex')`)
	case dialectMySQL:
		query = sqlAutoIDPattern.ReplaceAllString(query, "BIGINT PRIMARY KEY AUTO_INCREMENT")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "LONGBLOB")
	default:
		query = sqlAutoIDPattern.ReplaceAllString(query, "BIGINT IDENTITY(1,1) PRIMARY KEY")
		query = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(query, "BIGINT")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "VARBINARY(MAX)")
		query = regexp.MustCompile(`(?i)\bX''`).ReplaceAllString(query, "0x")
	}
	return query
}

func epochExpression(dialect sqlDialect) string {
	switch dialect {
	case dialectPostgres:
		return "FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))::BIGINT"
	case dialectMySQL:
		return "UNIX_TIMESTAMP(UTC_TIMESTAMP())"
	default:
		return "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())"
	}
}

func isoTimeExpression(dialect sqlDialect) string {
	switch dialect {
	case dialectPostgres:
		return `TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
	case dialectMySQL:
		return `DATE_FORMAT(UTC_TIMESTAMP(3), '%Y-%m-%dT%H:%i:%s.%fZ')`
	default:
		return `CONVERT(varchar(23), SYSUTCDATETIME(), 126) + 'Z'`
	}
}

func translatePlaceholders(query string, dialect sqlDialect) string {
	if dialect == dialectMySQL {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	ordinal := 0
	for index := 0; index < len(query); {
		if end := sqlQuotedOrCommentEnd(query, index); end > index {
			out.WriteString(query[index:end])
			index = end
			continue
		}
		if query[index] == '?' {
			ordinal++
			if dialect == dialectPostgres {
				out.WriteByte('$')
			} else {
				out.WriteString("@p")
			}
			out.WriteString(strconv.Itoa(ordinal))
			index++
			continue
		}
		out.WriteByte(query[index])
		index++
	}
	return out.String()
}

func sqlQuotedOrCommentEnd(query string, start int) int {
	if start+1 < len(query) && query[start] == '-' && query[start+1] == '-' {
		if end := strings.IndexByte(query[start:], '\n'); end >= 0 {
			return start + end + 1
		}
		return len(query)
	}
	if start+1 < len(query) && query[start] == '/' && query[start+1] == '*' {
		if end := strings.Index(query[start+2:], "*/"); end >= 0 {
			return start + end + 4
		}
		return len(query)
	}
	if query[start] == '\'' || query[start] == '"' || query[start] == '`' {
		return quotedSQLStringEnd(query, start, query[start])
	}
	return start
}

func qualifySQLServerTables(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 32)
	for index := 0; index < len(query); {
		if end := sqlQuotedOrCommentEnd(query, index); end > index {
			if query[index] == '"' || query[index] == '`' {
				body := strings.ReplaceAll(query[index+1:end-1], string(query[index]), string(query[index]))
				if _, ok := serverTableNames[strings.TrimPrefix(strings.ToLower(body), "srv_")]; ok {
					out.WriteString(`"dbo"."` + strings.ReplaceAll(body, `"`, `""`) + `"`)
				} else {
					out.WriteString(query[index:end])
				}
			} else {
				out.WriteString(query[index:end])
			}
			index = end
			continue
		}
		if isSQLIdentifierStart(query[index]) {
			start := index
			index++
			for index < len(query) && isSQLIdentifierPart(query[index]) {
				index++
			}
			name := query[start:index]
			if _, ok := serverTableNames[strings.TrimPrefix(strings.ToLower(name), "srv_")]; ok {
				if start == 0 || query[start-1] != '.' {
					out.WriteString("dbo.")
				}
			}
			out.WriteString(name)
			continue
		}
		out.WriteByte(query[index])
		index++
	}
	return out.String()
}

func openDialectDB(dialect sqlDialect, driverImpl driver.Driver, dsn string, pool Pool) (*sql.DB, error) {
	database := sql.OpenDB(dialectConnector{driver: driverImpl, dsn: dsn, dialect: dialect})
	maxOpen := pool.MaxOpen
	if maxOpen < 1 {
		maxOpen = 25
	}
	maxIdle := pool.MaxIdle
	if maxIdle < 0 {
		maxIdle = 0
	} else if maxIdle == 0 {
		maxIdle = 5
	}
	database.SetMaxOpenConns(maxOpen)
	database.SetMaxIdleConns(maxIdle)
	if pool.MaxLifetime > 0 {
		database.SetConnMaxLifetime(pool.MaxLifetime)
	}
	if pool.MaxIdleTime > 0 {
		database.SetConnMaxIdleTime(pool.MaxIdleTime)
	}
	return database, nil
}

func normalizeDriverName(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "sqlite", "sqlite2", "sqlite3":
		if strings.TrimSpace(value) == "" {
			return ""
		}
		return "sqlite"
	case "libsql", "turso", "https", "http":
		return "libsql"
	case "postgres", "pgsql", "postgresql", "pgx":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func inferDriverName(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "sqlite"
	}
	if index := strings.Index(value, "://"); index > 0 {
		scheme := strings.ToLower(value[:index])
		switch scheme {
		case "file", "sqlite", "sqlite2", "sqlite3":
			return "sqlite"
		default:
			return normalizeDriverName(scheme)
		}
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "server=") || strings.HasPrefix(lower, "data source=") {
		return "mssql"
	}
	if strings.HasPrefix(lower, "host=") || strings.HasPrefix(lower, "dbname=") {
		return "postgres"
	}
	if strings.HasPrefix(lower, "unix(") || strings.Contains(lower, "@unix(") {
		return "mysql"
	}
	return "sqlite"
}

func openRemoteDatabase(driverName, rawDSN string, pool Pool) (*Store, error) {
	driverName = normalizeDriverName(driverName)
	if err := validateDatabaseTLSOptions(rawDSN); err != nil {
		return nil, err
	}
	var dialect sqlDialect
	var driverImpl driver.Driver
	dsn := strings.TrimSpace(rawDSN)
	switch driverName {
	case "postgres":
		dialect, driverImpl = dialectPostgres, pgxstdlib.GetDefaultDriver()
	case "mysql":
		dialect, driverImpl = dialectMySQL, &mysql.MySQLDriver{}
		var err error
		dsn, err = mysqlDSN(dsn)
		if err != nil {
			return nil, err
		}
	case "mssql":
		dialect, driverImpl = dialectSQLServer, &mssql.Driver{}
		if strings.HasPrefix(strings.ToLower(dsn), "mssql://") {
			dsn = "sqlserver" + dsn[len("mssql"):]
		}
		configured, cleanDSN, hasTLSFiles, err := sqlServerTLSDriver(dsn)
		if err != nil {
			return nil, err
		}
		if hasTLSFiles {
			driverImpl, dsn = configured, cleanDSN
		}
	default:
		return nil, errors.New("db: unsupported database driver")
	}
	writer, err := openDialectDB(dialect, driverImpl, dsn, pool)
	if err != nil {
		return nil, errors.New("db: invalid database connection string")
	}
	readers, err := openDialectDB(dialect, driverImpl, dsn, pool)
	if err != nil {
		_ = writer.Close()
		return nil, errors.New("db: invalid database connection string")
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	store := &Store{w: writer, r: readers, dialect: dialect}
	pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.PingContext(pingCtx); err != nil {
		_ = store.Close()
		return nil, errors.New("db: database connection failed")
	}
	if err := EnsureSchema(pingCtx, store); err != nil {
		_ = store.Close()
		return nil, errors.New("db: database schema initialization failed")
	}
	return store, nil
}

type connectorDriver struct {
	connector driver.Connector
}

func (d connectorDriver) Open(string) (driver.Conn, error) {
	return d.connector.Connect(context.Background())
}

type databaseTLSFiles struct {
	ca   string
	cert string
	key  string
	mode string
}

func parseDatabaseTLSFiles(raw string) (databaseTLSFiles, *url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return databaseTLSFiles{}, nil, errors.New("db: invalid database connection string")
	}
	if u.Scheme == "" && strings.Contains(strings.ToLower(raw), "server=") {
		files, _, adoErr := parseSQLServerADO(raw)
		if adoErr != nil {
			return databaseTLSFiles{}, nil, adoErr
		}
		return files, &url.URL{Scheme: "sqlserver"}, nil
	}
	if u.Scheme == "" && (strings.Contains(strings.ToLower(raw), "host=") || strings.Contains(strings.ToLower(raw), "dbname=")) {
		files := parseLibPQTLSFiles(raw)
		if (files.cert == "") != (files.key == "") {
			return databaseTLSFiles{}, nil, errors.New("db: server.database.ssl_cert and server.database.ssl_key must be set together")
		}
		return files, &url.URL{Scheme: "postgres"}, nil
	}
	query := u.Query()
	files := databaseTLSFiles{}
	for _, key := range []string{"sslca", "sslrootcert"} {
		if values, ok := query[key]; ok {
			if len(values) != 1 || values[0] == "" || files.ca != "" {
				return databaseTLSFiles{}, nil, errors.New("db: invalid database TLS CA option")
			}
			files.ca = values[0]
		}
	}
	if values, ok := query["sslcert"]; ok {
		if len(values) != 1 || values[0] == "" {
			return databaseTLSFiles{}, nil, errors.New("db: invalid database TLS client certificate option")
		}
		files.cert = values[0]
	}
	if values, ok := query["sslkey"]; ok {
		if len(values) != 1 || values[0] == "" {
			return databaseTLSFiles{}, nil, errors.New("db: invalid database TLS client key option")
		}
		files.key = values[0]
	}
	for _, key := range []string{"encrypt", "tls", "sslmode"} {
		if values, ok := query[key]; ok {
			if len(values) != 1 {
				return databaseTLSFiles{}, nil, errors.New("db: invalid database TLS mode")
			}
			files.mode = strings.ToLower(strings.TrimSpace(values[0]))
		}
	}
	if (files.cert == "") != (files.key == "") {
		return databaseTLSFiles{}, nil, errors.New("db: server.database.ssl_cert and server.database.ssl_key must be set together")
	}
	return files, u, nil
}

func parseLibPQTLSFiles(raw string) databaseTLSFiles {
	files := databaseTLSFiles{}
	for key, target := range map[string]*string{
		"sslrootcert": &files.ca,
		"sslcert":     &files.cert,
		"sslkey":      &files.key,
		"sslmode":     &files.mode,
	} {
		pattern := regexp.MustCompile(`(?i)(?:^|\s)` + key + `\s*=\s*('[^']*'|"[^"]*"|[^\s]+)`)
		match := pattern.FindStringSubmatch(raw)
		if len(match) == 2 {
			value := strings.Trim(match[1], `"'`)
			*target = strings.ToLower(value)
			if key != "sslmode" {
				*target = value
			}
		}
	}
	return files
}

func splitSQLServerADO(raw string) []string {
	parts := make([]string, 0, strings.Count(raw, ";")+1)
	start, depth := 0, 0
	for index := 0; index < len(raw); index++ {
		switch raw[index] {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				if index+1 < len(raw) && raw[index+1] == '}' {
					index++
					continue
				}
				depth--
			}
		case ';':
			if depth == 0 {
				parts = append(parts, raw[start:index])
				start = index + 1
			}
		}
	}
	return append(parts, raw[start:])
}

func parseSQLServerADO(raw string) (databaseTLSFiles, string, error) {
	files := databaseTLSFiles{}
	clean := make([]string, 0)
	for _, part := range splitSQLServerADO(raw) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			clean = append(clean, part)
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
			value = strings.ReplaceAll(value[1:len(value)-1], "}}", "}")
		}
		switch key {
		case "shortnersslca":
			files.ca = value
		case "shortnersslcert":
			files.cert = value
		case "shortnersslkey":
			files.key = value
		case "shortnersslmode":
			files.mode = strings.ToLower(value)
		case "encrypt":
			if files.mode == "" {
				files.mode = strings.ToLower(value)
				if files.mode == "false" {
					files.mode = "disable"
				}
			}
			clean = append(clean, part)
		default:
			clean = append(clean, part)
		}
	}
	if (files.cert == "") != (files.key == "") {
		return databaseTLSFiles{}, "", errors.New("db: server.database.ssl_cert and server.database.ssl_key must be set together")
	}
	return files, strings.Join(clean, ";"), nil
}

func validateDatabaseTLSOptions(raw string) error {
	files, u, err := parseDatabaseTLSFiles(raw)
	if err != nil {
		return err
	}
	mode := files.mode
	disabled := mode == "disable" || mode == "false" || mode == "off"
	if disabled && files.ca != "" {
		return errors.New("db: server.database.sslmode and server.database.ssl_ca cannot disable TLS together")
	}
	if disabled && files.cert != "" {
		return errors.New("db: server.database.sslmode and server.database.ssl_cert/server.database.ssl_key cannot disable TLS together")
	}
	if u.Scheme == "libsql" || u.Scheme == "https" {
		if disabled {
			return errors.New("db: libSQL URLs require TLS")
		}
	}
	return nil
}

func sqlServerTLSDriver(raw string) (driver.Driver, string, bool, error) {
	var files databaseTLSFiles
	var config msdsn.Config
	var cleanDSN string
	parsedURL, parseErr := url.Parse(strings.TrimSpace(raw))
	if parseErr != nil {
		return nil, "", false, errors.New("db: invalid database connection string")
	}
	if parsedURL.Scheme == "" && strings.Contains(strings.ToLower(raw), "server=") {
		var err error
		files, cleanDSN, err = parseSQLServerADO(raw)
		if err != nil {
			return nil, "", false, err
		}
		config, err = msdsn.Parse(cleanDSN)
		if err != nil {
			return nil, "", false, errors.New("db: invalid database connection string")
		}
	} else {
		var err error
		files, parsedURL, err = parseDatabaseTLSFiles(raw)
		if err != nil {
			return nil, "", false, err
		}
		if files.ca == "" && files.cert == "" && files.mode == "" {
			return nil, raw, false, nil
		}
		query := parsedURL.Query()
		query.Del("sslca")
		query.Del("sslrootcert")
		query.Del("sslcert")
		query.Del("sslkey")
		query.Del("sslmode")
		parsedURL.RawQuery = query.Encode()
		cleanDSN = parsedURL.String()
		config, err = msdsn.Parse(cleanDSN)
		if err != nil {
			return nil, "", false, errors.New("db: invalid database connection string")
		}
	}
	if files.ca == "" && files.cert == "" && files.mode == "" {
		return nil, raw, false, nil
	}
	tlsConfig := config.TLSConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsConfig = tlsConfig.Clone()
		if tlsConfig.MinVersion < tls.VersionTLS12 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	customTLS, tlsErr := makeDatabaseTLSConfig(files, config.Host)
	if tlsErr != nil {
		return nil, "", false, tlsErr
	}
	if files.ca != "" || files.cert != "" || files.mode != "" {
		tlsConfig = customTLS
	}
	config.TLSConfig = tlsConfig
	return connectorDriver{connector: mssql.NewConnectorConfig(config)}, cleanDSN, true, nil
}

func mysqlDSN(raw string) (string, error) {
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "mysql://") && !strings.HasPrefix(lower, "mariadb://") {
		if _, err := mysql.ParseDSN(raw); err != nil {
			return "", errors.New("db: invalid database connection string")
		}
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return "", errors.New("db: invalid database connection string")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.Addr = u.Host
	cfg.DBName = strings.TrimPrefix(u.Path, "/")
	cfg.ParseTime = true
	cfg.AllowNativePasswords = true
	if u.User != nil {
		cfg.User = u.User.Username()
		cfg.Passwd, _ = u.User.Password()
	}
	query := u.Query()
	for key, values := range query {
		if len(values) != 1 {
			return "", errors.New("db: invalid database connection options")
		}
		if key == "charset" || key == "loc" || key == "timeout" || key == "readTimeout" || key == "writeTimeout" {
			cfg.Params[key] = values[0]
			continue
		}
		if key == "tls" || key == "sslmode" || key == "ssl" || key == "sslca" || key == "sslcert" || key == "sslkey" {
			continue
		}
		return "", errors.New("db: unsupported database connection option")
	}
	var tlsMode, tlsModeSemantics string
	if values, ok := query["tls"]; ok {
		if len(values) != 1 {
			return "", errors.New("db: invalid database connection options")
		}
		tlsMode = normalizeMySQLTLSMode(values[0])
		tlsModeSemantics = normalizeMySQLTLSModeSemantics(values[0])
	} else if values, ok := query["ssl"]; ok {
		if len(values) != 1 {
			return "", errors.New("db: invalid database connection options")
		}
		tlsMode = normalizeMySQLSSLMode(values[0])
		tlsModeSemantics = normalizeMySQLSSLModeSemantics(values[0])
	} else if values, ok := query["sslmode"]; ok {
		if len(values) != 1 {
			return "", errors.New("db: invalid database connection options")
		}
		tlsMode = normalizeMySQLTLSMode(values[0])
		tlsModeSemantics = normalizeMySQLTLSModeSemantics(values[0])
	}
	if (query.Has("tls") || query.Has("ssl") || query.Has("sslmode")) && tlsMode == "" {
		return "", errors.New("db: invalid database TLS mode")
	}
	if tlsMode != "" {
		cfg.TLSConfig = tlsMode
	}
	ca, cert, key := query.Get("sslca"), query.Get("sslcert"), query.Get("sslkey")
	if (cert == "") != (key == "") {
		return "", errors.New("db: server.database.ssl_cert and server.database.ssl_key must be set together")
	}
	if ca != "" || cert != "" {
		if tlsMode == "false" {
			return "", errors.New("db: server.database.sslmode and server.database.ssl_ca/client certificate cannot disable TLS")
		}
		if tlsMode == "" {
			if cert != "" {
				tlsMode = "skip-verify"
				tlsModeSemantics = "require"
			} else {
				tlsMode = "true"
				tlsModeSemantics = "verify-full"
			}
		}
		if tlsModeSemantics == "" {
			tlsModeSemantics = tlsMode
		}
		options := databaseTLSFiles{ca: ca, cert: cert, key: key, mode: tlsModeSemantics}
		tlsConfig, tlsErr := makeDatabaseTLSConfig(options, cfg.Addr)
		if tlsErr != nil {
			return "", tlsErr
		}
		nameHash := sha256.Sum256([]byte(ca + "\x00" + cert + "\x00" + key + "\x00" + tlsModeSemantics))
		name := fmt.Sprintf("shortner-%x", nameHash[:8])
		if registerErr := mysql.RegisterTLSConfig(name, tlsConfig); registerErr != nil && !strings.Contains(registerErr.Error(), "already exists") {
			return "", errors.New("db: cannot configure database TLS")
		}
		cfg.TLSConfig = name
	}
	return cfg.FormatDSN(), nil
}

func makeDatabaseTLSConfig(files databaseTLSFiles, address string) (*tls.Config, error) {
	mode := strings.ToLower(strings.TrimSpace(files.mode))
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if mode == "require" || mode == "prefer" || mode == "skip-verify" || mode == "true" {
		// PART 5 defines require as encrypted transport without server-certificate verification.
		tlsConfig.InsecureSkipVerify = true
	}
	if files.ca != "" {
		pem, err := os.ReadFile(files.ca)
		if err != nil {
			return nil, errors.New("db: cannot read database TLS CA file")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("db: invalid database TLS CA file")
		}
		tlsConfig.RootCAs = pool
	}
	if mode == "verify-full" {
		tlsConfig.InsecureSkipVerify = false
	}
	if mode == "verify-ca" {
		// verify-ca checks the trusted chain while allowing a different host name.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("db: database TLS peer sent no certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, verifyErr := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: tlsConfig.RootCAs, Intermediates: intermediates,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return verifyErr
		}
	}
	if files.cert != "" {
		cert, err := tls.LoadX509KeyPair(files.cert, files.key)
		if err != nil {
			return nil, errors.New("db: invalid database TLS client certificate or key")
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		tlsConfig.ServerName = strings.Trim(host, "[]")
	}
	return tlsConfig, nil
}

func normalizeMySQLTLSMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false", "disable", "disabled", "off":
		return "false"
	case "preferred", "prefer", "optional":
		return "preferred"
	case "true", "require", "required", "skip-verify":
		return "skip-verify"
	case "verify-ca", "verify-full":
		return "true"
	default:
		return ""
	}
}

func normalizeMySQLTLSModeSemantics(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(value))
	case "false", "disable", "disabled", "off":
		return "disable"
	case "preferred", "prefer", "optional":
		return "prefer"
	case "true", "require", "required", "skip-verify":
		return "require"
	default:
		return ""
	}
}

func normalizeMySQLSSLMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false", "disable", "disabled", "off":
		return "false"
	case "optional", "preferred", "prefer":
		return "preferred"
	case "true", "required", "require":
		return "skip-verify"
	case "verify-ca", "verify-full":
		return "true"
	default:
		return ""
	}
}

func normalizeMySQLSSLModeSemantics(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(value))
	case "false", "disable", "disabled", "off":
		return "disable"
	case "optional", "preferred", "prefer":
		return "prefer"
	case "true", "required", "require":
		return "require"
	default:
		return ""
	}
}

func isDuplicateMySQLIndexError(query string, dialect sqlDialect, err error) bool {
	if dialect != dialectMySQL || err == nil || sqlCreateIndexPattern.FindStringSubmatch(query) == nil {
		return false
	}
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1061
}

var _ driver.Connector = dialectConnector{}
var _ driver.ConnPrepareContext = dialectConn{}
var _ driver.ExecerContext = dialectConn{}
var _ driver.QueryerContext = dialectConn{}
var _ driver.StmtExecContext = dialectStmt{}
var _ driver.StmtQueryContext = dialectStmt{}
var _ io.Closer = (*ownedDriverRows)(nil)
