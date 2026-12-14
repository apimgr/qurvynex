package db

import (
	"context"
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
)

func TestIsDatabaseAnomalyClassifiesTypedDriverCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "sqlite primary code", err: testCodedDBError(10), want: true},
		{name: "postgres internal error", err: &pgconn.PgError{Code: "XX000"}, want: true},
		{name: "postgres system error", err: &pgconn.PgError{Code: "58030"}, want: true},
		{name: "postgres constraint", err: &pgconn.PgError{Code: "23505"}},
		{name: "mysql storage engine", err: &mysql.MySQLError{Number: 1030}, want: true},
		{name: "mysql crashed table 1194", err: &mysql.MySQLError{Number: 1194}, want: true},
		{name: "mariadb crashed table 1195", err: &mysql.MySQLError{Number: 1195}, want: true},
		{name: "mssql io 823", err: mssql.Error{Number: 823}, want: true},
		{name: "mssql io 824", err: mssql.Error{Number: 824}, want: true},
		{name: "mssql io 825", err: mssql.Error{Number: 825}, want: true},
		{name: "unlisted mssql error", err: mssql.Error{Number: 2627}},
		{name: "text is not a driver code", err: errors.New("MySQL error 1030")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDatabaseAnomaly(test.err); got != test.want {
				t.Errorf("IsDatabaseAnomaly() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestIsColumnExistsErrorUsesDriverCodes(t *testing.T) {
	tests := []struct {
		name    string
		dialect sqlDialect
		err     error
		want    bool
	}{
		{name: "sqlite duplicate message", dialect: dialectSQLite, err: errors.New("duplicate column name: value"), want: true},
		{name: "libsql duplicate message", dialect: dialectLibSQL, err: errors.New("duplicate column name: value"), want: true},
		{name: "postgres duplicate code", dialect: dialectPostgres, err: &pgconn.PgError{Code: "42701"}, want: true},
		{name: "postgres unrelated code", dialect: dialectPostgres, err: &pgconn.PgError{Code: "23505"}},
		{name: "mysql duplicate code", dialect: dialectMySQL, err: &mysql.MySQLError{Number: 1060}, want: true},
		{name: "mysql unrelated code", dialect: dialectMySQL, err: &mysql.MySQLError{Number: 1061}},
		{name: "mssql duplicate code", dialect: dialectSQLServer, err: mssql.Error{Number: 2705}, want: true},
		{name: "mssql unrelated code", dialect: dialectSQLServer, err: mssql.Error{Number: 2714}},
		{name: "mysql message is ignored", dialect: dialectMySQL, err: errors.New("duplicate column name")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isColumnExistsError(test.err, test.dialect); got != test.want {
				t.Errorf("isColumnExistsError() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestScheduledIntegrityCheckPlans(t *testing.T) {
	if len(mysqlIntegrityCheckStatements()) != len(expectedSchema()) {
		t.Fatal("MySQL integrity plan must check every required schema table")
	}
	for _, statement := range mysqlIntegrityCheckStatements() {
		if len(statement) < len("CHECK TABLE `srv_`") || statement[:len("CHECK TABLE ")] != "CHECK TABLE " {
			t.Errorf("MySQL integrity statement = %q, want CHECK TABLE", statement)
		}
	}
	if sqlServerIntegrityCheck != "DBCC CHECKDB WITH NO_INFOMSGS, TABLERESULTS" {
		t.Fatalf("SQL Server integrity statement = %q", sqlServerIntegrityCheck)
	}
	if mysqlCheckTableHealthy("status", "OK") != true || mysqlCheckTableHealthy("error", "Corrupt") {
		t.Fatal("MySQL CHECK TABLE result classification is incorrect")
	}
	if err := (&Store{dialect: dialectPostgres}).CheckIntegrity(context.Background()); err != nil {
		t.Fatalf("PostgreSQL has no scheduled integrity check, got %v", err)
	}
}
