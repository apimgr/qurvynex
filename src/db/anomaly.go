package db

import (
	"errors"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrDatabaseMaintenance indicates writes are gated after a structured
// database-integrity anomaly.
var ErrDatabaseMaintenance = errors.New("db: database is in maintenance mode")

type numericErrorCoder interface {
	Code() int
}

// IsDatabaseAnomaly classifies only the typed driver codes listed by AI.md.
// Error text and query parameter values are never inspected.
func IsDatabaseAnomaly(err error) bool {
	if err == nil {
		return false
	}
	var coded numericErrorCoder
	if errors.As(err, &coded) {
		switch coded.Code() & 0xff {
		case 10, 11, 26:
			return true
		}
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && len(pgErr.Code) >= 2 && (strings.HasPrefix(pgErr.Code, "XX") || strings.HasPrefix(pgErr.Code, "58")) {
		return true
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1030, 1194, 1195:
			return true
		}
	}
	var sqlServerErr interface{ SQLErrorNumber() int32 }
	if errors.As(err, &sqlServerErr) {
		switch sqlServerErr.SQLErrorNumber() {
		case 823, 824, 825:
			return true
		}
	}
	return false
}

// isColumnExistsError uses the driver's typed duplicate-column code wherever
// the driver exposes one; SQLite and libSQL expose this condition only by
// their duplicate-column message.
func isColumnExistsError(err error, dialect sqlDialect) bool {
	if err == nil {
		return false
	}
	switch dialect {
	case dialectPostgres:
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "42701"
	case dialectMySQL:
		var mysqlErr *mysql.MySQLError
		return errors.As(err, &mysqlErr) && mysqlErr.Number == 1060
	case dialectSQLServer:
		var sqlServerErr interface{ SQLErrorNumber() int32 }
		return errors.As(err, &sqlServerErr) && sqlServerErr.SQLErrorNumber() == 2705
	case dialectSQLite, dialectLibSQL, "":
		return strings.Contains(strings.ToLower(err.Error()), "duplicate column")
	default:
		return false
	}
}

func handleDialect(handle Handle) sqlDialect {
	if store, ok := handle.(*Store); ok && store != nil {
		if current := store.current(); current != nil && current.dialect != "" {
			return current.dialect
		}
	}
	return dialectSQLite
}
