package http

import (
	"crypto/tls"
	"database/sql/driver"

	"github.com/tursodatabase/libsql-client-go/libsql/internal/http/hranaV2"
)

func Connect(url, jwt, host string, schemaDb bool, remoteEncryptionKey string, requestHeaders map[string]string, tlsConfig *tls.Config) driver.Conn {
	return hranaV2.Connect(url, jwt, host, schemaDb, remoteEncryptionKey, requestHeaders, tlsConfig)
}
