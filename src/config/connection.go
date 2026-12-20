package config

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

var environmentReference = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

// ApplyConnectionEnvironment expands environment references after config
// merging, then applies the connection-string environment overrides and
// derives the database/cache drivers from their URL schemes.
func ApplyConnectionEnvironment(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	expandConfigEnvironment(reflect.ValueOf(cfg))
	warnings := []string{}
	if cfg.firstRun {
		warnings = append(warnings, seedDatabaseFields(cfg)...)
		warnings = append(warnings, seedCacheFields(cfg)...)
	} else {
		warnings = append(warnings, changedInitOnlyConnectionVariables(cfg)...)
	}
	if value, ok := os.LookupEnv("DATABASE_URL"); cfg.firstRun && ok && strings.TrimSpace(value) != "" {
		if cfg.databaseURLConfigured {
			if value != cfg.Server.Database.URL {
				warnings = append(warnings, "DATABASE_URL differs from the saved database connection and was ignored")
			}
		} else {
			cfg.Server.Database.URL = value
			cfg.databaseURLEnv = true
			cfg.databaseURLSeeded = true
		}
	} else if value, ok := os.LookupEnv("DATABASE_URL"); !cfg.firstRun && ok && strings.TrimSpace(value) != "" && value != cfg.Server.Database.URL {
		warnings = append(warnings, "DATABASE_URL differs from the saved database connection and was ignored")
	}
	if value, ok := os.LookupEnv("CACHE_URL"); cfg.firstRun && ok && strings.TrimSpace(value) != "" {
		if cfg.cacheURLConfigured {
			if value != cfg.Server.Cache.URL {
				warnings = append(warnings, "CACHE_URL differs from the saved cache connection and was ignored")
			}
		} else {
			cfg.Server.Cache.URL = value
			cfg.cacheURLEnv = true
			cfg.cacheURLSeeded = true
		}
	} else if value, ok := os.LookupEnv("CACHE_URL"); !cfg.firstRun && ok && strings.TrimSpace(value) != "" && value != cfg.Server.Cache.URL {
		warnings = append(warnings, "CACHE_URL differs from the saved cache connection and was ignored")
	}
	databaseScheme := connectionScheme(cfg.Server.Database.URL)
	if databaseScheme != "" {
		derived := ""
		switch strings.ToLower(databaseScheme) {
		case "libsql", "https", "http":
			derived = "libsql"
		case "file", "sqlite", "sqlite2", "sqlite3":
			derived = "sqlite"
		case "postgres", "postgresql":
			derived = "postgres"
		case "mysql":
			derived = "mysql"
		case "mariadb":
			derived = "mysql"
		case "mssql", "sqlserver":
			derived = "mssql"
		}
		if derived != "" {
			if explicit := strings.TrimSpace(os.Getenv("DATABASE_DRIVER")); cfg.firstRun && os.Getenv("DATABASE_URL") == "" && explicit != "" && !strings.EqualFold(explicit, derived) {
				warnings = append(warnings, "DATABASE_DRIVER disagrees with DATABASE_URL scheme; the URL scheme selects the database driver")
			}
			cfg.Server.Database.Driver = derived
			if cfg.databaseURLSeeded {
				cfg.databaseDriverSeeded = true
			}
		}
	} else if explicit := strings.TrimSpace(os.Getenv("DATABASE_DRIVER")); cfg.firstRun && explicit != "" {
		cfg.Server.Database.Driver = explicit
		cfg.databaseDriverSeeded = true
	} else if explicit := strings.TrimSpace(os.Getenv("DATABASE_DRIVER")); !cfg.firstRun && explicit != "" && !strings.EqualFold(explicit, cfg.Server.Database.Driver) {
		warnings = append(warnings, "DATABASE_DRIVER differs from the saved database driver and was ignored")
	}
	if !cfg.databaseURLConfigured && strings.TrimSpace(cfg.Server.Database.Host) != "" &&
		isRemoteDatabaseDriver(cfg.Server.Database.Driver) &&
		!cfg.databaseURLSeeded && !cfg.databaseURLEnv &&
		!hasExplicitDatabaseConnectionString(cfg.Server.Database.URL) {
		cfg.Server.Database.URL = ""
	}
	cacheScheme := strings.ToLower(connectionScheme(cfg.Server.Cache.URL))
	switch cacheScheme {
	case "redis", "rediss":
		cfg.Server.Cache.Type = "redis"
		cfg.Server.Cache.TLS = cacheScheme == "rediss"
	case "valkey", "valkeys":
		cfg.Server.Cache.Type = "valkey"
		cfg.Server.Cache.TLS = cacheScheme == "valkeys"
	case "unix":
		cfg.Server.Cache.Type = "valkey"
		cfg.Server.Cache.TLS = false
	}
	if query := connectionQuery(cfg.Server.Cache.URL); strings.EqualFold(query.Get("tls"), "true") || strings.EqualFold(query.Get("sslmode"), "require") || strings.EqualFold(query.Get("sslmode"), "verify-full") || strings.EqualFold(query.Get("encrypt"), "true") {
		cfg.Server.Cache.TLS = true
	}
	if cfg.Server.Cache.TLSCA != "" || cfg.Server.Cache.TLSCert != "" || cfg.Server.Cache.TLSKey != "" {
		cfg.Server.Cache.TLS = true
	}
	if cfg.Server.Cache.TLSCA != "" {
		cfg.Server.Cache.TLSSkipVerify = false
	}
	if value, present := connectionQuery(cfg.Server.Cache.URL)["tls_skip_verify"]; present && len(value) > 0 {
		cfg.Server.Cache.TLSSkipVerify = !strings.EqualFold(value[0], "false")
	}
	if cfg.Server.Cache.TLS && !cfg.Server.Cache.tlsSkipVerifySet && cfg.Server.Cache.TLSCA == "" {
		if _, present := connectionQuery(cfg.Server.Cache.URL)["tls_skip_verify"]; !present {
			cfg.Server.Cache.TLSSkipVerify = true
		}
	}
	return warnings
}

func hasExplicitDatabaseConnectionString(raw string) bool {
	value := strings.TrimSpace(raw)
	if value == "" {
		return false
	}
	if connectionScheme(value) != "" {
		return true
	}
	lower := strings.ToLower(value)
	return strings.HasPrefix(lower, "host=") || strings.HasPrefix(lower, "server=")
}

func seedDatabaseFields(cfg *Config) []string {
	urlValue, urlSet := os.LookupEnv("DATABASE_URL")
	variables := []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "DATABASE_DRIVER"}
	var present []string
	for _, name := range variables {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			present = append(present, name)
		}
	}
	if urlSet && strings.TrimSpace(urlValue) != "" {
		if len(present) > 0 {
			return []string{"DATABASE_URL takes precedence; ignored " + strings.Join(present, ", ")}
		}
		return nil
	}
	typeValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyType := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if typeValue != "" && legacyType != "" && !strings.EqualFold(typeValue, legacyType) {
		return []string{"DB_TYPE and DATABASE_DRIVER differ; DB_TYPE takes precedence"}
	}
	if typeValue == "" {
		typeValue = legacyType
	}
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if typeValue == "" && host != "" {
		if strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host) {
			typeValue = "sqlite"
		} else {
			return []string{"DB_TYPE is required for DB_HOST"}
		}
	}
	driver := strings.ToLower(typeValue)
	switch driver {
	case "sqlite3":
		driver = "sqlite"
	case "turso":
		driver = "libsql"
	}
	switch driver {
	case "pgsql", "postgresql":
		driver = "postgres"
	case "mariadb":
		driver = "mysql"
	case "turso":
		driver = "libsql"
	}
	if driver != "" && driver != "sqlite" && driver != "libsql" && driver != "postgres" && driver != "mysql" && driver != "mssql" {
		return []string{"DB_TYPE is unsupported; use sqlite, libsql, postgres, mysql, or mssql"}
	}
	if driver != "" {
		cfg.Server.Database.Driver = driver
		cfg.databaseDriverSeeded = true
	}
	if host != "" {
		switch driver {
		case "libsql":
			if strings.Contains(host, "://") {
				cfg.Server.Database.URL = host
			} else {
				cfg.Server.Database.URL = "libsql://" + host
			}
			cfg.databaseURLSeeded = true
		case "sqlite":
			if strings.HasPrefix(strings.ToLower(host), "file:") {
				cfg.Server.Database.URL = host
			} else if filepath.IsAbs(host) {
				cfg.Server.Database.URL = "file://" + host
			} else {
				return []string{"DB_HOST must be an absolute SQLite path"}
			}
			cfg.databaseURLSeeded = true
		case "postgres", "mysql", "mssql":
			cfg.Server.Database.Host = host
		}
	}
	if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
		cfg.Server.Database.Port = value
	}
	if value := os.Getenv("DB_NAME"); value != "" {
		cfg.Server.Database.Name = value
	}
	if value := os.Getenv("DB_USER"); value != "" {
		cfg.Server.Database.Username = value
	}
	if value := os.Getenv("DB_PASSWORD"); value != "" {
		if driver == "libsql" || driver == "sqlite" {
			return []string{"DB_PASSWORD is not used by sqlite or libsql"}
		}
		cfg.Server.Database.Password = value
	}
	if value := os.Getenv("DB_TYPE"); value != "" {
		cfg.Server.Database.Driver = driver
		cfg.databaseDriverSeeded = true
	}
	if token := os.Getenv("DB_TOKEN"); token != "" && driver == "libsql" {
		cfg.Server.Database.Token = token
	}
	if strings.TrimSpace(os.Getenv("DB_TOKEN")) != "" && driver != "libsql" {
		return []string{"DB_TOKEN is only used by libsql"}
	}
	if driver == "libsql" && host == "" {
		return []string{"DB_HOST is required for DB_TYPE=libsql"}
	}
	return nil
}

// ConnectionURL constructs a driver-native URL from separate database fields.
func (database Database) ConnectionURL() string {
	if strings.TrimSpace(database.URL) != "" {
		return database.withTLSSettings(database.mysqlURLWithTLS(database.URL))
	}
	driver := database.NormalizedDriver()
	host := strings.TrimSpace(database.Host)
	if host == "" || driver == "" || driver == "sqlite" || driver == "libsql" {
		return database.URL
	}
	userinfo := ""
	if database.Username != "" {
		user := url.User(database.Username)
		if database.Password != "" {
			user = url.UserPassword(database.Username, database.Password)
		}
		userinfo = user.String() + "@"
	}
	port := strings.TrimSpace(database.Port)
	isUnixSocket := strings.HasPrefix(strings.ToLower(host), "unix://")
	if port != "" && !isUnixSocket {
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	name := strings.TrimPrefix(strings.TrimSpace(database.Name), "/")
	if isUnixSocket {
		socket := strings.TrimPrefix(host, "unix://")
		switch driver {
		case "postgres", "postgresql", "pgsql":
			fields := []string{"host=" + quoteLibPQValue(socket)}
			if port != "" {
				fields = append(fields, "port="+quoteLibPQValue(port))
			}
			if name != "" {
				fields = append(fields, "dbname="+quoteLibPQValue(name))
			}
			if database.Username != "" {
				fields = append(fields, "user="+quoteLibPQValue(database.Username))
			}
			if database.Password != "" {
				fields = append(fields, "password="+quoteLibPQValue(database.Password))
			}
			if database.SSLMode != "" {
				fields = append(fields, "sslmode="+quoteLibPQValue(database.SSLMode))
			}
			return strings.Join(fields, " ")
		case "mysql", "mariadb":
			credentials := ""
			if database.Username != "" {
				credentials = database.Username
				if database.Password != "" {
					credentials += ":" + database.Password
				}
				credentials += "@"
			}
			dsn := credentials + "unix(" + socket + ")/" + name
			if tlsMode := mysqlTLSMode(database.SSLMode); tlsMode != "" {
				dsn += "?tls=" + url.QueryEscape(tlsMode)
			}
			return dsn
		}
	}
	switch driver {
	case "postgres", "postgresql", "pgsql":
		u := url.URL{Scheme: "postgres", User: nil, Host: host, Path: "/" + name}
		if userinfo != "" {
			parsed, _ := url.Parse("postgres://" + userinfo + host)
			u.User = parsed.User
		}
		query := u.Query()
		if database.SSLMode != "" {
			query.Set("sslmode", database.SSLMode)
		}
		database.addTLSFiles(query, driver)
		database.addTLSMode(query, driver)
		u.RawQuery = query.Encode()
		return u.String()
	case "mysql", "mariadb":
		u := url.URL{Scheme: "mysql", User: nil, Host: host, Path: "/" + name}
		if userinfo != "" {
			parsed, _ := url.Parse("mysql://" + userinfo + host)
			u.User = parsed.User
		}
		if tlsMode := mysqlTLSMode(database.SSLMode); tlsMode != "" {
			query := u.Query()
			query.Set("tls", tlsMode)
			database.addTLSFiles(query, driver)
			u.RawQuery = query.Encode()
		} else {
			query := u.Query()
			database.addTLSFiles(query, driver)
			database.addTLSMode(query, driver)
			u.RawQuery = query.Encode()
		}
		return u.String()
	case "mssql", "sqlserver":
		u := url.URL{Scheme: "sqlserver", Host: host}
		if userinfo != "" {
			parsed, _ := url.Parse("sqlserver://" + userinfo + host)
			u.User = parsed.User
		}
		query := u.Query()
		query.Set("database", name)
		if database.SSLMode != "" {
			query.Set("encrypt", map[string]string{"disable": "disable", "require": "true", "verify-ca": "true", "verify-full": "true", "prefer": "true"}[database.SSLMode])
			query.Set("sslmode", database.SSLMode)
		}
		database.addTLSFiles(query, driver)
		database.addTLSMode(query, driver)
		u.RawQuery = query.Encode()
		return u.String()
	default:
		return ""
	}
}

func (database Database) withTLSSettings(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	driver := database.NormalizedDriver()
	if u.Scheme == "" {
		return database.withNativeTLSSettings(raw, driver)
	}
	if driver == "sqlite" {
		driver = normalizedConnectionDriver(u.Scheme)
	}
	query := u.Query()
	database.addTLSFiles(query, driver)
	database.resolveTLSQueryFiles(query, driver)
	database.addTLSMode(query, driver)
	if driver == "libsql" && strings.EqualFold(query.Get("tls"), "true") && strings.EqualFold(u.Scheme, "http") {
		u.Scheme = "https"
	}
	u.RawQuery = query.Encode()
	return u.String()
}

func (database Database) withNativeTLSSettings(raw, driver string) string {
	if driver == "postgres" {
		raw = database.normalizeNativePostgresTLSFiles(raw)
		mode := database.SSLMode
		if mode == "" {
			if database.SSLCert != "" || database.SSLKey != "" {
				mode = "require"
			} else if database.SSLCA != "" {
				mode = "verify-full"
			}
		}
		fields := []struct{ key, value string }{
			{"sslmode", mode},
			{"sslrootcert", database.SSLCA},
			{"sslcert", database.SSLCert},
			{"sslkey", database.SSLKey},
		}
		for _, field := range fields {
			value := field.value
			if value == "" {
				continue
			}
			if regexp.MustCompile(`(?i)(?:^|\s)` + field.key + `\s*=`).MatchString(raw) {
				continue
			}
			if strings.HasPrefix(field.key, "ssl") && field.key != "sslmode" {
				value = resolveDatabaseSSLPath(database.configDir, value)
			}
			raw += " " + field.key + "=" + quoteLibPQValue(value)
		}
		return raw
	}
	if driver == "mssql" && strings.Contains(strings.ToLower(raw), "server=") {
		mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
		if encrypt, found := sqlServerNativeOption(raw, "encrypt"); found {
			mode = strings.ToLower(encrypt)
			switch mode {
			case "false", "disabled", "off":
				mode = "disable"
			case "true", "mandatory":
				mode = "require"
			}
		}
		if mode == "" {
			if database.SSLCert != "" || database.SSLKey != "" {
				mode = "require"
			} else if database.SSLCA != "" {
				mode = "verify-full"
			}
		}
		if _, found := sqlServerNativeOption(raw, "encrypt"); !found && mode != "" {
			if mode == "disable" {
				raw += ";Encrypt=False"
			} else {
				raw += ";Encrypt=True"
			}
		}
		for key, value := range map[string]string{
			"QurvynexSSLCA":   database.SSLCA,
			"QurvynexSSLCert": database.SSLCert,
			"QurvynexSSLKey":  database.SSLKey,
			"QurvynexSSLMode": mode,
		} {
			if value == "" || strings.Contains(strings.ToLower(raw), strings.ToLower(key)+"=") {
				continue
			}
			if key != "QurvynexSSLMode" {
				value = resolveDatabaseSSLPath(database.configDir, value)
			}
			raw += ";" + key + "={" + strings.ReplaceAll(value, "}", "}}") + "}"
		}
	}
	return raw
}

func (database Database) normalizeNativePostgresTLSFiles(raw string) string {
	pattern := regexp.MustCompile(`(?i)(^|\s)(sslrootcert|sslcert|sslkey)\s*=\s*('[^']*'|"[^"]*"|[^\s]+)`)
	return pattern.ReplaceAllStringFunc(raw, func(match string) string {
		parts := pattern.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		value := strings.Trim(parts[3], `"'`)
		return parts[1] + parts[2] + "=" + quoteLibPQValue(resolveDatabaseSSLPath(database.configDir, value))
	})
}

func sqlServerNativeOption(raw, key string) (string, bool) {
	pattern := regexp.MustCompile(`(?i)(?:^|;)\s*` + regexp.QuoteMeta(key) + `\s*=\s*(\{[^}]*\}|[^;]*)`)
	match := pattern.FindStringSubmatch(raw)
	if len(match) != 2 {
		return "", false
	}
	value := strings.TrimSpace(match[1])
	if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		value = strings.ReplaceAll(value[1:len(value)-1], "}}", "}")
	}
	return value, true
}

func (database Database) resolveTLSQueryFiles(query url.Values, driver string) {
	caKey := "sslca"
	if driver == "postgres" {
		caKey = "sslrootcert"
	}
	for _, key := range []string{caKey, "sslcert", "sslkey"} {
		values, ok := query[key]
		if !ok {
			continue
		}
		for index, value := range values {
			if value != "" {
				values[index] = resolveDatabaseSSLPath(database.configDir, value)
			}
		}
		query[key] = values
	}
}

func normalizedConnectionDriver(scheme string) string {
	switch strings.ToLower(scheme) {
	case "postgresql", "postgres":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	case "libsql", "https", "http":
		return "libsql"
	default:
		return ""
	}
}

func (database Database) addTLSFiles(query url.Values, driver string) {
	caKey := "sslca"
	if driver == "postgres" {
		caKey = "sslrootcert"
	}
	for key, value := range map[string]string{caKey: database.SSLCA, "sslcert": database.SSLCert, "sslkey": database.SSLKey} {
		if value == "" || query.Has(key) {
			continue
		}
		query.Set(key, resolveDatabaseSSLPath(database.configDir, value))
	}
}

func resolveDatabaseSSLPath(configDir, value string) string {
	root, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "\x00"
	}
	if resolvedRoot, resolveErr := filepath.EvalSymlinks(root); resolveErr == nil {
		root = resolvedRoot
	}
	path := value
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path, err = filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "\x00"
	}
	if resolvedPath, resolveErr := filepath.EvalSymlinks(path); resolveErr == nil {
		path = resolvedPath
	} else if resolvedParent, parentErr := filepath.EvalSymlinks(filepath.Dir(path)); parentErr == nil {
		path = filepath.Join(resolvedParent, filepath.Base(path))
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "\x00"
	}
	return path
}

func (database Database) addTLSMode(query url.Values, driver string) {
	mode := strings.ToLower(strings.TrimSpace(database.SSLMode))
	if query.Has("sslmode") || query.Has("tls") || query.Has("encrypt") {
		return
	}
	if mode == "" {
		hasClientCert := database.SSLCert != "" || database.SSLKey != "" || query.Has("sslcert") || query.Has("sslkey")
		hasCA := database.SSLCA != "" || query.Has("sslca") || query.Has("sslrootcert")
		switch {
		case hasClientCert:
			mode = "require"
		case hasCA:
			mode = "verify-full"
		}
	}
	if mode == "" {
		return
	}
	switch driver {
	case "postgres", "postgresql", "pgsql":
		query.Set("sslmode", mode)
	case "mysql", "mariadb":
		query.Set("tls", mysqlTLSMode(mode))
	case "mssql", "sqlserver":
		query.Set("encrypt", map[string]string{"disable": "disable", "require": "true", "verify-ca": "true", "verify-full": "true", "prefer": "true"}[mode])
		query.Set("sslmode", mode)
	case "libsql", "turso":
		query.Set("tls", strconv.FormatBool(mode != "disable"))
	}
}

func (database Database) mysqlURLWithTLS(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "mysql" && scheme != "mariadb" {
		return raw
	}
	u.Scheme = "mysql"
	query := u.Query()
	if _, hasTLS := query["tls"]; hasTLS {
		return u.String()
	}
	if values, hasSSL := query["ssl"]; hasSSL && len(values) > 0 {
		query.Set("tls", mysqlSSLQueryMode(values[len(values)-1]))
		query.Del("ssl")
	} else if values, hasSSLMode := query["sslmode"]; hasSSLMode && len(values) > 0 {
		query.Set("tls", mysqlTLSMode(values[len(values)-1]))
		query.Del("sslmode")
	} else if database.SSLMode != "" {
		query.Set("tls", mysqlTLSMode(database.SSLMode))
	}
	u.RawQuery = query.Encode()
	return u.String()
}

func mysqlTLSMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "disable":
		return "false"
	case "prefer":
		return "preferred"
	case "require":
		return "skip-verify"
	case "verify-ca", "verify-full":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return ""
	}
}

func mysqlSSLQueryMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "false", "disabled":
		return "false"
	case "optional", "preferred":
		return "preferred"
	case "true", "required":
		return "skip-verify"
	default:
		return mode
	}
}

func quoteLibPQValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `'`, `\'`)
	return `'` + value + `'`
}

// NormalizedDriver returns the canonical database engine name used by the
// database layer and health responses.
func (database Database) NormalizedDriver() string {
	switch strings.ToLower(strings.TrimSpace(database.Driver)) {
	case "sqlite2", "sqlite3":
		return "sqlite"
	case "turso":
		return "libsql"
	case "pgsql", "postgresql", "pgx":
		return "postgres"
	case "mariadb":
		return "mysql"
	case "sqlserver":
		return "mssql"
	default:
		if strings.TrimSpace(database.Driver) == "" {
			return "sqlite"
		}
		return strings.ToLower(strings.TrimSpace(database.Driver))
	}
}

// IsRemote reports whether the configured database is one of the supported
// remote engines.
func (database Database) IsRemote() bool { return isRemoteDatabaseDriver(database.Driver) }

func isRemoteDatabaseDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "libsql", "turso", "postgres", "postgresql", "pgsql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func seedCacheFields(cfg *Config) []string {
	if value, ok := os.LookupEnv("CACHE_URL"); ok && strings.TrimSpace(value) != "" {
		var ignored []string
		for _, name := range []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
			if strings.TrimSpace(os.Getenv(name)) != "" {
				ignored = append(ignored, name)
			}
		}
		if len(ignored) > 0 {
			return []string{"CACHE_URL takes precedence; ignored " + strings.Join(ignored, ", ")}
		}
		return nil
	}
	fields := []struct{ name, value string }{
		{"CACHE_TYPE", os.Getenv("CACHE_TYPE")}, {"CACHE_HOST", os.Getenv("CACHE_HOST")},
		{"CACHE_PORT", os.Getenv("CACHE_PORT")}, {"CACHE_DB", os.Getenv("CACHE_DB")},
		{"CACHE_USER", os.Getenv("CACHE_USER")}, {"CACHE_PASSWORD", os.Getenv("CACHE_PASSWORD")},
	}
	var present []string
	for _, field := range fields {
		if strings.TrimSpace(field.value) != "" {
			present = append(present, field.name)
		}
	}
	if len(present) == 0 {
		return nil
	}
	cfg.cacheFieldsSeeded = true
	cfg.Server.Cache.Type = strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	if cfg.Server.Cache.Type == "" && strings.TrimSpace(os.Getenv("CACHE_HOST")) != "" {
		cfg.Server.Cache.Type = "valkey"
	}
	if cfg.Server.Cache.Type == "" {
		cfg.Server.Cache.Type = "memory"
	}
	if cfg.Server.Cache.Type != "valkey" && cfg.Server.Cache.Type != "redis" && cfg.Server.Cache.Type != "memory" && cfg.Server.Cache.Type != "none" {
		return []string{"CACHE_TYPE is unsupported"}
	}
	cfg.Server.Cache.Host = strings.TrimSpace(os.Getenv("CACHE_HOST"))
	cfg.Server.Cache.Username = os.Getenv("CACHE_USER")
	cfg.Server.Cache.Password = os.Getenv("CACHE_PASSWORD")
	if value := strings.TrimSpace(os.Getenv("CACHE_PORT")); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return []string{"CACHE_PORT is invalid"}
		}
		cfg.Server.Cache.Port = port
	} else if cfg.Server.Cache.Port == 0 {
		cfg.Server.Cache.Port = 6379
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_DB")); value != "" {
		database, err := strconv.Atoi(value)
		if err != nil || database < 0 {
			return []string{"CACHE_DB is invalid"}
		}
		cfg.Server.Cache.DB = database
	}
	if strings.HasPrefix(cfg.Server.Cache.Host, "unix://") {
		cfg.Server.Cache.URL = cfg.Server.Cache.Host
		cfg.Server.Cache.Host = ""
	}
	return nil
}

// HasSeededConnection reports whether an init-only connection variable
// supplied a first-run value that must be written to the config files.
func HasSeededConnection(cfg *Config) bool {
	return cfg != nil && (cfg.databaseURLSeeded || cfg.databaseDriverSeeded || cfg.cacheURLSeeded || cfg.cacheFieldsSeeded)
}

func changedInitOnlyConnectionVariables(cfg *Config) []string {
	var warnings []string
	checks := []struct{ name, current string }{
		{"DB_TYPE", cfg.Server.Database.Driver}, {"DATABASE_DRIVER", cfg.Server.Database.Driver},
		{"DB_HOST", cfg.Server.Database.Host},
		{"DB_PORT", cfg.Server.Database.Port}, {"DB_NAME", cfg.Server.Database.Name},
		{"DB_USER", cfg.Server.Database.Username}, {"DB_PASSWORD", cfg.Server.Database.Password},
		{"DB_TOKEN", cfg.Server.Database.Token},
		{"CACHE_TYPE", cfg.Server.Cache.Type}, {"CACHE_HOST", cfg.Server.Cache.Host},
		{"CACHE_PORT", strconv.Itoa(cfg.Server.Cache.Port)}, {"CACHE_DB", strconv.Itoa(cfg.Server.Cache.DB)},
		{"CACHE_USER", cfg.Server.Cache.Username}, {"CACHE_PASSWORD", cfg.Server.Cache.Password},
	}
	for _, check := range checks {
		if value, ok := os.LookupEnv(check.name); ok && strings.TrimSpace(value) != "" && value != check.current {
			warnings = append(warnings, check.name+" differs from the saved connection and was ignored")
		}
	}
	return warnings
}

// ValidateConnectionSettings reports non-secret connection URL errors without
// replacing a rejected URL with a fallback database or cache driver.
func ValidateConnectionSettings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	warnings := []string{}
	databaseURL := strings.TrimSpace(cfg.Server.Database.URL)
	if databaseURL == "" && isRemoteDatabaseDriver(cfg.Server.Database.Driver) && strings.TrimSpace(cfg.Server.Database.Host) != "" {
		// Separate remote fields are a complete supported connection form.
	} else if looksLikeUnsupportedConnectionString(databaseURL) {
		warnings = append(warnings, "invalid server.database.url; use the URL form")
	} else if scheme := strings.ToLower(connectionScheme(databaseURL)); scheme != "" {
		switch scheme {
		case "libsql", "https", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		case "http":
			u, _ := url.Parse(databaseURL)
			if u == nil || !privateConnectionHost(u.Hostname()) {
				warnings = append(warnings, "invalid server.database.url; use HTTPS for non-private hosts")
			}
		case "file", "sqlite", "sqlite2", "sqlite3":
		default:
			warnings = append(warnings, "invalid server.database.url; use the URL form")
		}
	} else if driver := strings.ToLower(strings.TrimSpace(cfg.Server.Database.Driver)); driver != "" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" {
		warnings = append(warnings, "invalid server.database.url; use the URL form")
	}
	cacheURL := strings.TrimSpace(cfg.Server.Cache.URL)
	if looksLikeUnsupportedConnectionString(cacheURL) {
		warnings = append(warnings, "invalid server.cache.url; use the URL form")
	} else if scheme := strings.ToLower(connectionScheme(cacheURL)); scheme != "" {
		switch scheme {
		case "redis", "rediss", "valkey", "valkeys":
		case "unix":
			if !ValidUnixCacheURL(cacheURL) {
				warnings = append(warnings, "invalid server.cache.url; use an absolute Unix socket path without TLS")
			}
		default:
			warnings = append(warnings, "invalid server.cache.url; use the URL form")
		}
	}
	return warnings
}

// ValidUnixCacheURL validates the cache driver's local socket URL form.
func ValidUnixCacheURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "unix") || u.Host != "" || !filepath.IsAbs(u.Path) || u.Fragment != "" || filepath.Clean(u.Path) != u.Path {
		return false
	}
	if u.User != nil {
		username := u.User.Username()
		_, hasPassword := u.User.Password()
		if username != "" || !hasPassword {
			return false
		}
	}
	query := u.Query()
	for key, values := range query {
		if strings.EqualFold(key, "db") {
			if len(values) != 1 {
				return false
			}
			db, err := strconv.Atoi(values[0])
			if err != nil || db < 0 {
				return false
			}
			continue
		}
		if !strings.EqualFold(key, "password") && !strings.EqualFold(key, "pwd") && !strings.EqualFold(key, "token") && !strings.EqualFold(key, "authtoken") {
			return false
		}
		if len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

// DatabaseConnectionURLValid reports whether the database URL selects a
// supported scheme and obeys the private-host rule for plain HTTP.
func DatabaseConnectionURLValid(cfg *Config) bool {
	for _, warning := range ValidateConnectionSettings(cfg) {
		if strings.HasPrefix(warning, "invalid server.database.url") {
			return false
		}
	}
	return true
}

func looksLikeUnsupportedConnectionString(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(lower, "jdbc:") || strings.HasPrefix(lower, "server=") || strings.HasPrefix(lower, "host=") || strings.Contains(lower, ";password=")
}

func expandConfigEnvironment(value reflect.Value) {
	if !value.IsValid() {
		return
	}
	if value.Kind() == reflect.Pointer {
		if !value.IsNil() {
			expandConfigEnvironment(value.Elem())
		}
		return
	}
	switch value.Kind() {
	case reflect.Struct:
		for index := 0; index < value.NumField(); index++ {
			if value.Field(index).CanSet() {
				expandConfigEnvironment(value.Field(index))
			}
		}
	case reflect.String:
		value.SetString(environmentReference.ReplaceAllStringFunc(value.String(), func(match string) string {
			parts := environmentReference.FindStringSubmatch(match)
			if actual, ok := os.LookupEnv(parts[1]); ok {
				return actual
			}
			return parts[2]
		}))
	case reflect.Slice:
		for index := 0; index < value.Len(); index++ {
			expandConfigEnvironment(value.Index(index))
		}
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String || value.Type().Elem().Kind() != reflect.String {
			return
		}
		for _, key := range value.MapKeys() {
			copy := reflect.New(value.Type().Elem()).Elem()
			copy.SetString(expandEnvironmentString(value.MapIndex(key).String()))
			value.SetMapIndex(key, copy)
		}
	}
}

func expandEnvironmentString(value string) string {
	return environmentReference.ReplaceAllStringFunc(value, func(match string) string {
		parts := environmentReference.FindStringSubmatch(match)
		if actual, ok := os.LookupEnv(parts[1]); ok {
			return actual
		}
		return parts[2]
	})
}

func connectionScheme(raw string) string {
	if isWindowsConnectionPath(raw) {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Scheme
}

func isWindowsConnectionPath(raw string) bool {
	value := strings.TrimSpace(raw)
	return len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

func connectionQuery(raw string) url.Values {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return url.Values{}
	}
	return u.Query()
}

func connectionHasCredentials(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			return true
		}
	}
	query := u.Query()
	for key, values := range query {
		if values == nil || values[0] == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken":
			return true
		}
	}
	return false
}

func privateConnectionHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	addresses, err := net.LookupIP(host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IsLoopback() && !address.IsPrivate() {
			return false
		}
	}
	return true
}
