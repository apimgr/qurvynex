package cache

import (
	"strings"
	"testing"
	"time"
)

func TestRedisOptionsURLParsing(t *testing.T) {
	for _, test := range []struct {
		name     string
		url      string
		username string
		password string
		tls      bool
	}{
		{name: "valkey password only", url: "valkey://secret@cache.example.test:6379/2", password: "secret"},
		{name: "redis ACL credentials", url: "rediss://user:secret@cache.example.test:6379/1", username: "user", password: "secret", tls: true},
		{name: "TLS query option", url: "valkey://cache.example.test:6379/0?tls=true", tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts, err := redisOptions(RedisOptions{URL: test.url, PoolSize: 4, MinIdle: 2, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if opts.Username != test.username || opts.Password != test.password {
				t.Errorf("credentials = (%q, %q), want (%q, %q)", opts.Username, opts.Password, test.username, test.password)
			}
			if (opts.TLSConfig != nil) != test.tls {
				t.Errorf("TLS enabled = %t, want %t", opts.TLSConfig != nil, test.tls)
			}
			if opts.PoolSize != 4 || opts.MinIdleConns != 2 || opts.DialTimeout != 3*time.Second {
				t.Errorf("pool/time options not applied: %+v", opts)
			}
		})
	}
}

func TestRedisUnixSocketURLParsing(t *testing.T) {
	for _, test := range []struct {
		name     string
		url      string
		db       int
		password string
	}{
		{name: "database query", url: "unix:///run/valkey/valkey.sock?db=2", db: 2},
		{name: "URL user password", url: "unix://:secret@/run/valkey/valkey.sock", password: "secret"},
		{name: "password query overrides settings", url: "unix:///run/valkey/valkey.sock?password=url-secret", password: "url-secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts, err := redisOptions(RedisOptions{URL: test.url, DB: 1, Password: "configured-secret"})
			if err != nil {
				t.Fatal(err)
			}
			if opts.Network != "unix" || opts.Addr != "/run/valkey/valkey.sock" {
				t.Errorf("socket = (%q, %q), want (unix, /run/valkey/valkey.sock)", opts.Network, opts.Addr)
			}
			if opts.DB != test.db || opts.Password != test.password {
				t.Errorf("database/password = (%d, %q), want (%d, %q)", opts.DB, opts.Password, test.db, test.password)
			}
		})
	}
}

func TestRedisUnixSocketURLRejectsInvalidSettings(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  RedisOptions
	}{
		{name: "relative socket path", cfg: RedisOptions{URL: "unix://run/valkey.sock"}},
		{name: "unsupported query", cfg: RedisOptions{URL: "unix:///run/valkey.sock?tls=true"}},
		{name: "TLS setting", cfg: RedisOptions{URL: "unix:///run/valkey.sock", TLS: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := redisOptions(test.cfg); err == nil {
				t.Fatal("redisOptions() succeeded, want invalid Unix socket settings error")
			}
		})
	}
}

func TestRedisURLTakesPrecedenceOverIndividualConnectionSettings(t *testing.T) {
	opts, err := redisOptions(RedisOptions{
		URL:      "rediss://url-user:url-password@redis.example.test:6381/3",
		Host:     "ignored.example.test",
		Port:     6379,
		Username: "ignored-user",
		Password: "ignored-password",
		DB:       9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Addr != "redis.example.test:6381" || opts.Username != "url-user" || opts.Password != "url-password" || opts.DB != 3 {
		t.Fatalf("URL options = %+v, want URL host/credentials/database to take precedence", opts)
	}
}

func TestWeightedRateLimitScriptsUseSlidingWindowsAndCountDeniedAttempts(t *testing.T) {
	for name, script := range map[string]string{"api": weightedRateLimitLua} {
		if !strings.Contains(script, "math.floor(now / window) * window") || !strings.Contains(script, "previous * (1 - elapsed / window) + current") {
			t.Errorf("%s script is missing the weighted current/previous window calculation", name)
		}
		setIndex := strings.Index(script, "redis.call('SET'")
		limitIndex := strings.Index(script, "weighted <= limit")
		if setIndex < 0 || limitIndex < 0 || setIndex > limitIndex {
			t.Errorf("%s script must increment the counter before deciding whether to reject", name)
		}
	}
	for _, want := range []string{"capacity", "math.floor((now - last) * rate", "tokens >= 1000000", "'tokens', tokens, 'last', last"} {
		if !strings.Contains(reportTokenBucketLua, want) {
			t.Errorf("report token bucket script is missing %q", want)
		}
	}
	incrementIndex := strings.Index(specialRateLimitLua, "current = current + 1")
	limitIndex := strings.Index(specialRateLimitLua, "weighted < limit")
	if incrementIndex < 0 || limitIndex < 0 || incrementIndex > limitIndex {
		t.Error("special script is missing failed-auth lockout semantics")
	}
}

func TestRedisStatsPatternScopesLiteralPrefix(t *testing.T) {
	if got, want := redisStatsPattern("qurvynex:tenant[1]*"), `qurvynex:tenant\[1\]\**`; got != want {
		t.Fatalf("redisStatsPattern() = %q, want %q", got, want)
	}
}
