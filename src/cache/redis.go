package cache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/redis/go-redis/v9"
)

// RedisOptions configures the Valkey/Redis cache driver.
type RedisOptions struct {
	URL           string
	Host          string
	Port          int
	Username      string
	Password      string
	DB            int
	TLS           bool
	TLSSkipVerify bool
	TLSCA         string
	TLSCert       string
	TLSKey        string
	PoolSize      int
	MinIdle       int
	Timeout       time.Duration
	Prefix        string
	ConfigDir     string
}

// Redis is a Valkey/Redis-backed implementation of Cache.
type Redis struct {
	client   *redis.Client
	prefix   string
	observer CacheLookupObserver
}

// CacheLookupObserver receives cache lookup outcomes without coupling this
// package to the metrics package.
type CacheLookupObserver interface {
	RecordCacheLookup(name string, hit bool)
}

// SetLookupObserver attaches a cache metrics observer.
func (r *Redis) SetLookupObserver(observer CacheLookupObserver) {
	if r != nil {
		r.observer = observer
	}
}

// AllowRate atomically increments a per-class and global weighted-window pair.
// Keys are HMAC digests and contain no raw identity data.
func (r *Redis) AllowRate(classKey, globalKey string, classLimit, globalLimit int, classWindow, globalWindow time.Duration, now time.Time) (allowed bool, retryAfter int, decided bool, classState, globalState RateLimitState) {
	if r == nil || r.client == nil || classLimit <= 0 || globalLimit <= 0 {
		return false, 0, false, RateLimitState{}, RateLimitState{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	classKey = r.prefix + "rate:" + classKey
	globalKey = r.prefix + "rate:" + globalKey
	result, err := weightedRateLimitScript.Run(ctx, r.client, []string{classKey, globalKey}, now.UnixMilli(), classLimit, classWindow.Milliseconds(), globalLimit, globalWindow.Milliseconds()).Slice()
	if err != nil || len(result) != 9 {
		return false, 0, false, RateLimitState{}, RateLimitState{}
	}
	allow, _ := redisInt64(result[0])
	retryMillis, _ := redisInt64(result[1])
	hit, _ := redisInt64(result[2])
	classState = rateLimitState(result[3:6])
	globalState = rateLimitState(result[6:9])
	if r.observer != nil {
		r.observer.RecordCacheLookup("rate_limit", hit == 1)
	}
	return allow == 1, int((retryMillis + 999) / 1000), true, classState, globalState
}

// AllowReportTokenBucket atomically consumes one report token. Tokens use
// millionths so refill remains smooth for rates that do not divide 60.
func (r *Redis) AllowReportTokenBucket(key string, capacity, refillPerMinute int, now time.Time) (allowed bool, retryAfter int, decided bool, state ReportBucketState) {
	if r == nil || r.client == nil || capacity <= 0 || refillPerMinute <= 0 {
		return false, 0, false, ReportBucketState{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := reportTokenBucketScript.Run(ctx, r.client, []string{r.prefix + "rate:" + key}, now.UnixMilli(), capacity, refillPerMinute).Slice()
	if err != nil || len(result) != 4 {
		return false, 0, false, ReportBucketState{}
	}
	allow, _ := redisInt64(result[0])
	retry, _ := redisInt64(result[1])
	tokens, _ := redisInt64(result[2])
	refilled, _ := redisInt64(result[3])
	if r.observer != nil {
		r.observer.RecordCacheLookup("rate_limit", true)
	}
	return allow == 1, int(retry), true, ReportBucketState{TokensMicro: tokens, RefilledMS: refilled}
}

// AllowSpecialRate evaluates a single HMAC-keyed strict or authentication
// counter. When increment is false it checks an existing lockout without
// charging a successful request.
func (r *Redis) AllowSpecialRate(key string, limit int, window time.Duration, now time.Time, increment, blockAtLimit bool) (allowed bool, retryAfter int, decided bool, state RateLimitState) {
	if r == nil || r.client == nil || limit <= 0 || window <= 0 {
		return false, 0, false, RateLimitState{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	incrementFlag, blockFlag := 0, 0
	if increment {
		incrementFlag = 1
	}
	if blockAtLimit {
		blockFlag = 1
	}
	result, err := specialRateLimitScript.Run(ctx, r.client, []string{r.prefix + "rate:" + key}, now.UnixMilli(), limit, window.Milliseconds(), incrementFlag, blockFlag).Slice()
	if err != nil || len(result) != 5 {
		return false, 0, false, RateLimitState{}
	}
	allow, _ := redisInt64(result[0])
	retryMillis, _ := redisInt64(result[1])
	state = rateLimitState(result[2:5])
	if r.observer != nil {
		r.observer.RecordCacheLookup("rate_limit", state.Count > 1 || state.PrevCount > 0)
	}
	return allow == 1, int((retryMillis + 999) / 1000), true, state
}

func rateLimitState(values []any) RateLimitState {
	count, _ := redisInt64(values[0])
	previous, _ := redisInt64(values[1])
	start, _ := redisInt64(values[2])
	return RateLimitState{Count: count, PrevCount: previous, WindowStart: start}
}

// Check verifies the remote cache is still reachable for health reporting.
func (r *Redis) Check(ctx context.Context) error {
	if r == nil || r.client == nil {
		return errors.New("cache: client unavailable")
	}
	return r.client.Ping(ctx).Err()
}

// Stats returns the number and Redis-reported memory usage for keys owned by
// this cache namespace. An empty prefix is deliberately rejected so shared
// databases are never scanned or counted as this application's cache.
func (r *Redis) Stats(ctx context.Context) (int, int64, error) {
	if r == nil || r.client == nil {
		return 0, 0, errors.New("cache: client unavailable")
	}
	if r.prefix == "" {
		return 0, 0, errors.New("cache: namespace prefix required for statistics")
	}
	items := 0
	var bytes int64
	iter := r.client.Scan(ctx, 0, redisStatsPattern(r.prefix), 200).Iterator()
	for iter.Next(ctx) {
		items++
		usage, err := r.client.MemoryUsage(ctx, iter.Val()).Result()
		if err != nil {
			return 0, 0, err
		}
		bytes += usage
	}
	if err := iter.Err(); err != nil {
		return 0, 0, err
	}
	return items, bytes, nil
}

func redisStatsPattern(prefix string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`).Replace(prefix) + "*"
}

const weightedRateLimitLua = `
local now = tonumber(ARGV[1])
local function update(base, limit, window)
  local start = math.floor(now / window) * window
  local elapsed = now - start
  local currentKey = base .. ':' .. tostring(start)
  local previousKey = base .. ':' .. tostring(start - window)
  local previous = tonumber(redis.call('GET', previousKey) or '0')
  local priorCurrent = tonumber(redis.call('GET', currentKey) or '0')
  local current = priorCurrent + 1
  redis.call('SET', currentKey, current, 'PX', window * 2)
  local weighted = previous * (1 - elapsed / window) + current
  local allowed = 0
  if weighted <= limit then allowed = 1 end
  local hit = 0
  if previous > 0 or priorCurrent > 0 then hit = 1 end
  return allowed, window - elapsed, hit, current, previous, math.floor(start / 1000)
end
local classAllowed, classRetry, classHit, classCount, classPrevious, classStart = update(KEYS[1], tonumber(ARGV[2]), tonumber(ARGV[3]))
local globalAllowed, globalRetry, globalHit, globalCount, globalPrevious, globalStart = update(KEYS[2], tonumber(ARGV[4]), tonumber(ARGV[5]))
local hit = 0
if classHit == 1 or globalHit == 1 then hit = 1 end
if classAllowed == 1 and globalAllowed == 1 then return {1, 0, hit, classCount, classPrevious, classStart, globalCount, globalPrevious, globalStart} end
local retry = 0
if classAllowed == 0 then retry = classRetry end
if globalAllowed == 0 and globalRetry > retry then retry = globalRetry end
return {0, retry, hit, classCount, classPrevious, classStart, globalCount, globalPrevious, globalStart}
`

var weightedRateLimitScript = redis.NewScript(weightedRateLimitLua)

const reportTokenBucketLua = `
local now = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2]) * 1000000
local rate = tonumber(ARGV[3])
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens') or capacity)
local last = tonumber(redis.call('HGET', KEYS[1], 'last') or now)
if now > last then
  local refill = math.floor((now - last) * rate * 1000000 / 60000)
  tokens = tokens + refill
  if tokens >= capacity then
    tokens = capacity
    last = now
  else
    last = last + math.floor(refill * 60000 / (rate * 1000000))
  end
end
local allowed = 0
local retry = 1
if tokens >= 1000000 then
  tokens = tokens - 1000000
  allowed = 1
else
  retry = math.max(1, math.ceil((1000000 - tokens) * 60 / (rate * 1000000)))
end
redis.call('HSET', KEYS[1], 'tokens', tokens, 'last', last)
redis.call('PEXPIRE', KEYS[1], 172800000)
return {allowed, retry, tokens, last}
`

var reportTokenBucketScript = redis.NewScript(reportTokenBucketLua)

const specialRateLimitLua = `
local now = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local window = tonumber(ARGV[3])
local increment = tonumber(ARGV[4]) == 1
local blockAtLimit = tonumber(ARGV[5]) == 1
local start = math.floor(now / window) * window
local elapsed = now - start
local currentKey = KEYS[1] .. ':' .. tostring(start)
local previousKey = KEYS[1] .. ':' .. tostring(start - window)
local previous = tonumber(redis.call('GET', previousKey) or '0')
local current = tonumber(redis.call('GET', currentKey) or '0')
if increment then
  current = current + 1
  redis.call('SET', currentKey, current, 'PX', window * 2)
end
local weighted = previous * (1 - elapsed / window) + current
local allowed = 0
if blockAtLimit then
  if weighted < limit then allowed = 1 end
elseif weighted <= limit then
  allowed = 1
end
return {allowed, window - elapsed, current, previous, math.floor(start / 1000)}
`

var specialRateLimitScript = redis.NewScript(specialRateLimitLua)

func redisInt64(value any) (int64, bool) {
	switch number := value.(type) {
	case int64:
		return number, true
	case string:
		parsed, err := strconv.ParseInt(number, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

// NewRedis creates and verifies a remote cache connection.
func NewRedis(ctx context.Context, cfg RedisOptions) (*Redis, error) {
	opts, err := redisOptions(cfg)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, errors.New("cache: connection failed")
	}
	return &Redis{client: client, prefix: cfg.Prefix}, nil
}

func redisOptions(cfg RedisOptions) (*redis.Options, error) {
	var opts *redis.Options
	if strings.TrimSpace(cfg.URL) != "" {
		u, err := url.Parse(strings.TrimSpace(cfg.URL))
		if err != nil {
			return nil, errors.New("cache: invalid connection URL")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme == "unix" {
			if !config.ValidUnixCacheURL(cfg.URL) || cfg.TLS || cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != "" {
				return nil, errors.New("cache: invalid Unix socket URL")
			}
			query := u.Query()
			database := 0
			if value := query.Get("db"); value != "" {
				database, err = strconv.Atoi(value)
				if err != nil || database < 0 {
					return nil, errors.New("cache: invalid Unix socket database")
				}
			}
			password := ""
			if u.User != nil {
				password, _ = u.User.Password()
			}
			for key, values := range query {
				if len(values) == 0 {
					continue
				}
				switch strings.ToLower(key) {
				case "password", "pwd", "token", "authtoken":
					password = values[0]
				}
			}
			opts = &redis.Options{Network: "unix", Addr: u.Path, Password: password, DB: database}
		} else {
			if u.Host == "" || u.User == nil && strings.Contains(u.String(), "@") {
				return nil, errors.New("cache: invalid connection URL")
			}
			switch scheme {
			case "valkey":
				u.Scheme = "redis"
			case "valkeys":
				u.Scheme = "rediss"
			case "redis", "rediss":
			default:
				return nil, errors.New("cache: unsupported connection URL scheme")
			}
			query := u.Query()
			var queryPassword string
			for key, values := range query {
				if len(values) == 0 {
					continue
				}
				switch strings.ToLower(key) {
				case "password", "pwd", "token", "authtoken":
					queryPassword = values[0]
					query.Del(key)
				}
			}
			if value := query.Get("tls"); value != "" {
				parsed, err := config.ParseBool(value, false)
				if err != nil {
					return nil, errors.New("cache: invalid TLS option")
				}
				cfg.TLS = parsed
				query.Del("tls")
			}
			if value := query.Get("tls_skip_verify"); value != "" {
				parsed, err := config.ParseBool(value, false)
				if err != nil {
					return nil, errors.New("cache: invalid TLS verification option")
				}
				cfg.TLSSkipVerify = parsed
				query.Del("tls_skip_verify")
			}
			if value := query.Get("sslmode"); value != "" {
				switch strings.ToLower(value) {
				case "disable":
					cfg.TLS = false
				case "require":
					cfg.TLS = true
					cfg.TLSSkipVerify = true
				case "verify-full":
					cfg.TLS = true
					cfg.TLSSkipVerify = false
				default:
					return nil, errors.New("cache: invalid TLS mode")
				}
				query.Del("sslmode")
			}
			if value := query.Get("encrypt"); value != "" {
				parsed, err := config.ParseBool(value, false)
				if err != nil {
					return nil, errors.New("cache: invalid TLS option")
				}
				cfg.TLS = parsed
				query.Del("encrypt")
			}
			u.RawQuery = query.Encode()
			urlUsername, urlPassword := "", ""
			if u.User != nil {
				urlUsername = u.User.Username()
				password, hasPassword := u.User.Password()
				if !hasPassword {
					password, urlUsername = urlUsername, ""
				}
				urlPassword = password
			}
			if queryPassword != "" {
				urlPassword = queryPassword
			}
			if urlUsername != "" || urlPassword != "" {
				u.User = url.UserPassword(urlUsername, urlPassword)
			} else {
				u.User = nil
			}
			parsed, err := redis.ParseURL(u.String())
			if err != nil {
				return nil, errors.New("cache: invalid connection URL")
			}
			opts = parsed
			if scheme == "rediss" || scheme == "valkeys" {
				cfg.TLS = true
			}
		}
	} else {
		if cfg.Host == "" {
			cfg.Host = "localhost"
		}
		if cfg.Port <= 0 || cfg.Port > 65535 {
			cfg.Port = 6379
		}
		opts = &redis.Options{
			Addr: fmt.Sprintf("%s:%d", cfg.Host, cfg.Port), Username: cfg.Username,
			Password: cfg.Password, DB: cfg.DB,
		}
	}
	if cfg.PoolSize > 0 {
		opts.PoolSize = cfg.PoolSize
	}
	if cfg.MinIdle > 0 {
		opts.MinIdleConns = cfg.MinIdle
	}
	if cfg.Timeout > 0 {
		opts.DialTimeout, opts.ReadTimeout, opts.WriteTimeout = cfg.Timeout, cfg.Timeout, cfg.Timeout
	}
	if cfg.TLS {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.TLSSkipVerify}
		if cfg.TLSCA != "" {
			caPath := resolveTLSPath(cfg.ConfigDir, cfg.TLSCA)
			pem, err := os.ReadFile(caPath)
			if err != nil {
				return nil, errors.New("cache: cannot read TLS CA file")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("cache: invalid TLS CA file")
			}
			tlsConfig.RootCAs = pool
			tlsConfig.InsecureSkipVerify = false
		}
		if cfg.TLSCert != "" || cfg.TLSKey != "" {
			if cfg.TLSCert == "" || cfg.TLSKey == "" {
				return nil, errors.New("cache: both TLS client certificate and key are required")
			}
			cert, err := tls.LoadX509KeyPair(resolveTLSPath(cfg.ConfigDir, cfg.TLSCert), resolveTLSPath(cfg.ConfigDir, cfg.TLSKey))
			if err != nil {
				return nil, errors.New("cache: invalid TLS client certificate")
			}
			tlsConfig.Certificates = []tls.Certificate{cert}
		}
		opts.TLSConfig = tlsConfig
	} else if strings.HasPrefix(strings.ToLower(cfg.URL), "rediss://") || strings.HasPrefix(strings.ToLower(cfg.URL), "valkeys://") {
		return nil, errors.New("cache: secure URL cannot disable TLS")
	}
	return opts, nil
}

func resolveTLSPath(configDir, value string) string {
	if filepath.IsAbs(value) || configDir == "" {
		return value
	}
	return filepath.Join(configDir, "ssl", value)
}

// Get implements Cache. The remote cache stores JSON so values are portable
// across processes and do not depend on Go's in-memory concrete types.
func (r *Redis) Get(ctx context.Context, key string) (any, bool) {
	value, err := r.client.Get(ctx, r.prefix+key).Bytes()
	if err != nil {
		return nil, false
	}
	var decoded any
	if json.Unmarshal(value, &decoded) != nil {
		return nil, false
	}
	return decoded, true
}

// Set implements Cache.
func (r *Redis) Set(ctx context.Context, key string, value any, ttl time.Duration) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = r.client.Set(ctx, r.prefix+key, encoded, ttl).Err()
}

// Delete implements Cache.
func (r *Redis) Delete(ctx context.Context, key string) {
	_ = r.client.Del(ctx, r.prefix+key).Err()
}

// GetOrSet implements Cache.
func (r *Redis) GetOrSet(ctx context.Context, key string, ttl time.Duration, fn func() (any, error)) (any, error) {
	if value, ok := r.Get(ctx, key); ok {
		return value, nil
	}
	value, err := fn()
	if err != nil {
		return nil, err
	}
	r.Set(ctx, key, value, ttl)
	return value, nil
}

// Close closes the underlying Redis client.
func (r *Redis) Close() error { return r.client.Close() }
