// HMAC-keyed weighted-window limiter, per AI.md PART 12 "Rate Limiting".
// Redis/Valkey backends use atomic shared counters; server.db snapshots seed
// the bounded in-process fallback and are flushed in 30-second batches.
package server

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/metrics"
	"github.com/apimgr/qurvynex/src/security"
)

type rateCounter interface {
	AllowRate(classKey, globalKey string, classLimit, globalLimit int, classWindow, globalWindow time.Duration, now time.Time) (bool, int, bool, cache.RateLimitState, cache.RateLimitState)
}

// rlClass identifies which limit tier a request belongs to.
type rlClass int

const (
	rlRead rlClass = iota
	rlWrite
	rlHealth
	rlStrict
)

// String names the class for metrics labels (AI.md PART 20
// "Rate Limit Metrics" -> limit label).
func (c rlClass) String() string {
	switch c {
	case rlWrite:
		return "write"
	case rlHealth:
		return "health"
	case rlStrict:
		return "strict"
	default:
		return "read"
	}
}

// weightedCounter stores the current and immediately previous aligned
// fixed-window counts used by the weighted sliding-window approximation.
type weightedCounter struct {
	count       int64
	prevCount   int64
	windowStart int64
}

// rlSweepInterval is how often Allow prunes windows whose period has
// already elapsed. Without it the per-IP maps grow without bound — every
// distinct source address ever seen would be retained forever, which is a
// remotely triggerable memory-exhaustion vector.
const rlSweepInterval = time.Minute

const rlCounterRetention = 48 * time.Hour

// RateLimiter implements AI.md PART 12 "Rate Limiting": independent
// per-class weighted windows and a global ceiling, keyed by HMAC-derived
// IP or valid-token identity.
type RateLimiter struct {
	mu           sync.Mutex
	cfgMu        sync.RWMutex
	cfg          config.RateLimit
	secret       string
	store        db.Handle
	ready        bool
	counters     map[string]weightedCounter
	dirty        map[string]struct{}
	stop         chan struct{}
	done         chan struct{}
	stopOnce     sync.Once
	lastSweep    time.Time
	backend      rateCounter
	metrics      *metrics.Metrics
	fallbackWarn sync.Once
}

// NewRateLimiter builds a RateLimiter from server.yml's rate_limit config.
func NewRateLimiter(cfg config.RateLimit, backend ...rateCounter) *RateLimiter {
	rl := &RateLimiter{
		cfg:      cfg,
		counters: map[string]weightedCounter{},
		dirty:    map[string]struct{}{},
		ready:    true,
	}
	if len(backend) > 0 {
		rl.backend = backend[0]
	}
	return rl
}

// SetMetrics connects the limiter's in-process counters to PART 20 cache metrics.
func (rl *RateLimiter) SetMetrics(m *metrics.Metrics) { rl.metrics = m }

// SetConfig replaces rate-limit policy without discarding live counters.
func (rl *RateLimiter) SetConfig(cfg config.RateLimit) {
	if rl == nil {
		return
	}
	rl.cfgMu.Lock()
	rl.cfg = cfg
	rl.cfgMu.Unlock()
}

// ConfigurePersistence restores HMAC-keyed counters and starts the 30-second
// snapshot flush required by AI.md PART 10 and PART 12.
func (rl *RateLimiter) ConfigurePersistence(secret string, store db.Handle) {
	rl.secret = secret
	rl.store = store
	if store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	stored, err := db.LoadRateLimitCounters(ctx, store)
	cancel()
	if err != nil {
		log.Printf("rate_limit: could not restore persisted counters; enforcing limits with empty in-process counters until storage recovers")
	} else {
		now := time.Now().Unix()
		for _, counter := range stored {
			if now-counter.WindowStart < int64(rlCounterRetention.Seconds()) {
				rl.counters[counter.Key] = weightedCounter{count: counter.Count, prevCount: counter.PrevCount, windowStart: counter.WindowStart}
			}
		}
	}
	rl.stop = make(chan struct{})
	rl.done = make(chan struct{})
	go rl.persistenceLoop()
}

// classLimit returns the configured (requests, window) for class.
func (rl *RateLimiter) classLimit(class rlClass) config.RateLimitClass {
	rl.cfgMu.RLock()
	defer rl.cfgMu.RUnlock()
	switch class {
	case rlWrite:
		return rl.cfg.Write
	case rlHealth:
		return rl.cfg.Health
	case rlStrict:
		return rl.cfg.Strict
	default:
		return rl.cfg.Read
	}
}

func (rl *RateLimiter) globalBurst() int {
	rl.cfgMu.RLock()
	defer rl.cfgMu.RUnlock()
	return rl.cfg.GlobalBurst
}

func (rl *RateLimiter) strictLimit() config.RateLimitClass {
	rl.cfgMu.RLock()
	defer rl.cfgMu.RUnlock()
	return rl.cfg.Strict
}

func (rl *RateLimiter) authFailureLimit() config.RateLimitClass {
	rl.cfgMu.RLock()
	defer rl.cfgMu.RUnlock()
	return rl.cfg.AuthFailures
}

// Allow reports whether ip may proceed for class, and if not, the number of
// seconds until the window resets (for the Retry-After header).
func (rl *RateLimiter) Allow(ip string, class rlClass) (allowed bool, retryAfterSeconds int) {
	return rl.AllowIdentity(ip, class)
}

// AllowIdentity applies the ordinary class and global limits to an already
// resolved canonical identity (IP for anonymous/failed auth, token hash for
// valid bearer auth).
func (rl *RateLimiter) AllowIdentity(identity string, class rlClass) (allowed bool, retryAfterSeconds int) {
	limit := rl.classLimit(class)
	globalBurst := rl.globalBurst()
	now := time.Now()
	classKey := security.RateLimitKey(rl.secret, identity, class.String())
	globalKey := security.RateLimitKey(rl.secret, identity, "global")
	rl.mu.Lock()
	hit := rl.counters[classKey].windowStart != 0 || rl.counters[globalKey].windowStart != 0
	classAllowed, classRetry := incrementWeighted(rl.counters, classKey, time.Duration(limit.Window)*time.Second, limit.Requests, now)
	globalAllowed, globalRetry := incrementWeighted(rl.counters, globalKey, time.Minute, globalBurst, now)
	rl.dirty[classKey] = struct{}{}
	rl.dirty[globalKey] = struct{}{}
	if now.Sub(rl.lastSweep) >= rlSweepInterval {
		for key, counter := range rl.counters {
			if counter.windowStart+int64(rlCounterRetention.Seconds()) < now.Unix() {
				delete(rl.counters, key)
				delete(rl.dirty, key)
			}
		}
		rl.lastSweep = now
	}
	localSize := len(rl.counters)
	localAllowed := classAllowed && globalAllowed && rl.ready
	retry := classRetry
	if globalRetry > retry {
		retry = globalRetry
	}
	rl.mu.Unlock()
	if rl.backend != nil {
		if backendAllowed, backendRetry, decided, classState, globalState := rl.backend.AllowRate(classKey, globalKey, limit.Requests, globalBurst, time.Duration(limit.Window)*time.Second, time.Minute, now); decided {
			rl.saveBackendStates(classKey, globalKey, classState, globalState)
			if backendRetry > retry {
				retry = backendRetry
			}
			return backendAllowed, retry
		}
		rl.fallbackWarn.Do(func() { log.Printf("cache: external rate-limit counter unavailable; using in-process counters") })
	}
	if rl.metrics != nil {
		if hit {
			rl.metrics.CacheHitsTotal.WithLabelValues("rate_limit").Inc()
		} else {
			rl.metrics.CacheMissesTotal.WithLabelValues("rate_limit").Inc()
		}
		rl.metrics.SetCacheSize("rate_limit", localSize, int64(localSize*96))
	}
	if !localAllowed {
		return false, retry
	}
	return true, 0
}

// AllowStrict charges each sensitive token action to its owner identity or
// the caller IP when no valid owner identity is available.
func (rl *RateLimiter) AllowStrict(identity string) (bool, int) {
	limit := rl.strictLimit()
	return rl.allowSpecial(identity, "strict", limit, false, true)
}

// AllowAuthFailure increments failed attempts only, while checking the
// existing per-IP lockout on every request, including authenticated ones.
func (rl *RateLimiter) AllowAuthFailure(ip string, failed bool) (bool, int) {
	limit := rl.authFailureLimit()
	return rl.allowSpecial("ip:"+ip, "auth_failures", limit, true, failed)
}

func (rl *RateLimiter) allowSpecial(identity, class string, limit config.RateLimitClass, blockAtLimit, increment bool) (bool, int) {
	key := security.RateLimitKey(rl.secret, identity, class)
	now := time.Now()
	rl.mu.Lock()
	allowed := true
	retry := 1
	if increment {
		allowed, retry = incrementWeighted(rl.counters, key, time.Duration(limit.Window)*time.Second, limit.Requests, now)
		rl.dirty[key] = struct{}{}
		if blockAtLimit {
			blocked, remaining := weightedLockout(rl.counters[key], time.Duration(limit.Window)*time.Second, limit.Requests, now)
			allowed = !blocked
			retry = remaining
		}
	} else if blockAtLimit {
		blocked, remaining := weightedLockout(rl.counters[key], time.Duration(limit.Window)*time.Second, limit.Requests, now)
		allowed = !blocked
		retry = remaining
	}
	if !rl.ready {
		allowed = false
	}
	rl.mu.Unlock()
	if special, ok := rl.backend.(interface {
		AllowSpecialRate(string, int, time.Duration, time.Time, bool, bool) (bool, int, bool, cache.RateLimitState)
	}); ok {
		if externalAllowed, externalRetry, decided, state := special.AllowSpecialRate(key, limit.Requests, time.Duration(limit.Window)*time.Second, now, increment, blockAtLimit); decided {
			rl.mu.Lock()
			rl.counters[key] = weightedCounter{count: state.Count, prevCount: state.PrevCount, windowStart: state.WindowStart}
			rl.dirty[key] = struct{}{}
			rl.mu.Unlock()
			return externalAllowed, externalRetry
		}
	}
	return allowed, retry
}

func (rl *RateLimiter) saveBackendStates(classKey, globalKey string, classState, globalState cache.RateLimitState) {
	rl.mu.Lock()
	rl.counters[classKey] = weightedCounter{count: classState.Count, prevCount: classState.PrevCount, windowStart: classState.WindowStart}
	rl.counters[globalKey] = weightedCounter{count: globalState.Count, prevCount: globalState.PrevCount, windowStart: globalState.WindowStart}
	rl.dirty[classKey] = struct{}{}
	rl.dirty[globalKey] = struct{}{}
	rl.mu.Unlock()
}

func weightedLockout(counter weightedCounter, window time.Duration, limit int, now time.Time) (bool, int) {
	if limit <= 0 || window <= 0 || counter.windowStart == 0 {
		return false, 1
	}
	seconds := int64(window.Seconds())
	start := now.Unix() / seconds * seconds
	var weighted float64
	switch {
	case counter.windowStart == start:
		weighted = float64(counter.prevCount)*(1-float64(now.Unix()-start)/float64(seconds)) + float64(counter.count)
	case counter.windowStart+seconds == start:
		weighted = float64(counter.count) * (1 - float64(now.Unix()-start)/float64(seconds))
	default:
		return false, 1
	}
	remaining := int(start + seconds - now.Unix())
	if remaining < 1 {
		remaining = 1
	}
	return weighted >= float64(limit), remaining
}

func incrementWeighted(counters map[string]weightedCounter, key string, window time.Duration, limit int, now time.Time) (bool, int) {
	if limit <= 0 || window <= 0 {
		return false, 1
	}
	seconds := int64(window.Seconds())
	stamp := now.Unix()
	start := stamp / seconds * seconds
	counter := counters[key]
	if counter.windowStart != start {
		if counter.windowStart+seconds == start {
			counter.prevCount = counter.count
		} else {
			counter.prevCount = 0
		}
		counter.count = 0
		counter.windowStart = start
	}
	counter.count++
	counters[key] = counter
	elapsed := stamp - start
	weighted := float64(counter.prevCount)*(1-float64(elapsed)/float64(seconds)) + float64(counter.count)
	retry := int(seconds - elapsed)
	if retry < 1 {
		retry = 1
	}
	return weighted <= float64(limit), retry
}

func (rl *RateLimiter) persistenceLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer close(rl.done)
	for {
		select {
		case <-ticker.C:
			rl.mu.Lock()
			ready := rl.ready
			rl.mu.Unlock()
			if !ready {
				if err := rl.restore(context.Background()); err != nil {
					log.Printf("rate_limit: persisted counter restore retry failed: %v", err)
					continue
				}
			}
			if err := rl.flush(context.Background()); err != nil {
				log.Printf("rate_limit: persisted counter flush failed: %v", err)
			}
		case <-rl.stop:
			return
		}
	}
}

func (rl *RateLimiter) restore(ctx context.Context) error {
	stored, err := db.LoadRateLimitCounters(ctx, rl.store)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for _, counter := range stored {
		if now-counter.WindowStart >= int64(rlCounterRetention.Seconds()) {
			continue
		}
		current, ok := rl.counters[counter.Key]
		if !ok || counter.WindowStart > current.windowStart || counter.WindowStart == current.windowStart && counter.Count > current.count {
			rl.counters[counter.Key] = weightedCounter{count: counter.Count, prevCount: counter.PrevCount, windowStart: counter.WindowStart}
		}
	}
	rl.ready = true
	return nil
}

func (rl *RateLimiter) flush(ctx context.Context) error {
	if rl.store == nil {
		return nil
	}
	rl.mu.Lock()
	counters := make([]db.RateLimitCounter, 0, len(rl.dirty))
	for key := range rl.dirty {
		counter, ok := rl.counters[key]
		if !ok {
			continue
		}
		counters = append(counters, db.RateLimitCounter{Key: key, Count: counter.count, PrevCount: counter.prevCount, WindowStart: counter.windowStart})
	}
	rl.mu.Unlock()
	return db.SaveRateLimitCounters(ctx, rl.store, counters)
}

func (rl *RateLimiter) stopPersistence(ctx context.Context) error {
	if rl.stop == nil {
		return nil
	}
	rl.stopOnce.Do(func() { close(rl.stop) })
	select {
	case <-rl.done:
		return rl.flush(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// classify returns the rate-limit class for a request, per AI.md PART 12
// "Rate Limiting" table: health endpoints get their own class, GET/HEAD are
// reads, everything else is a write.
func classify(method, path string) rlClass {
	if isHealthPath(path) {
		return rlHealth
	}
	if method == "GET" || method == "HEAD" {
		return rlRead
	}
	return rlWrite
}

// isHealthPath reports whether path is a health/status endpoint, per
// AI.md PART 13.
func isHealthPath(path string) bool {
	switch path {
	case "/server/healthz", "/healthz", "/api/healthz":
		return true
	}
	return len(path) > len("/server/healthz") && path[len(path)-len("/server/healthz"):] == "/server/healthz"
}
