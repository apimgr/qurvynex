// The browser Reporting API collection endpoints, per AI.md PART 11
// "Reporting API (Modern + Legacy)".
package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/security"
)

// maxReportBody caps a single report payload. Browsers send a few KB at
// most; anything larger is a misuse of a public unauthenticated endpoint.
const maxReportBody = 64 << 10

// reportDeps carries what the report endpoints need.
type reportDeps struct {
	cfg           *config.Config
	resolver      *ProxyResolver
	audit         *applog.AuditLogger
	limiter       *reportLimiter
	installSecret string
}

type reportLimiterOptions struct {
	secret  string
	store   db.Handle
	backend cache.Cache
}

// newReportDeps builds the report endpoints' dependencies.
func newReportDeps(cfg *config.Config, resolver *ProxyResolver, audit *applog.AuditLogger, options ...reportLimiterOptions) *reportDeps {
	var option reportLimiterOptions
	if len(options) > 0 {
		option = options[0]
	}
	return &reportDeps{
		cfg:           cfg,
		resolver:      resolver,
		audit:         audit,
		limiter:       newReportLimiter(cfg.Web.Reports, option),
		installSecret: option.secret,
	}
}

// registerReportRoutes mounts the browser-report routes under the versioned
// API subtree. They are POST-only and unauthenticated by design — the
// browser sends them with no credentials.
func (rd *reportDeps) registerReportRoutes(r chi.Router) {
	r.Post("/server/reports/{name}", rd.handler(""))
}

// handler returns the collector for one report group. Accepted reports
// receive 204 and rate-limited attempts receive 429; neither response echoes
// user-controlled content (AI.md PART 11's Tier 2 rule for public reports).
func (rd *reportDeps) handler(group string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		routeGroup := group
		if routeGroup == "" {
			routeGroup = chi.URLParam(r, "name")
		}
		if !validReportRoute(routeGroup) {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		defer func() { _, _ = io.Copy(io.Discard, r.Body) }()

		ip := rd.resolver.ResolveClientIP(r)
		allowed, retryAfter := rd.limiter.allow(ip, time.Now())
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || !validReportMediaType(routeGroup, mediaType) {
			sendError(w, r, apperr.New(apperr.CodeUnsupportedMediaType))
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, maxReportBody))
		if err == nil && len(body) > 0 {
			rd.record(routeGroup, mediaType, ip, body)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func validReportRoute(name string) bool {
	switch name {
	case "csp", "nel", "default", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func validReportMediaType(route, mediaType string) bool {
	if route == "csp" {
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	}
	if route == "error" {
		return mediaType == "application/json"
	}
	return mediaType == "application/reports+json"
}

// cspReportEnvelope is the legacy `application/csp-report` shape.
type cspReportEnvelope struct {
	CSPReport struct {
		DocumentURI        string `json:"document-uri"`
		ViolatedDirective  string `json:"violated-directive"`
		EffectiveDirective string `json:"effective-directive"`
		BlockedURI         string `json:"blocked-uri"`
		Disposition        string `json:"disposition"`
		StatusCode         int    `json:"status-code"`
	} `json:"csp-report"`
}

// reportsJSONEntry is one entry of the modern `application/reports+json`
// array shared by CSP, NEL, and the default group.
type reportsJSONEntry struct {
	Type string         `json:"type"`
	URL  string         `json:"url"`
	Body map[string]any `json:"body"`
}

// record writes one sanitized audit entry per report. Only the small set
// of structural fields below is kept: a report body is attacker-supplied
// (any page can be made to violate a policy), so nothing else from it is
// ever persisted or logged.
func (rd *reportDeps) record(group, mediaType, ip string, body []byte) {
	if rd.audit == nil {
		return
	}

	details := map[string]any{}
	event := "security.browser_report"
	reportCount := 0

	var legacy cspReportEnvelope
	if err := json.Unmarshal(body, &legacy); err == nil && legacy.CSPReport.ViolatedDirective != "" {
		event = "security.csp_violation"
		reportCount = 1
		details["violated_directive"] = directiveToken(legacy.CSPReport.ViolatedDirective)
		details["blocked_uri"] = sanitizeBlockedURI(legacy.CSPReport.BlockedURI)
	} else {
		var modern []reportsJSONEntry
		if err := json.Unmarshal(body, &modern); err == nil && len(modern) > 0 {
			reportCount = len(modern)
			for _, entry := range modern {
				if entry.Type == "csp-violation" {
					event = "security.csp_violation"
					v, ok := entry.Body["violatedDirective"].(string)
					if !ok {
						v, ok = entry.Body["effectiveDirective"].(string)
					}
					if ok {
						details["violated_directive"] = directiveToken(v)
					}
					if v, ok := entry.Body["blockedURL"].(string); ok {
						details["blocked_uri"] = sanitizeBlockedURI(v)
					}
				}
			}
		} else if mediaType == "application/json" {
			var single map[string]any
			if err := json.Unmarshal(body, &single); err != nil || len(single) == 0 {
				return
			}
			reportCount = 1
		} else {
			return
		}
	}
	if reportCount == 0 {
		return
	}
	if event == "security.browser_report" {
		details["route"] = group
		details["media_type"] = mediaType
		details["report_count"] = reportCount
	}
	_ = rd.audit.Write(applog.Entry{
		Time:     time.Now().UTC(),
		Event:    event,
		Category: "security",
		Severity: applog.SeverityWarn,
		Actor:    applog.Actor{IP: ip},
		Details:  details,
		Result:   applog.ResultSuccess,
	})
}

func directiveToken(value string) string {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return "other"
	}
	return fields[0]
}

func sanitizeBlockedURI(value string) string {
	lower := strings.ToLower(strings.TrimSpace(value))
	switch lower {
	case "":
		return "other"
	case "inline", "eval", "data:", "blob:", "filesystem:":
		return lower
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "other"
	}
	port := parsed.Port()
	if port == "80" && parsed.Scheme == "http" || port == "443" && parsed.Scheme == "https" {
		port = ""
	}
	host := parsed.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return parsed.Scheme + "://" + host
}

// reportLimiter applies one HMAC-keyed token bucket per client IP.
type reportRateBackend interface {
	AllowReportTokenBucket(key string, capacity, refillPerMinute int, now time.Time) (bool, int, bool, cache.ReportBucketState)
}

type reportLimiter struct {
	perMinute int
	capacity  int
	secret    []byte
	store     db.Handle
	backend   reportRateBackend

	mu        sync.Mutex
	counters  map[string]weightedCounter
	dirty     map[string]struct{}
	dbReady   bool
	stop      chan struct{}
	done      chan struct{}
	stopOnce  sync.Once
	warnOnce  sync.Once
	lastSweep int64
}

// newReportLimiter builds the limiter from config.
func newReportLimiter(cfg config.Reports, options ...reportLimiterOptions) *reportLimiter {
	var option reportLimiterOptions
	if len(options) > 0 {
		option = options[0]
	}
	l := &reportLimiter{
		perMinute: cfg.RateLimitPerMinute,
		capacity:  cfg.RateLimitPerIPBurst,
		secret:    []byte(option.secret),
		store:     option.store,
		counters:  map[string]weightedCounter{},
		dirty:     map[string]struct{}{},
		dbReady:   true,
	}
	if counter, ok := option.backend.(reportRateBackend); ok {
		l.backend = counter
	}
	if l.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stored, err := db.LoadRateLimitCounters(ctx, l.store)
		cancel()
		if err != nil {
			log.Printf("rate_limit: could not restore persisted counters; enforcing report limits with empty in-process counters until storage recovers")
		} else {
			now := time.Now().Unix()
			for _, counter := range stored {
				if now-counter.WindowStart < int64((48 * time.Hour).Seconds()) {
					l.counters[counter.Key] = weightedCounter{count: counter.Count, prevCount: counter.PrevCount, windowStart: counter.WindowStart}
				}
			}
		}
		l.stop = make(chan struct{})
		l.done = make(chan struct{})
		go l.persistenceLoop()
	}
	return l
}

// allow counts every attempt in both report windows before deciding.
func (l *reportLimiter) allow(ip string, now time.Time) (bool, int) {
	identity := security.RateLimitKey(string(l.secret), "ip:"+ip, "reports")
	key := "reports_bucket:" + identity
	l.mu.Lock()
	allowed, retryAfter := takeReportToken(l.counters, key, l.capacity, l.perMinute, now)
	l.dirty[key] = struct{}{}
	if now.Unix()-l.lastSweep >= 60 {
		for key, counter := range l.counters {
			if counter.windowStart+int64((48*time.Hour).Seconds()) < now.Unix() {
				delete(l.counters, key)
				delete(l.dirty, key)
			}
		}
		l.lastSweep = now.Unix()
	}
	allowed = allowed && l.dbReady
	l.mu.Unlock()
	if l.backend != nil {
		if backendAllowed, backendRetry, decided, state := l.backend.AllowReportTokenBucket(identity, l.capacity, l.perMinute, now); decided {
			l.mu.Lock()
			l.counters[key] = weightedCounter{count: state.TokensMicro, prevCount: state.RefilledMS, windowStart: now.Unix()}
			l.dirty[key] = struct{}{}
			l.mu.Unlock()
			allowed = backendAllowed
			if backendRetry > retryAfter {
				retryAfter = backendRetry
			}
		} else {
			l.warnOnce.Do(func() {
				log.Printf("cache: external report rate-limit counter unavailable; using persisted in-process counters")
			})
		}
	}
	if !allowed && retryAfter < 1 {
		retryAfter = 1
	}
	return allowed, retryAfter
}

const reportTokenUnit int64 = 1_000_000

func takeReportToken(counters map[string]weightedCounter, key string, capacity, refillPerMinute int, now time.Time) (bool, int) {
	if capacity <= 0 || refillPerMinute <= 0 {
		return false, 1
	}
	counter, exists := counters[key]
	if !exists {
		counter = weightedCounter{}
	}
	counter = refillReportTokens(counter, capacity, refillPerMinute, now)
	allowed := counter.count >= reportTokenUnit
	retry := 1
	if allowed {
		counter.count -= reportTokenUnit
	} else {
		deficit := reportTokenUnit - counter.count
		retry = int((deficit*60 + int64(refillPerMinute)*reportTokenUnit - 1) / (int64(refillPerMinute) * reportTokenUnit))
		if retry < 1 {
			retry = 1
		}
	}
	counter.windowStart = now.Unix()
	counters[key] = counter
	return allowed, retry
}

func refillReportTokens(counter weightedCounter, capacity, refillPerMinute int, now time.Time) weightedCounter {
	nowMS := now.UnixMilli()
	capMicro := int64(capacity) * reportTokenUnit
	if counter.windowStart == 0 {
		counter.count = capMicro
		counter.prevCount = nowMS
	}
	if nowMS > counter.prevCount {
		refill := (nowMS - counter.prevCount) * int64(refillPerMinute) * reportTokenUnit / 60000
		counter.count += refill
		if counter.count >= capMicro {
			counter.count = capMicro
			counter.prevCount = nowMS
		} else if refill > 0 {
			counter.prevCount += refill * 60000 / (int64(refillPerMinute) * reportTokenUnit)
		}
	}
	return counter
}

func (l *reportLimiter) persistenceLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer close(l.done)
	for {
		select {
		case <-ticker.C:
			l.mu.Lock()
			dbReady := l.dbReady
			l.mu.Unlock()
			if !dbReady {
				if err := l.restore(context.Background()); err != nil {
					log.Printf("rate_limit: persisted counter restore retry failed: %v", err)
					continue
				}
			}
			if err := l.flush(context.Background()); err != nil {
				log.Printf("rate_limit: persisted counter flush failed: %v", err)
			}
		case <-l.stop:
			return
		}
	}
}

func (l *reportLimiter) restore(ctx context.Context) error {
	stored, err := db.LoadRateLimitCounters(ctx, l.store)
	if err != nil {
		return err
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, counter := range stored {
		if now.Unix()-counter.WindowStart >= int64((48 * time.Hour).Seconds()) {
			continue
		}
		current, ok := l.counters[counter.Key]
		if !ok || counter.WindowStart > current.windowStart || counter.WindowStart == current.windowStart && counter.Count > current.count {
			restored := weightedCounter{count: counter.Count, prevCount: counter.PrevCount, windowStart: counter.WindowStart}
			l.counters[counter.Key] = refillReportTokens(restored, l.capacity, l.perMinute, now)
		}
	}
	l.dbReady = true
	return nil
}

func (l *reportLimiter) flush(ctx context.Context) error {
	if l.store == nil {
		return nil
	}
	l.mu.Lock()
	counters := make([]db.RateLimitCounter, 0, len(l.dirty))
	for key := range l.dirty {
		counter, ok := l.counters[key]
		if !ok {
			continue
		}
		counters = append(counters, db.RateLimitCounter{Key: key, Count: counter.count, PrevCount: counter.prevCount, WindowStart: counter.windowStart})
	}
	l.mu.Unlock()
	return db.SaveRateLimitCounters(ctx, l.store, counters)
}

func (l *reportLimiter) stopPersistence(ctx context.Context) error {
	if l.stop == nil {
		return nil
	}
	l.stopOnce.Do(func() { close(l.stop) })
	select {
	case <-l.done:
		return l.flush(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}
