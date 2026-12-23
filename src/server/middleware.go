// The PART 12 middleware chain, wired in the exact order specified by
// AI.md PART 5 "Middleware Order": URLNormalize(1) -> RequestID(2) ->
// PathSecurity(3) -> SecurityHeaders(4) -> Allowlist(5) -> Blocklist(6) ->
// RateLimit(7) -> GeoIP(8) -> Auth(9) -> Logging(10).
//
// Allowlist, configured and downloaded IP/domain blocks, temporary abuse
// blocks, and GeoIP country rules are active middleware stages.
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/blocklist"
	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/geoip"
	"github.com/apimgr/qurvynex/src/metrics"
	"github.com/apimgr/qurvynex/src/notify"
	"github.com/apimgr/qurvynex/src/remotelog"
	"github.com/apimgr/qurvynex/src/security"
)

// deps bundles the shared state every middleware needs, built once by
// New() and closed over by each middleware function.
type deps struct {
	runtimeConfig   *brandingStateStore
	activeRequests  *activeRequestLimiter
	sqlDB           db.Handle
	tokenCache      cache.Cache
	store           *db.Store
	resolver        *ProxyResolver
	rateLimiter     *RateLimiter
	stats           *Stats
	audit           *applog.AuditLogger
	access          *applog.Logger
	serverLog       *applog.Logger
	errorLog        *applog.Logger
	securityLog     *applog.Logger
	securityFormat  string
	remoteLogs      *remotelog.RemoteLogs
	accessLogFormat string
	errorLogFormat  string
	errorLogSecrets []string
	operatorTok     string
	operatorTokenMu sync.RWMutex
	tokenKey        []byte
	secretKeys      *security.SecretKeyring
	cors            config.CORS
	csrf            config.CSRF
	geo             *geoip.Manager
	geoCfg          config.GeoIP
	// metrics is nil when server.metrics.enabled is false — every metrics
	// call site below checks for nil first.
	metrics *metrics.Metrics

	// The PART 11 security stages. cfgHeaders drives Sec-Fetch validation,
	// headers renders the full response-header matrix, privacy handles the
	// DNT/GPC signals, and allowlist/blocks/abuse back stages 5 and 6.
	cfgHeaders config.Headers
	headers    *headerDeps
	privacy    *privacyDeps
	allowlist  *AllowlistLookup
	blocks     *BlockStore
	blocklists *blocklist.Manager
	abuse      *AbuseDetector

	// notifier raises the AI.md PART 17 `security_alert` email event when
	// abuse detection blocks an IP. Nil-safe: every notify.Notifier method
	// is inert on a nil receiver.
	notifier *notify.Notifier

	// i18n is the operator's `server.i18n` block, used by
	// languageMiddleware to resolve every request's language.
	i18n config.I18N
}

func (d *deps) operatorToken() string {
	d.operatorTokenMu.RLock()
	defer d.operatorTokenMu.RUnlock()
	return d.operatorTok
}

func (d *deps) setOperatorToken(token string) {
	d.operatorTokenMu.Lock()
	d.operatorTok = token
	d.operatorTokenMu.Unlock()
}

const csrfCookieName = "csrf_token"
const csrfHeaderName = "X-CSRF-Token"

func (d *deps) currentConfig() *config.Config {
	if d.runtimeConfig != nil {
		if current := d.runtimeConfig.load(nil); current != nil && current.Config != nil {
			return current.Config
		}
	}
	return nil
}

// setupMiddleware wraps handler with the full PART 12 chain, per AI.md
// PART 5 "Middleware Order". Wrapping order is reversed from execution
// order: the last middleware applied here runs first.
func (d *deps) setupMiddleware(handler http.Handler) http.Handler {
	handler = databaseMaintenanceMiddleware(d.store)(handler)
	handler = d.languageMiddleware(handler)
	handler = d.corsMiddleware(handler)
	// 10. Authenticate the request.
	handler = d.authMiddleware(handler)
	// 9. Apply country blocking.
	handler = d.geoIPMiddleware(handler)
	// 8. Apply request rate limits.
	handler = d.rateLimitMiddleware(handler)
	// 7. Check IP and domain blocklists.
	handler = d.blocklistMiddleware(handler)
	// 6. Mark allowlisted requests.
	handler = d.allowlistMiddleware(handler)
	// Saturated active work is shed after the outer request/security headers
	// are installed and before database, cache, or feature handlers run.
	if d.activeRequests == nil {
		d.activeRequests = newActiveRequestLimiter(max(32, min(4096, runtime.NumCPU()*64)))
	}
	handler = d.activeRequests.middleware(handler)
	// Keep CORS headers on overload responses. This outer pass runs after
	// security headers and before the limiter; the normal CORS stage remains
	// in the numbered middleware chain for requests that reach it.
	handler = d.corsMiddleware(handler)
	// The privacy signal stage sits immediately inside SecurityHeaders so
	// the GPC opt-out flag is on the context before any handler decides
	// whether to set a non-essential cookie.
	handler = d.privacy.privacySignalMiddleware(handler)
	// Onion-Location sits directly inside SecurityHeaders because it is a
	// security header in everything but name, and because it must wrap the
	// response writer to see the status and Content-Type the handler chose
	// (AI.md PART 31 "Onion-Location Advertisement").
	handler = d.headers.onionLocationMiddleware(handler)
	// 5. Add response security headers.
	handler = d.headers.securityHeadersMiddleware(handler)
	// 4. Validate paths and block traversal.
	handler = pathSecurityMiddleware(handler)
	// Recover panics from path validation and request handlers.
	handler = d.recoveryMiddleware(handler)
	// 3. Normalize URLs before path validation and routing.
	handler = urlNormalizeMiddleware(handler)
	// 2. Log every response, including redirects and middleware rejections.
	handler = d.loggingMiddleware(handler)
	handler = d.requestErrorLoggingMiddleware(handler)
	// 1. Attach the request ID so every response and log entry carries it.
	handler = requestIDMiddleware(handler)
	return handler
}

func (d *deps) recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err := apperr.Wrap(apperr.CodeServerError, fmt.Errorf("panic recovered: %v", recovered))
				if responseStarted(w) {
					logRequestError(r, err)
					return
				}
				sendError(w, r, err)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func responseStarted(w http.ResponseWriter) bool {
	for w != nil {
		if recorder, ok := w.(*statusRecorder); ok {
			return recorder.wrote
		}
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = unwrapper.Unwrap()
	}
	return false
}

func (d *deps) requestErrorLoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), ctxKeyErrorLogState, &requestErrorLogState{})
		ctx = withRequestErrorLogger(ctx, d.logRequestError)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type errorLogRecord struct {
	Time       string `json:"time"`
	Level      string `json:"level"`
	Message    string `json:"msg"`
	Error      string `json:"error"`
	RequestID  string `json:"request_id"`
	HTTPStatus int    `json:"http_status"`
	Internal   string `json:"internal,omitempty"`
	Path       string `json:"path"`
	Method     string `json:"method"`
	IP         string `json:"ip"`
}

func (d *deps) logRequestError(r *http.Request, err *apperr.AppError) {
	if d == nil || d.errorLog == nil || r == nil || err == nil {
		return
	}
	if state, ok := r.Context().Value(ctxKeyErrorLogState).(*requestErrorLogState); ok {
		state.logged.Store(true)
	}
	status := err.HTTPStatus
	if status == 0 {
		status = apperr.MapCodeToHTTPStatus(err.Code)
	}
	requestID := RequestIDFromContext(r.Context())
	if requestID == "" {
		requestID = err.RequestID
	}
	if requestID == "" {
		requestID = r.Header.Get("X-Request-ID")
	}
	internal := ""
	message := err.Message
	if err.Internal != nil {
		internal = err.Internal.Error()
	}
	cfg := d.currentConfig()
	secrets := append(append([]string(nil), d.errorLogSecrets...), remotelog.ConfiguredSecrets(cfg)...)
	for _, secret := range secrets {
		if secret != "" {
			internal = strings.ReplaceAll(internal, secret, "[REDACTED]")
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	if token := ExtractToken(r); token != "" {
		internal = strings.ReplaceAll(internal, token, "[REDACTED]")
		message = strings.ReplaceAll(message, token, "[REDACTED]")
	}
	if token := d.operatorToken(); token != "" {
		internal = strings.ReplaceAll(internal, token, "[REDACTED]")
		message = strings.ReplaceAll(message, token, "[REDACTED]")
	}
	ip := ""
	if d.resolver != nil {
		ip = d.resolver.ResolveClientIP(r)
	}
	level := applog.LevelWarn
	levelName := "WARN"
	if status >= http.StatusInternalServerError {
		level, levelName = applog.LevelError, "ERROR"
	} else if status < http.StatusBadRequest {
		return
	}
	record := errorLogRecord{
		Time: time.Now().UTC().Format(time.RFC3339), Level: levelName,
		Message: message, Error: string(err.Code), RequestID: requestID,
		HTTPStatus: status, Internal: internal, Path: r.URL.Path,
		Method: r.Method, IP: ip,
	}
	line := ""
	if strings.EqualFold(d.errorLogFormat, "json") {
		encoded, encodeErr := json.Marshal(record)
		if encodeErr != nil {
			return
		}
		line = string(encoded) + "\n"
	} else {
		message := record.Message +
			" error=" + strconv.QuoteToASCII(record.Error) +
			" request_id=" + strconv.QuoteToASCII(record.RequestID) +
			" http_status=" + strconv.Itoa(record.HTTPStatus) +
			" internal=" + strconv.QuoteToASCII(record.Internal) +
			" path=" + strconv.QuoteToASCII(record.Path) +
			" method=" + strconv.QuoteToASCII(record.Method) +
			" ip=" + strconv.QuoteToASCII(record.IP)
		line = applog.FormatText(time.Now().UTC(), levelName, message)
	}
	_ = d.errorLog.WriteLine(level, line)
}

func databaseMaintenanceMiddleware(store *db.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			schemaFailed := db.SchemaMigrationDegraded()
			offline := store != nil && store.Offline()
			if (!schemaFailed && !offline) || maintenanceHealthPath(r.URL.Path) || maintenanceStaticPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			if store != nil && store.Syncing() && r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Retry-After", "5")
				w.Header().Set("X-Maintenance-Mode", "true")
				w.Header().Set("X-Maintenance-Reason", "database_sync")
				if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
					w.Header().Set("Content-Type", "application/json")
					sendError(w, r, apperr.New(apperr.CodeMaintenance).WithDetails(map[string]any{"reason": "database_sync"}))
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("Server is synchronizing the database mirror. Retry shortly.\n"))
				return
			}
			if !schemaFailed && store.CacheUsable() && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !maintenanceSecretPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Retry-After", "30")
			w.Header().Set("X-Maintenance-Mode", "true")
			reason := "database_connection"
			message := "Server is in maintenance mode while the database reconnects.\n"
			if schemaFailed {
				reason = "database_schema_migration"
				message = "Server is in maintenance mode while a database schema migration is unresolved.\n"
			}
			w.Header().Set("X-Maintenance-Reason", reason)
			if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
				w.Header().Set("Content-Type", "application/json")
				sendError(w, r, apperr.New(apperr.CodeMaintenance).WithDetails(map[string]any{
					"reason": reason, "self_healing": !schemaFailed,
				}))
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(message))
		})
	}
}

func maintenanceHealthPath(path string) bool {
	for _, allowed := range []string{"/healthz", "/server/healthz", "/api/healthz", "/api/v1/server/healthz"} {
		if path == allowed || path == allowed+".txt" {
			return true
		}
	}
	return false
}

func maintenanceStaticPath(path string) bool {
	return strings.HasPrefix(path, "/static/")
}

func maintenanceSecretPath(path string) bool {
	for _, segment := range []string{"/preferences", "/security/report", "/tokens", "/auth", "/ccpa", "/contact"} {
		if strings.Contains(path, segment) {
			return true
		}
	}
	return false
}

// repeatedSlashes matches two or more consecutive "/" for URLNormalize.
var repeatedSlashes = regexp.MustCompile(`/{2,}`)

// urlNormalizeMiddleware collapses repeated slashes and strips a trailing
// slash (execution position 3), per AI.md PART 5 "Middleware Order" and
// PART 16 "URL Normalization Middleware": the root path and paths that look
// like a static file (contain a "." in the final segment) are exempt from
// trailing-slash stripping. A redirect preserves the query string and uses
// 301 (permanent), matching the spec's canonicalization intent.
func urlNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		originalPath := p
		if strings.Contains(p, "//") {
			cleaned := repeatedSlashes.ReplaceAllString(p, "/")
			if cleaned != "/" && strings.HasSuffix(p, "/") && !strings.HasSuffix(cleaned, "/") {
				cleaned += "/"
			}
			p = cleaned
		}

		if p != "/" && strings.HasSuffix(p, "/") {
			trimmed := strings.TrimRight(p, "/")
			if trimmed == "" {
				trimmed = "/"
			}
			last := trimmed
			if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
				last = trimmed[idx+1:]
			}
			if !strings.Contains(last, ".") {
				dest := trimmed
				if r.URL.RawQuery != "" {
					dest += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, dest, http.StatusMovedPermanently)
				return
			}
			p = trimmed
		}
		if strings.HasSuffix(p, ".txt") && p != "/robots.txt" && p != "/llms.txt" && !strings.HasPrefix(p, "/static/") && !strings.HasPrefix(p, "/.well-known/") {
			p = strings.TrimSuffix(p, ".txt")
		}

		r.URL.Path = p
		if originalPath != p {
			r = r.WithContext(context.WithValue(r.Context(), ctxKeyOriginalPath, originalPath))
		}
		next.ServeHTTP(w, r)
	})
}

// csrfMiddleware implements the double-submit-cookie CSRF pattern, per
// AI.md PART 16 "CSRF Protection". State-changing requests (POST/PUT/PATCH/
// DELETE) authenticated with a bearer/API token (never carried by a
// browser form) bypass the check, as do GET/HEAD/OPTIONS, WebSocket
// upgrades, and configured/explicit exempt paths.
func (d *deps) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !frontendRequestPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		csrf := d.currentCSRFConfig()
		if !csrf.Enabled {
			next.ServeHTTP(w, r)
			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			if d.store == nil || !d.store.Offline() {
				ensureCSRFCookie(w, r, csrf, d.resolver, d.secretKeys)
			}
			next.ServeHTTP(w, r)
			return
		}

		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			next.ServeHTTP(w, r)
			return
		}
		if ExtractToken(r) != "" {
			// Bearer/API-token auth never carries the CSRF cookie; a
			// forged cross-site request can't read/send it either.
			next.ServeHTTP(w, r)
			return
		}
		for _, p := range csrf.ExemptPaths {
			if p != "" && strings.HasPrefix(r.URL.Path, p) {
				next.ServeHTTP(w, r)
				return
			}
		}

		cookie, err := r.Cookie(csrfCookieName)
		if err != nil || cookie.Value == "" {
			d.logCSRFFailure(r, "missing cookie")
			sendError(w, r, apperr.New(apperr.CodeCSRFFailed))
			return
		}
		if stateChangingFormPost(r) {
			body, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				sendError(w, r, requestBodyDecodeError(readErr))
				return
			}
			bodyHash := sha256.Sum256(body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			r = r.WithContext(context.WithValue(r.Context(), formSubmissionBodyHashContextKey{}, bodyHash))
		}

		submitted := r.Header.Get(csrfHeaderName)
		if submitted == "" {
			submitted = r.FormValue("csrf_token")
		}
		if submitted == "" || subtle.ConstantTimeCompare([]byte(submitted), []byte(cookie.Value)) != 1 || !validCSRFCookie(cookie.Value, ownerCookieValue(r), d.secretKeys) {
			d.logCSRFFailure(r, "token mismatch")
			sendError(w, r, apperr.New(apperr.CodeCSRFFailed))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (d *deps) currentCSRFConfig() config.CSRF {
	if cfg := d.currentConfig(); cfg != nil {
		return cfg.Web.CSRF
	}
	return d.csrf
}

func frontendRequestPath(path string) bool {
	for _, prefix := range []string{
		"/api/", "/cli/", "/metrics/", "/server/metrics/", "/.well-known/",
		"/static/", "/assets/",
	} {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	for _, exact := range []string{
		"/api", "/cli", "/metrics", "/server/metrics", "/mcp", "/healthz",
		"/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml", "/atom.xml",
		"/favicon.ico", "/manifest.json", "/browserconfig.xml", "/sw.js", "/service-worker.js",
		"/server/tracking.js",
	} {
		if path == exact {
			return false
		}
	}
	for _, suffix := range []string{".css", ".js", ".json", ".svg", ".png", ".jpg", ".ico", ".xml", ".woff", ".woff2", ".webmanifest"} {
		if strings.HasSuffix(strings.ToLower(path), suffix) {
			return false
		}
	}
	return true
}

func (d *deps) logCSRFFailure(r *http.Request, reason string) {
	if d.access == nil {
		return
	}
	_ = d.access.WriteLine(applog.LevelWarn, "csrf_failure ip="+d.resolver.ResolveClientIP(r)+
		" path="+r.URL.Path+" reason="+reason)
}

// ensureCSRFCookie issues a csrf_token cookie on a safe (GET/HEAD/OPTIONS)
// request if one isn't already set, so a subsequent form POST/JS request on
// the same origin has a token to submit. SameSite=Strict and NOT HttpOnly
// (JS needs to read it to set the request header) per AI.md PART 16.
func ensureCSRFCookie(w http.ResponseWriter, r *http.Request, csrf config.CSRF, resolver *ProxyResolver, keys *security.SecretKeyring) {
	if requestWasHEAD(r) {
		return
	}
	current, _ := keys.CSRFKeys()
	if cookie, err := r.Cookie(csrfCookieName); err == nil && validCSRFCookie(cookie.Value, ownerCookieValue(r), keys) {
		return
	}
	if len(current) == 0 {
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return
	}
	token := signCSRFCookie(current, ownerCookieValue(r), buf)

	// AI.md PART 31 "Tor HTTP Semantics" keeps the Secure flag on for
	// overlay requests: a `.onion` is a W3C potentially-trustworthy origin,
	// so `secure: auto` treats it as a secure context even though the
	// request itself is plain http://.
	secure := csrf.Secure == "true" || (csrf.Secure == "auto" && (r.TLS != nil || resolver.IsOverlay(r)))
	issued := &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		SameSite: http.SameSiteStrictMode,
		Secure:   secure,
		HttpOnly: false,
	}
	http.SetCookie(w, issued)
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != csrfCookieName {
			r.AddCookie(cookie)
		}
	}
	r.AddCookie(issued)
}

func signCSRFCookie(key []byte, owner string, nonce []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("csrf-v1\x00"))
	writeCSRFField(mac, []byte(owner))
	writeCSRFField(mac, nonce)
	return base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), nonce...), mac.Sum(nil)...))
}

func validCSRFCookie(token, owner string, keys *security.SecretKeyring) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 64 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return false
	}
	nonce, provided := decoded[:32], decoded[32:]
	current, previous := keys.CSRFKeys()
	for _, key := range [][]byte{current, previous} {
		if len(key) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte("csrf-v1\x00"))
		writeCSRFField(mac, []byte(owner))
		writeCSRFField(mac, nonce)
		if subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1 {
			return true
		}
	}
	return false
}

func writeCSRFField(mac hash.Hash, value []byte) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(value)))
	_, _ = mac.Write(size[:])
	_, _ = mac.Write(value)
}

func ownerCookieValue(r *http.Request) string {
	if cookie, ok := ownerTokenCookie(r); ok {
		return cookie.Value
	}
	return ""
}

// corsMiddleware sets frontend CORS headers per AI.md PART 16 "CORS".
// Access-Control-Allow-Origin is never "*" when credentials are allowed;
// Allow-Headers enumerates the exact header set AuthMiddleware/ExtractToken
// accept, never a wildcard.
func (d *deps) corsMiddleware(next http.Handler) http.Handler {
	allowHeaders := "Content-Type, Accept, X-Requested-With, Authorization, " +
		"X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cors := d.cors
		if cfg := d.currentConfig(); cfg != nil {
			cors = cfg.Web.CORS
		}
		origin := r.Header.Get("Origin")
		if origin != "" {
			h := w.Header()
			allowed, explicit := corsOriginAllowed(cors, d.resolver, r, origin)
			if allowed {
				if explicit {
					h.Set("Access-Control-Allow-Origin", origin)
					h.Set("Vary", "Origin")
					h.Set("Access-Control-Allow-Credentials", "true")
				} else {
					h.Set("Access-Control-Allow-Origin", "*")
				}
				h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", allowHeaders)
				h.Set("Access-Control-Max-Age", strconv.Itoa(86400))
			}
		}

		if r.Method == http.MethodOptions && origin != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func corsOriginAllowed(cors config.CORS, resolver *ProxyResolver, r *http.Request, origin string) (allowed, explicit bool) {
	policy := strings.TrimSpace(cors.Policy)
	if policy == "*" || (policy == "" && !cors.HasPolicy) {
		if len(cors.AllowedOrigins) == 0 {
			return true, false
		}
		return originAllowed(cors, origin)
	}
	if policy == "" {
		return false, false
	}
	var explicitOrigins []string
	allowFQDN, allowRemote := false, false
	for _, item := range strings.Split(policy, ",") {
		switch item = strings.TrimSpace(item); item {
		case "fqdn":
			allowFQDN = true
		case "remote":
			allowRemote = true
		case "*":
			return true, false
		case "":
			return false, false
		default:
			explicitOrigins = append(explicitOrigins, item)
		}
	}
	if allowed, _ := originAllowed(config.CORS{AllowedOrigins: explicitOrigins}, origin); allowed {
		return true, true
	}
	if resolver != nil {
		if allowRemote && resolver.IsLearnedCORSOrigin(origin) {
			return true, true
		}
		if allowFQDN {
			_, err := url.Parse(origin)
			if err == nil {
				for _, domain := range resolver.ConfiguredDomains() {
					if strings.EqualFold("https://"+domain, origin) {
						return true, true
					}
				}
				proto, resolvedHost, port := resolver.GetURLVars(r)
				if port != "" && port != "80" && port != "443" {
					resolvedHost += ":" + port
				}
				if resolvedHost != "" && strings.EqualFold(proto+"://"+resolvedHost, origin) {
					return true, true
				}
			}
		}
	}
	return false, false
}

// originAllowed reports whether origin may receive CORS headers, and
// whether the match was an explicit origin (vs. the "*" wildcard) — an
// explicit match is required before Allow-Credentials can ever be set.
func originAllowed(cors config.CORS, origin string) (allowed, explicit bool) {
	if len(cors.AllowedOrigins) == 0 {
		return true, false
	}
	for _, o := range cors.AllowedOrigins {
		if o == "*" {
			return true, false
		}
		if strings.EqualFold(o, origin) {
			return true, true
		}
	}
	return false, false
}

// requestIDMiddleware attaches a request ID (execution position 1), per
// AI.md PART 8 "Request ID Handling": use the client/upstream-supplied
// X-Request-ID / X-Correlation-ID / X-Trace-ID if present and a valid
// UUID, otherwise generate a new UUID v4.
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = r.Header.Get("X-Correlation-ID")
		}
		if requestID == "" {
			requestID = r.Header.Get("X-Trace-ID")
		}
		if requestID == "" || uuid.Validate(requestID) != nil {
			requestID = uuid.New().String()
		}

		w.Header().Set("X-Request-ID", requestID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// pathSecurityMiddleware normalizes paths and blocks traversal attempts
// (execution position 4), per AI.md PART 5 "HTTP Request Path Middleware".
func pathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = r.URL.Path
		}

		if strings.Contains(original, "..") ||
			strings.Contains(rawPath, "..") ||
			strings.Contains(strings.ToLower(rawPath), "%2e") {
			sendError(w, r, apperr.New(apperr.CodeBadRequest))
			return
		}

		cleaned := path.Clean(original)
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		r.URL.Path = cleaned

		next.ServeHTTP(w, r)
	})
}

// rateLimitMiddleware enforces the per-IP sliding-window limits
// (execution position 7), per AI.md PART 12 "Rate Limiting". Allowlisted
// requests bypass rate limiting.
func (d *deps) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}

		ip := d.resolver.ResolveClientIP(r)
		class := classify(r.Method, r.URL.Path)
		token := ExtractToken(r)
		identity, ownerIdentity, failedAuth := d.rateLimitIdentities(r.Context(), ip, token)
		ipFlood, tokenAbuse := d.abuse.Record(ip, identity, class, time.Now())
		if ipFlood && d.blocks != nil {
			now := time.Now()
			if err := d.blocks.BlockTemporarily(ip, "request flood", d.abuse.BlockDuration(), now); err != nil && d.errorLog != nil {
				_ = d.errorLog.WriteLine(applog.LevelError, "security: persist temporary IP block failed\n")
			}
			if d.audit != nil {
				_ = d.audit.Write(applog.Entry{Event: "abuse.request_flood", Category: "security", Severity: applog.SeverityWarn,
					Actor: abuseAuditActor(identity, ownerIdentity, ip, token, d.operatorToken()), Details: map[string]any{"endpoint_class": class.String(), "duration": "1h"}, Result: applog.ResultFailure})
			}
			d.notifyAbuseBlock(ip, now)
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}
		if tokenAbuse {
			if d.audit != nil {
				_ = d.audit.Write(applog.Entry{Event: "security.suspicious_activity", Category: "security", Severity: applog.SeverityWarn,
					Actor: abuseAuditActor(identity, ownerIdentity, ip, token, d.operatorToken()), Details: map[string]any{"activity_type": "api_abuse", "details": "valid token exceeded its endpoint-class threshold", "endpoint_class": class.String()}, Result: applog.ResultFailure})
			}
			_ = d.notifier.Send(notify.EventSecurityAlert, map[string]string{"event": "API token abuse detected", "details": "A valid API token exceeded the abuse threshold for its endpoint class."})
		}
		if d.sqlDB != nil && strictRateLimitPath(r.URL.Path, r.Method) && token == "" && !strings.HasPrefix(r.URL.Path, "/api/") {
			if cookie, ok := ownerTokenCookie(r); ok {
				if security.CompareServerToken(cookie.Value, d.operatorToken()) {
					ownerIdentity = "owner:system"
				} else if cookieOwner, err := db.LookupTokenForRateLimit(r.Context(), d.sqlDB, cookie.Value); err == nil && cookieOwner.Kind == "primary" {
					ownerIdentity = "owner:" + cookieOwner.OwnerID
				}
			}
		}
		allowed, retryAfter := d.rateLimiter.AllowIdentity(identity, class)
		authAllowed, authRetry := d.rateLimiter.AllowAuthFailure(ip, failedAuth)
		if !authAllowed {
			allowed = false
			if authRetry > retryAfter {
				retryAfter = authRetry
			}
		}
		if strictRateLimitPath(r.URL.Path, r.Method) {
			strictAllowed, strictRetry := d.rateLimiter.AllowStrict(ownerIdentity)
			if !strictAllowed {
				allowed = false
				if strictRetry > retryAfter {
					retryAfter = strictRetry
				}
			}
		}
		if !allowed {
			if d.securityLog != nil {
				_ = d.securityLog.WriteLine(applog.LevelWarn, applog.FormatSecurity(d.securityFormat, time.Now(), "security.rate_limit_exceeded", ip, ""))
			}
			if d.metrics != nil {
				d.metrics.RateLimitRequestsTotal.WithLabelValues(class.String(), "limited").Inc()
				d.metrics.RateLimitBlockedTotal.WithLabelValues(class.String()).Inc()
			}
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			sendError(w, r, apperr.New(apperr.CodeRateLimited))
			return
		}
		if d.metrics != nil {
			d.metrics.RateLimitRequestsTotal.WithLabelValues(class.String(), "allowed").Inc()
		}
		next.ServeHTTP(w, r)
	})
}

func abuseAuditActor(identity, ownerIdentity, ip, token, operatorToken string) applog.Actor {
	actor := applog.Actor{Type: "anonymous", IP: ip}
	if strings.HasPrefix(ownerIdentity, "owner:") {
		actor.Type = "owner"
		actor.ID = strings.TrimPrefix(ownerIdentity, "owner:")
		return actor
	}
	if strings.HasPrefix(identity, "token:") && security.CompareServerToken(token, operatorToken) {
		actor.Type = "operator"
	}
	return actor
}

func (d *deps) rateLimitIdentities(ctx context.Context, ip, raw string) (identity, ownerIdentity string, failedAuth bool) {
	identity = "ip:" + ip
	ownerIdentity = identity
	if raw == "" {
		return identity, ownerIdentity, false
	}
	if strings.HasPrefix(raw, "adm_") && security.CompareServerToken(raw, d.operatorToken()) {
		identity = "token:" + security.HashToken(raw)
		return identity, identity, false
	}
	tokenHash := security.HashToken(raw)
	cacheKey := ownerTokenLookupCacheKey(tokenHash)
	if d.tokenCache != nil {
		if cached, ok := d.tokenCache.Get(ctx, cacheKey); ok {
			if value, valid := cached.(map[string]any); valid {
				ownerID, ownerOK := value["owner_id"].(string)
				expiresAt, expiryOK := value["expires_at"].(float64)
				if ownerOK && ownerID != "" && expiryOK && (expiresAt == 0 || float64(time.Now().Unix()) < expiresAt) {
					return "token:" + tokenHash, "owner:" + ownerID, false
				}
				d.tokenCache.Delete(ctx, cacheKey)
			}
		}
	}
	if d.sqlDB == nil {
		return identity, ownerIdentity, true
	}
	token, err := db.LookupTokenForRateLimit(ctx, d.sqlDB, raw)
	if err != nil {
		return identity, ownerIdentity, true
	}
	identity = "token:" + tokenHash
	ownerIdentity = "owner:" + token.OwnerID
	if d.tokenCache != nil {
		var expiresAt int64
		ttl := cache.TTLTokenOwnerLookup
		if token.ExpiresAt != nil {
			expiresAt = token.ExpiresAt.Unix()
			if remaining := time.Until(*token.ExpiresAt); remaining < ttl {
				ttl = remaining
			}
		}
		if ttl > 0 {
			d.tokenCache.Set(ctx, cacheKey, map[string]any{"owner_id": token.OwnerID, "expires_at": float64(expiresAt)}, ttl)
		}
	}
	return identity, ownerIdentity, false
}

func strictRateLimitPath(path, method string) bool {
	if method != http.MethodPost && method != http.MethodDelete {
		return false
	}
	for _, suffix := range []string{
		"/server/preferences/token/create",
		"/server/preferences/token/restore",
		"/server/preferences/token/reveal",
		"/server/preferences/token/rotate",
		"/server/preferences/token/revoke",
		"/server/preferences/tokens",
		"/server/preferences/tokens/primary",
		"/server/preferences/tokens/primary/reveal",
		"/server/preferences/tokens/primary/rotate",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	if strings.HasPrefix(path, "/api/") && strings.Contains(path, "/server/preferences/tokens/") && (strings.HasSuffix(path, "/reveal") || strings.HasSuffix(path, "/rotate")) {
		return true
	}
	return false
}

// geoIPMiddleware evaluates country-blocking rules (execution position 8),
// per AI.md PART 19 "Configuration" — "Country blocking behavior". Per the
// NON-NEGOTIABLE risk-signal rule (AI.md PART 19 "GeoIP Is a Risk Signal —
// Never the Sole Access Gate"): allowlisted requests, requests with no
// resolvable country (fail-open), and a nil/disabled Manager all pass
// through untouched. This stage never substitutes for rate limiting or
// auth, which still run in their own slots regardless of the outcome here.
func (d *deps) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		if d.resolver != nil && d.resolver.OverlayOf(r) == OverlayTor {
			if strings.EqualFold(d.geoCfg.TorBehavior, "deny") {
				d.logGeoIPDenial(r, "tor", "")
				sendError(w, r, apperr.New(apperr.CodeForbidden))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if d.resolver == nil {
			next.ServeHTTP(w, r)
			return
		}
		ip := net.ParseIP(d.resolver.ResolveClientIP(r))
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || d.geo == nil || !d.geo.CountryAvailable() {
			next.ServeHTTP(w, r)
			return
		}
		result := d.geo.Lookup(ip)
		if result.CountryCode == "" {
			if strings.EqualFold(d.geoCfg.UnknownBehavior, "deny") {
				d.logGeoIPDenial(r, "unknown", d.resolver.ResolveClientIP(r))
				sendError(w, r, apperr.New(apperr.CodeForbidden))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if geoip.IsBlocked(result.CountryCode, d.geoCfg.DenyCountries, d.geoCfg.AllowCountries) {
			d.logGeoIPDenial(r, strings.ToLower(result.CountryCode), d.resolver.ResolveClientIP(r))
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *deps) logGeoIPDenial(r *http.Request, selector, sourceIP string) {
	if d.access == nil {
		return
	}
	if sourceIP == "" && d.resolver != nil {
		sourceIP = d.resolver.ResolveClientIP(r)
	}
	_ = d.access.WriteLine(applog.LevelWarn, fmt.Sprintf("geoip_policy_denied selector=%q source_ip=%q", selector, sourceIP))
}

// authMiddleware extracts and validates an operator token (execution
// position 9), per AI.md PART 8 "Auth Token Headers" and PART 11 "server
// token routes". It never blocks a request itself — no protected routes
// exist yet in this skeleton — it only attaches ctxKeyOperator for
// handlers/future middleware to consult.
func (d *deps) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		token := ExtractToken(r)
		isOperator := security.CompareServerToken(token, d.operatorToken())
		var ownerToken *db.APIToken
		if token != "" && !isOperator && d.sqlDB != nil {
			if requestWasHEAD(r) {
				ownerToken, _ = db.LookupTokenForRateLimit(r.Context(), d.sqlDB, token)
			} else {
				ownerToken, _ = db.LookupTokenByRaw(r.Context(), d.sqlDB, token, d.tokenKey)
			}
		}
		if d.metrics != nil && token != "" {
			status := "failed"
			if isOperator || ownerToken != nil {
				status = "success"
			}
			d.metrics.AuthAttemptsTotal.WithLabelValues("api_token", status).Inc()
		}
		if token != "" && !isOperator && ownerToken == nil && d.securityLog != nil {
			ip := d.resolver.ResolveClientIP(r)
			_ = d.securityLog.WriteLine(applog.LevelWarn, applog.FormatSecurity(d.securityFormat, time.Now(), "security.auth_failure", ip, "unknown"))
		}
		ctx := context.WithValue(r.Context(), ctxKeyOperator, isOperator)
		if ownerToken != nil {
			ctx = context.WithValue(ctx, authOwnerContextKey{}, ownerToken.OwnerID)
			ctx = context.WithValue(ctx, authTokenContextKey{}, ownerToken)
		}
		if token == "" {
			response := &authResponseBuffer{destination: w, header: make(http.Header), started: started, maxBytes: 64 << 10, padUnauthorizedOnly: true}
			next.ServeHTTP(response, r.WithContext(ctx))
			response.finish()
			return
		}
		response := &authResponseBuffer{destination: w, header: make(http.Header), started: started, maxBytes: 64 << 10}
		next.ServeHTTP(response, r.WithContext(ctx))
		response.finish()
	})
}

type authResponseBuffer struct {
	destination         http.ResponseWriter
	header              http.Header
	status              int
	body                bytes.Buffer
	started             time.Time
	maxBytes            int
	passthrough         bool
	padUnauthorizedOnly bool
}

func (w *authResponseBuffer) Header() http.Header {
	if w.passthrough {
		return w.destination.Header()
	}
	return w.header
}

func (w *authResponseBuffer) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		if status == http.StatusTooManyRequests {
			_ = w.flush()
		}
	}
}

func (w *authResponseBuffer) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.passthrough {
		return w.destination.Write(body)
	}
	if w.body.Len()+len(body) > w.maxBytes {
		if err := w.flush(); err != nil {
			return 0, err
		}
		return w.destination.Write(body)
	}
	return w.body.Write(body)
}

func (w *authResponseBuffer) Unwrap() http.ResponseWriter { return w.destination }

func (w *authResponseBuffer) Flush() { _ = w.FlushError() }

func (w *authResponseBuffer) FlushError() error {
	if err := w.flush(); err != nil {
		return err
	}
	if flusher, ok := w.destination.(http.Flusher); ok {
		flusher.Flush()
		return nil
	}
	return http.ErrNotSupported
}

func (w *authResponseBuffer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if err := w.flush(); err != nil {
		return nil, nil, err
	}
	hijacker, ok := w.destination.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *authResponseBuffer) flush() error {
	if w.passthrough {
		return nil
	}
	for key, values := range w.header {
		destination := w.destination.Header()
		destination.Del(key)
		for _, value := range values {
			destination.Add(key, value)
		}
	}
	if w.status != 0 {
		w.destination.WriteHeader(w.status)
	}
	if w.body.Len() > 0 {
		if _, err := w.destination.Write(w.body.Bytes()); err != nil {
			return err
		}
	}
	w.body.Reset()
	w.passthrough = true
	return nil
}

func (w *authResponseBuffer) finish() {
	shouldPad := !w.padUnauthorizedOnly || w.status == http.StatusUnauthorized
	if !w.passthrough && shouldPad && w.status != http.StatusTooManyRequests {
		if remaining := 100*time.Millisecond - time.Since(w.started); remaining > 0 {
			time.Sleep(remaining)
		}
	}
	_ = w.flush()
}

// ExtractToken returns the auth token carried by req, checking headers in
// the priority order from AI.md PART 8 "Auth Token Headers" (first found
// wins), falling back to the `?token=` query parameter.
func ExtractToken(req *http.Request) string {
	if isMCPPath(req.URL.Path) {
		token, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return ""
		}
		return strings.TrimSpace(token)
	}
	if v := req.Header.Get("Authorization"); v != "" {
		if tok, ok := strings.CutPrefix(v, "Bearer "); ok {
			return strings.TrimSpace(tok)
		}
		return strings.TrimSpace(v)
	}
	for _, h := range []string{"X-API-Key", "API-Key"} {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	for _, h := range []string{"X-Auth-Token", "X-Access-Token"} {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	for _, h := range []string{"X-Token", "Token"} {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(req.URL.Query().Get("token"))
}

// statusRecorder captures the response status/size for access logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
	size   int64
	wrote  bool
}

func (s *statusRecorder) WriteHeader(status int) {
	s.wrote = true
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.wrote = true
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.size += int64(n)
	return n, err
}

// Flush forwards to the wrapped ResponseWriter so streaming responses
// (e.g. server-sent events) are not buffered until the handler returns.
// Without this, wrapping silently strips the http.Flusher capability.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack forwards to the wrapped ResponseWriter so protocol upgrades
// (e.g. WebSocket) still work through the logging middleware.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return h.Hijack()
}

// loggingMiddleware writes one access-log line per request, updates the
// request-statistics collector, and (AI.md PART 20 "Required: HTTP
// Metrics") records http_requests_total/http_request_duration_seconds/
// http_request_size_bytes/http_response_size_bytes/http_active_requests —
// all at execution position 2, after RequestID and before URL normalization,
// so redirects and every middleware rejection are logged.
func (d *deps) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		end := d.stats.BeginRequest()
		defer end()

		if d.metrics != nil {
			method := metrics.NormalizeMethod(r.Method)
			d.metrics.HTTPActiveRequests.Inc()
			defer d.metrics.HTTPActiveRequests.Dec()
			if r.ContentLength > 0 {
				d.metrics.HTTPRequestSizeBytes.WithLabelValues(method, metrics.NormalizePath(r.URL.Path)).Observe(float64(r.ContentLength))
			}
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status >= http.StatusBadRequest && !requestErrorWasLogged(r) {
			d.logRequestError(r, errorForHTTPStatus(rec.status))
		}

		if !isHealthProbe(r) && !isMetricsScrape(r) {
			d.stats.RecordRequest()
		}

		if d.metrics != nil {
			method := metrics.NormalizeMethod(r.Method)
			path := metrics.NormalizePath(r.URL.Path)
			status := strconv.Itoa(rec.status)
			d.metrics.HTTPRequestsTotal.WithLabelValues(method, path, status).Inc()
			d.metrics.HTTPRequestDuration.WithLabelValues(method, path).Observe(time.Since(start).Seconds())
			d.metrics.HTTPResponseSizeBytes.WithLabelValues(method, path).Observe(float64(rec.size))
			if d.resolver != nil && d.resolver.OverlayOf(r) == OverlayTor {
				d.metrics.RecordTorRequest()
			}
		}

		if d.access != nil && (!isHealthProbe(r) || rec.status < 200 || rec.status >= 300) {
			format := d.accessLogFormat
			custom := ""
			entryIP := ""
			if cfg := d.currentConfig(); cfg != nil {
				format = cfg.Server.Logs.Access.Format
				custom = cfg.Server.Logs.Access.Custom
			}
			if d.resolver != nil {
				entryIP = d.resolver.ResolveClientIP(r)
			}
			latency := time.Since(start)
			entry := applog.AccessLogEntry{
				IP:         entryIP,
				Time:       start,
				Method:     r.Method,
				Path:       d.redactAccessValue(r.URL.Path, r),
				Query:      d.redactAccessValue(redactLogQuery(r.URL.RawQuery), r),
				Protocol:   r.Proto,
				Status:     rec.status,
				Size:       rec.size,
				Latency:    formatAccessLatency(latency),
				LatencyMS:  strconv.FormatFloat(float64(latency)/float64(time.Millisecond), 'f', 3, 64),
				Referer:    d.redactAccessValue(redactLogURL(r.Header.Get("Referer")), r),
				UserAgent:  d.redactAccessValue(r.Header.Get("User-Agent"), r),
				FQDN:       d.redactAccessValue(r.Host, r),
				TLSVersion: requestTLSVersion(r),
				Country:    "-",
				ASN:        "-",
				RequestID:  RequestIDFromContext(r.Context()),
				Custom:     custom,
			}
			if format == "custom" && (strings.Contains(custom, "{country}") || strings.Contains(custom, "{asn}")) {
				if parsedIP := net.ParseIP(entryIP); parsedIP != nil && d.geo != nil {
					geo := d.geo.Lookup(parsedIP)
					if geo.CountryCode != "" {
						entry.Country = geo.CountryCode
					}
					if geo.ASN != 0 {
						entry.ASN = strconv.FormatUint(uint64(geo.ASN), 10)
					}
				}
			}
			_ = d.access.WriteLine(applog.LevelInfo, formatAccessLog(format, entry))
		}
	})
}

func errorForHTTPStatus(status int) *apperr.AppError {
	var code apperr.Code
	switch status {
	case http.StatusBadRequest:
		code = apperr.CodeBadRequest
	case http.StatusUnauthorized:
		code = apperr.CodeUnauthorized
	case http.StatusForbidden:
		code = apperr.CodeForbidden
	case http.StatusNotFound:
		code = apperr.CodeNotFound
	case http.StatusMethodNotAllowed:
		code = apperr.CodeMethodNotAllowed
	case http.StatusRequestEntityTooLarge:
		code = apperr.CodeContentTooLarge
	case http.StatusUnsupportedMediaType:
		code = apperr.CodeUnsupportedMediaType
	case http.StatusConflict:
		code = apperr.CodeConflict
	case http.StatusTooManyRequests:
		code = apperr.CodeRateLimited
	case http.StatusServiceUnavailable:
		code = apperr.CodeMaintenance
	default:
		code = apperr.CodeServerError
	}
	return &apperr.AppError{Code: code, Message: http.StatusText(status), HTTPStatus: status}
}

func requestTLSVersion(r *http.Request) string {
	if r == nil || r.TLS == nil {
		return "-"
	}
	return tls.VersionName(r.TLS.Version)
}

func (d *deps) redactAccessValue(value string, r *http.Request) string {
	secrets := append(append([]string(nil), d.errorLogSecrets...), remotelog.ConfiguredSecrets(d.currentConfig())...)
	if token := ExtractToken(r); token != "" {
		secrets = append(secrets, token)
	}
	if token := d.operatorToken(); token != "" {
		secrets = append(secrets, token)
	}
	for _, secret := range secrets {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
		}
	}
	return value
}

func formatAccessLatency(latency time.Duration) string {
	switch {
	case latency >= time.Second:
		return strconv.FormatFloat(float64(latency)/float64(time.Second), 'f', 3, 64) + "s"
	case latency >= time.Millisecond:
		return strconv.FormatFloat(float64(latency)/float64(time.Millisecond), 'f', 3, 64) + "ms"
	default:
		return strconv.FormatInt(latency.Microseconds(), 10) + "us"
	}
}

func redactLogQuery(raw string) string {
	if raw == "" {
		return "-"
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "[invalid]"
	}
	for key := range values {
		switch strings.ToLower(key) {
		case "token", "session", "code", "key", "password", "secret", "auth", "pwd", "api_key", "apikey", "access_token", "refresh_token":
			values[key] = []string{"[REDACTED]"}
		}
	}
	return values.Encode()
}

func redactLogURL(raw string) string {
	if raw == "" {
		return "-"
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "[invalid]"
	}
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
	}
	parsed.RawQuery = redactLogQuery(parsed.RawQuery)
	if parsed.RawQuery == "-" {
		parsed.RawQuery = ""
	}
	return parsed.String()
}

func isMetricsScrape(r *http.Request) bool {
	return r != nil && (r.URL.Path == "/server/metrics" || strings.HasSuffix(r.URL.Path, "/server/metrics"))
}

func formatAccessLog(format string, entry applog.AccessLogEntry) string {
	switch format {
	case "nginx":
		return applog.FormatNginx(entry)
	case "json":
		return applog.FormatAccessJSON(entry)
	case "custom":
		return applog.FormatAccessCustom(entry)
	default:
		return applog.FormatApache(entry)
	}
}

func isHealthProbe(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/server/healthz", "/healthz", "/api/healthz":
		return true
	}
	return strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/server/healthz")
}
