// Server wires the chi router, the PART 12 middleware chain, and the
// PART 13 health endpoints into a *http.Server with graceful shutdown.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/apimgr/shortner/src/apperr"
	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/blocklist"
	"github.com/apimgr/shortner/src/cache"
	"github.com/apimgr/shortner/src/common/i18n"
	"github.com/apimgr/shortner/src/common/netutil"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/fqdn"
	"github.com/apimgr/shortner/src/geoip"
	"github.com/apimgr/shortner/src/health"
	"github.com/apimgr/shortner/src/metrics"
	"github.com/apimgr/shortner/src/mode"
	"github.com/apimgr/shortner/src/notify"
	"github.com/apimgr/shortner/src/paths"
	"github.com/apimgr/shortner/src/remotelog"
	"github.com/apimgr/shortner/src/routecontract"
	"github.com/apimgr/shortner/src/security"
	"github.com/apimgr/shortner/src/swagger"
	"github.com/apimgr/shortner/src/tor"
)

// Server wraps the chi router and the underlying *http.Server.
type Server struct {
	httpServer            *http.Server
	servers               []*http.Server
	portErr               error
	apiRoutes             []registeredAPIRoute
	registeredRoutes      []registeredAPIRoute
	listeners             map[string]net.Listener
	endpoints             []*httpEndpoint
	serveErrors           chan error
	stopped               chan struct{}
	stopOnce              sync.Once
	lifecycleMu           sync.Mutex
	timeoutMu             sync.Mutex
	serverTimeouts        serverTimeouts
	started               bool
	closing               bool
	stats                 *Stats
	blocks                *BlockStore
	reportLimiter         *reportLimiter
	allowlist             *AllowlistLookup
	resolver              *ProxyResolver
	startupScheme         string
	activeRequests        *activeRequestLimiter
	requestBodyLimit      *atomic.Int64
	contactDeps           *frontendDeps
	healthDeps            *healthDeps
	brandingWatcherCancel context.CancelFunc
	brandingWatcherDone   chan struct{}
	brandingState         *brandingStateStore
	dataDir               string
	runtimeDeps           *deps
	torConfigUpdater      interface{ UpdateConfig(config.Tor) error }
	i2pConfigUpdater      interface{ UpdateConfig(config.I2P) error }
	outputLang            string
	binaryName            string
	healthPath            string
	onReady               func()
	// overlayServers tracks the AI.md PART 31 overlay backend listeners
	// (Tor, I2P) started by ServeOverlay so Shutdown can stop them with the
	// clearnet listener rather than leaving onion traffic being served by a
	// server that is otherwise going away.
	overlayMu      sync.Mutex
	overlayServers []*http.Server
}

type serverTimeouts struct {
	read  time.Duration
	write time.Duration
	idle  time.Duration
}

// Options configures New.
type Options struct {
	Config      *config.Config
	BinaryName  string
	OutputLang  string
	DB          db.Handle
	Store       *db.Store
	Cache       cache.Cache
	CacheHealth func(context.Context) string
	// CacheFallback marks an external cache that failed startup and whose
	// rate-limit counters currently use the in-process fallback.
	CacheFallback bool
	Scheduler     SchedulerReporter
	DataDir       string
	CacheDir      string
	AccessLog     *applog.Logger
	ServerLog     *applog.Logger
	ErrorLog      *applog.Logger
	SecurityLog   *applog.Logger
	RemoteLogs    *remotelog.RemoteLogs
	Version       string
	CommitID      string
	BuildDate     string
	StartTime     time.Time
	OnReady       func()
	// TLSConfig, when non-nil, configures HTTPS for the selected listener or
	// the second listener in an HTTP,HTTPS pair. Built via
	// src/certmgr.NewTLSConfig using the FQDN resolved from src/fqdn.
	TLSConfig     *tls.Config
	StartupScheme string
	// BoundListeners contains root-bound sockets for privileged ports. Keys
	// match the configured server Addr and are used after privileges drop.
	BoundListeners    map[string]net.Listener
	ContactConfigPath string
	// HTTPChallengeHandler wraps the normal HTTP handler with ACME HTTP-01
	// challenge handling. It is applied only to the cleartext listener.
	HTTPChallengeHandler func(http.Handler) http.Handler
	// GeoIP is the shared lookup manager for country policy, content
	// restrictions, and click analytics (AI.md PART 19). Missing datasets
	// fail open; production always starts the manager.
	GeoIP           *geoip.Manager
	Blocklists      *blocklist.Manager
	BlockStore      *BlockStore
	Allowlist       *AllowlistLookup
	HealthRegistry  *health.Registry
	DegradedReasons []string
	// Metrics is nil when server.metrics.enabled is false (AI.md PART 20).
	// When set, its handlers are attached to the shared route contract and
	// the middleware chain records HTTP/rate-limit/auth metrics.
	Metrics *metrics.Metrics
	// ConfigDir is the resolved config directory (AI.md PART 4). The PGP
	// public key served at /.well-known/pgp-key.asc lives under it.
	ConfigDir string
	// AuditLog receives the PART 11 security/compliance audit events. May
	// be nil, in which case those events are dropped rather than failing
	// the request.
	AuditLog *applog.AuditLogger
	// InstallSecret is the persisted `installation_secret` used to derive
	// the rotating {security_id} in security.txt (AI.md PART 11). It is a
	// Tier 1 value: never logged, never rendered anywhere but as the HMAC
	// input.
	InstallSecret         string
	PreviousInstallSecret string
	SecretKeys            *security.SecretKeyring
	// Notifier delivers the AI.md PART 17 email events raised from the
	// HTTP layer: the PART 11 security-report maintainer notification and
	// researcher acknowledgment, and the PART 16 contact-form relay. Nil
	// (no working SMTP) means nothing is ever sent — PART 17's "No SMTP =
	// no emails" rule, with no queue and no "would have sent" log line.
	Notifier *notify.Notifier
	// Tor and I2P report the AI.md PART 31 overlay networks to the health
	// endpoint. Either may be nil — Tor disabled or without a binary, or I2P
	// left opt-out — in which case that network reads as disabled and its
	// checks.* entry is omitted entirely.
	Tor TorReporter
	I2P I2PReporter
}

// New builds a Server ready for Start. cfg.Server.Port accepts one port or
// an HTTP,HTTPS pair; request/response limits come from cfg.Server.Limits
// (invalid values were already normalized by config.Validate before this is
// called).
func New(opts Options) *Server {
	cfg := opts.Config
	if opts.BinaryName == "" {
		opts.BinaryName = paths.ProjectName
	}
	if opts.OutputLang == "" {
		opts.OutputLang = cfg.Server.I18N.Language()
	}
	secretKeys := opts.SecretKeys
	if secretKeys == nil {
		cookieKey, _ := security.GenerateSecret(32)
		csrfKey, _ := security.GenerateSecret(32)
		secretKeys = security.NewSecretKeyring(cookieKey, nil, csrfKey, nil)
	}
	stats := NewStats()
	if err := stats.AttachDB(opts.DB); err != nil && opts.AccessLog != nil {
		_ = opts.AccessLog.WriteLine(applog.LevelWarn, "health: request statistics persistence unavailable\n")
	}

	resolver := NewProxyResolver(cfg.Server.TrustedProxies.Additional)
	resolver.ConfigureDomainLearning(cfg.Server.URLDetection, mode.IsAppModeDev(), opts.BinaryName, func(message string) {
		if opts.ServerLog != nil {
			_ = opts.ServerLog.WriteLocalLine(applog.LevelInfo, message+"\n")
		}
	})
	startupHost := resolver.StartupHost(fqdn.GetDisplayHost(opts.BinaryName, mode.IsAppModeDev()))
	startupScheme, startupPort := startupOriginSettings(cfg, opts.StartupScheme)
	resolver.SetStartupOrigin(startupScheme, startupHost, startupPort, cfg.Server.BaseURL)
	allowlist := opts.Allowlist
	if allowlist == nil {
		allowlist = NewAllowlistLookup(cfg.Server.Security.Allowlist)
	}
	blocks := opts.BlockStore
	if blocks == nil {
		blocks = NewBlockStore(cfg.Server.Security.BlockedIPs, opts.AuditLog, opts.DB)
	}
	if err := blocks.LoadError(); err != nil && opts.ErrorLog != nil {
		_ = opts.ErrorLog.WriteLine(applog.LevelError, "security: restore temporary IP blocks failed\n")
	}
	operatorToken := cfg.Server.Token
	if !security.CompareServerToken(operatorToken, operatorToken) {
		operatorToken = ""
	}
	d := &deps{
		sqlDB:           opts.DB,
		tokenCache:      opts.Cache,
		store:           opts.Store,
		resolver:        resolver,
		activeRequests:  newActiveRequestLimiter(cfg.Server.Limits.MaxActiveRequests),
		rateLimiter:     newRateLimiter(cfg.Server.RateLimit, opts.Cache, opts.Metrics, opts.InstallSecret, opts.DB),
		stats:           stats,
		audit:           opts.AuditLog,
		access:          opts.AccessLog,
		serverLog:       opts.ServerLog,
		errorLog:        opts.ErrorLog,
		securityLog:     opts.SecurityLog,
		securityFormat:  cfg.Server.Logs.Security.Format,
		remoteLogs:      opts.RemoteLogs,
		accessLogFormat: cfg.Server.Logs.Access.Format,
		errorLogFormat:  cfg.Server.Logs.Error.Format,
		errorLogSecrets: remotelog.ConfiguredSecrets(cfg),
		operatorTok:     operatorToken,
		secretKeys:      secretKeys,
		cors:            cfg.Web.CORS,
		csrf:            cfg.Web.CSRF,
		geo:             opts.GeoIP,
		geoCfg:          cfg.Server.GeoIP,
		metrics:         opts.Metrics,
		cfgHeaders:      cfg.Web.Headers,
		headers:         newHeaderDeps(cfg, resolver),
		privacy:         &privacyDeps{cfg: cfg, resolver: resolver, audit: opts.AuditLog},
		allowlist:       allowlist,
		blocks:          blocks,
		blocklists:      opts.Blocklists,
		abuse:           NewAbuseDetector(cfg.Server.RateLimit),
		notifier:        opts.Notifier,
		i18n:            cfg.Server.I18N,
	}

	r := chi.NewRouter()
	r.MethodNotAllowed(methodNotAllowedHandler(r, mcpMethodNotAllowed))
	brandState := newBrandingStateStore(cfg)
	hd := &healthDeps{
		cfg:             cfg,
		cacheFallback:   opts.CacheFallback,
		sqlDB:           opts.DB,
		cacheStatus:     opts.CacheHealth,
		store:           opts.Store,
		scheduler:       opts.Scheduler,
		dataDir:         opts.DataDir,
		startTime:       opts.StartTime,
		stats:           stats,
		version:         opts.Version,
		commit:          opts.CommitID,
		buildDate:       opts.BuildDate,
		datasetRegistry: opts.HealthRegistry,
		tor:             opts.Tor,
		i2p:             opts.I2P,
		branding:        brandState,
		torExpose:       cfg.Server.Tor.Expose,
		i2pExpose:       cfg.Server.I2P.Expose,
		degradedReasons: append([]string(nil), opts.DegradedReasons...),
	}
	hd.refreshHealthChecks(context.Background(), true)

	ld := &linkDeps{sqlDB: opts.DB, resolver: resolver, cfg: cfg, operatorToken: d.operatorToken, audit: opts.AuditLog, log: opts.AccessLog, geo: opts.GeoIP, geoCfg: cfg.Server.GeoIP}
	if tokenKey, err := config.DecodeEncryptionKey(cfg); err == nil {
		ld.tokenKey = tokenKey
		d.tokenKey = tokenKey
	}

	d.headers.branding = brandState
	d.runtimeConfig = brandState
	rd := newReportDeps(cfg, resolver, opts.AuditLog, reportLimiterOptions{secret: opts.InstallSecret, store: opts.DB, backend: opts.Cache})
	fd := &frontendDeps{
		cfg:                   cfg,
		version:               opts.Version,
		commitID:              opts.CommitID,
		buildDate:             opts.BuildDate,
		ld:                    ld,
		tokenCache:            opts.Cache,
		resolver:              resolver,
		accessLog:             opts.AccessLog,
		installSecret:         opts.InstallSecret,
		previousInstallSecret: opts.PreviousInstallSecret,
		secretKeys:            secretKeys,
		audit:                 opts.AuditLog,
		configDir:             opts.ConfigDir,
		dataDir:               opts.DataDir,
		notifier:              opts.Notifier,
		metrics:               opts.Metrics,
		store:                 opts.Store,
		branding:              brandState,
		operatorToken:         d.operatorToken,
	}
	fd.setContactAntispam(cfg.Server.Pages.Contact.Antispam)
	apiHandler := d.setupMiddleware(formSubmitMiddleware(resolver, r))
	apiHandler = d.debugAuthMiddleware(apiHandler)
	if cfg.Server.Compression.Enabled {
		r.Use(chimw.Compress(cfg.Server.Compression.Level, cfg.Server.Compression.Types...))
	}
	registerDebugRoutes(r, d, opts.Scheduler, cfg.Server.Cache.Type, opts.Cache, fd)
	if manager, ok := opts.Tor.(torController); ok {
		registerTorControlRoutes(r, manager, brandState, tor.Dirs{Config: opts.ConfigDir, Data: opts.DataDir})
	}

	routeRegistry := swagger.RouteRegistry()
	contractHandlers := apiRouteHandlers(fd, hd, ld, rd, cfg, opts, r, apiHandler, routeRegistry)
	for operationID, handler := range contractHandlers {
		if err := routeRegistry.SetHandler(operationID, handler); err != nil {
			panic(err)
		}
	}
	fd.routes = routeRegistry
	apiRootHandler := apiResponseFormatMiddlewareWithRegistry(http.HandlerFunc(contractHandlers["getVersionedAPIRoot"]), routeRegistry)
	if cfg.Server.Healthz.Root.Enabled {
		mountContractRoutes(r, routeRegistry, func(path string) bool { return path == "/healthz" })
	}
	mountContractRoutes(r, routeRegistry, func(path string) bool {
		return path == "/mcp" ||
			strings.HasPrefix(path, "/server/metrics") ||
			(cfg.Server.Metrics.Root.Enabled && strings.HasPrefix(path, "/metrics"))
	})
	mountUnversionedAPIRoutes(r, routeRegistry)
	r.Route("/api", func(api chi.Router) {
		api.Use(func(next http.Handler) http.Handler {
			return apiResponseFormatMiddlewareWithRegistry(next, routeRegistry)
		})
		api.Route("/{api_version}", func(v chi.Router) {
			mountVersionedAPIRoutes(v, routeRegistry)
		})
	})
	r.Get("/api/{api_version}", apiRootHandler.ServeHTTP)
	wk := &wellKnownDeps{
		cfg:                   cfg,
		resolver:              resolver,
		configDir:             opts.ConfigDir,
		installSecret:         opts.InstallSecret,
		previousInstallSecret: opts.PreviousInstallSecret,
		branding:              brandState,
		routes:                routeRegistry,
	}
	wk.registerWellKnownRoutes(r)

	(&sitemapDeps{cfg: cfg, resolver: resolver, startTime: opts.StartTime, sqlDB: opts.DB, assetDir: filepath.Join(opts.DataDir, "assets"), cacheDir: opts.CacheDir, branding: brandState}).registerSitemapRoutes(r)
	registerPWARoutes(r, opts.Version, opts.CommitID, brandState, resolver)

	r.Group(func(front chi.Router) {
		front.Use(d.csrfMiddleware)
		front.Use(d.secFetchMiddleware)
		fd.registerFrontendRoutes(front, hd, ld)
		front.Get("/server/tracking.js", fd.trackingScriptHandler)
		front.Get("/server/preferences", fd.preferencesHandler)
		front.Post("/server/preferences", fd.preferencesHandler)
		registerPreferencePages(front, fd, cfg)
		front.Post("/server/preferences/token/restore", fd.tokenRestoreHandler)
		front.Post("/server/preferences/token/create", fd.tokenIssueHandler)
		front.Post("/server/preferences/token/reveal", fd.tokenPrimaryRevealHandler)
		front.Post("/server/preferences/token/rotate", fd.tokenPrimaryRotateHandler)
		front.Post("/server/preferences/token/revoke", fd.tokenPrimaryRevokeHandler)
		front.Post("/server/preferences/token/forget", fd.tokenForgetHandler)
		front.Post("/server/preferences/tokens", fd.tokenCreateHandler)
		front.Post("/server/preferences/tokens/{token_id}/reveal", fd.tokenLinkedRevealHandler)
		front.Post("/server/preferences/tokens/{token_id}/rotate", fd.tokenLinkedRotateHandler)
		front.Post("/server/preferences/tokens/{token_id}/update", fd.tokenLinkedUpdateHandler)
		front.Post("/server/preferences/tokens/{token_id}/revoke", fd.tokenLinkedRevokeHandler)

		front.Get("/static/css/runtime.css", fd.runtimeCSSHandler)
		front.Head("/static/css/runtime.css", fd.runtimeCSSHandler)
		front.Handle("/static/*", staticAssetHandler(assetStamp(opts.Version, opts.CommitID)))

	})
	fd.routeMatch = func(path string) (string, map[string]string, bool) {
		rctx := chi.NewRouteContext()
		if !r.Match(rctx, http.MethodGet, path) {
			return "", nil, false
		}
		params := make(map[string]string, len(rctx.URLParams.Keys))
		for i, key := range rctx.URLParams.Keys {
			params[key] = rctx.URLParams.Values[i]
		}
		return rctx.RoutePattern(), params, true
	}

	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		sendError(w, req, apperr.New(apperr.CodeNotFound))
	})

	handler := frontendErrorContextMiddleware(fd)(apiHandler)

	readTimeout, _ := config.ParseDuration(cfg.Server.Limits.ReadTimeout, 30*time.Second)
	writeTimeout, _ := config.ParseDuration(cfg.Server.Limits.WriteTimeout, 30*time.Second)
	idleTimeout, _ := config.ParseDuration(cfg.Server.Limits.IdleTimeout, 120*time.Second)
	maxBodySize, _ := config.ParseSize(cfg.Server.Limits.MaxBodySize, 10<<20)
	requestBodyLimit := &atomic.Int64{}
	requestBodyLimit.Store(maxBodySize)

	limitedHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.Body = http.MaxBytesReader(w, req.Body, requestBodyLimit.Load())
		handler.ServeHTTP(w, req)
	})
	frontendHandler := frontendTextMiddleware(limitedHandler)

	ports, portErr := parsePortSetting(cfg.Server.Port)
	httpHandler := http.Handler(RecoverMiddleware(buildStampMiddleware(assetStamp(opts.Version, opts.CommitID), frontendHandler)))
	if opts.HTTPChallengeHandler != nil {
		httpHandler = opts.HTTPChallengeHandler(httpHandler)
	}
	httpHandler = headMethodMiddleware(httpHandler)
	httpHandler = RecoverMiddleware(httpHandler)
	httpHandler = baseURLMiddleware(resolver)(httpHandler)
	newHTTPServer := func(port string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
		return &http.Server{
			Addr:         net.JoinHostPort(strings.Trim(cfg.Server.Listen, "[]"), port),
			Handler:      handler,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
			IdleTimeout:  idleTimeout,
			TLSConfig:    tlsConfig,
		}
	}
	s := &Server{
		stats:            stats,
		reportLimiter:    rd.limiter,
		blocks:           blocks,
		allowlist:        allowlist,
		resolver:         resolver,
		activeRequests:   d.activeRequests,
		requestBodyLimit: requestBodyLimit,
		startupScheme:    startupScheme,
		portErr:          portErr,
		listeners:        opts.BoundListeners,
		serveErrors:      make(chan error, 4),
		stopped:          make(chan struct{}),
		serverTimeouts:   serverTimeouts{read: readTimeout, write: writeTimeout, idle: idleTimeout},
		apiRoutes:        collectAPIRoutes(r),
		registeredRoutes: collectRegisteredRoutes(r),
		contactDeps:      fd,
		healthDeps:       hd,
		brandingState:    brandState,
		dataDir:          opts.DataDir,
		runtimeDeps:      d,
		torConfigUpdater: torConfigUpdaterFrom(opts.Tor),
		i2pConfigUpdater: i2pConfigUpdaterFrom(opts.I2P),
		outputLang:       opts.OutputLang,
		binaryName:       opts.BinaryName,
		healthPath:       strings.TrimRight(cfg.Server.BaseURL, "/") + "/api/" + cfg.Server.APIVersion + "/server/healthz",
		onReady:          opts.OnReady,
	}
	appHandler := headMethodMiddleware(RecoverMiddleware(buildStampMiddleware(assetStamp(opts.Version, opts.CommitID), frontendHandler)))
	switch {
	case portErr != nil:
		s.httpServer = newHTTPServer("0", appHandler, nil)
		s.servers = []*http.Server{s.httpServer}
	case len(ports) == 2:
		if opts.TLSConfig == nil {
			s.portErr = fmt.Errorf("server: dual HTTP,HTTPS ports require TLS to be enabled")
			s.httpServer = newHTTPServer(ports[0], httpHandler, nil)
			s.servers = []*http.Server{s.httpServer}
			break
		}
		httpHandler = dualPortRedirectMiddleware(ports[1], opts.BinaryName, resolver, httpHandler)
		s.httpServer = newHTTPServer(ports[0], httpHandler, nil)
		s.servers = []*http.Server{s.httpServer, newHTTPServer(ports[1], appHandler, opts.TLSConfig)}
	case len(ports) == 1 && ports[0] == "443" && opts.TLSConfig == nil:
		s.portErr = fmt.Errorf("server: port 443 is HTTPS-only but TLS is unavailable")
		s.httpServer = newHTTPServer(ports[0], appHandler, nil)
		s.servers = []*http.Server{s.httpServer}
	case len(ports) == 1:
		s.httpServer = newHTTPServer(ports[0], appHandler, opts.TLSConfig)
		s.servers = []*http.Server{s.httpServer}
		if opts.TLSConfig != nil && opts.HTTPChallengeHandler != nil {
			// TLS-only mode cannot answer HTTP-01 challenges; TLS-ALPN-01
			// remains available on the configured HTTPS listener.
			s.httpServer.Handler = appHandler
		}
	default:
		s.portErr = fmt.Errorf("server: invalid port configuration")
		s.httpServer = newHTTPServer("0", appHandler, nil)
		s.servers = []*http.Server{s.httpServer}
	}
	if portErr == nil && len(ports) > 0 && requiresInternalLoopback(cfg.Server.Listen) {
		internalHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !isInternalControlPath(req.URL.Path) {
				http.NotFound(w, req)
				return
			}
			appHandler.ServeHTTP(w, req)
		})
		internalServer := newHTTPServer(ports[0], internalHandler, nil)
		internalServer.Addr = net.JoinHostPort("127.0.0.1", ports[0])
		s.servers = append(s.servers, internalServer)
	}
	if opts.ContactConfigPath != "" {
		s.startBrandingConfigWatcher(opts.ContactConfigPath, cfg.Server.Database.ConnectionURL())
	}
	return s
}

func requiresInternalLoopback(address string) bool {
	address = strings.TrimSpace(strings.Trim(address, "[]"))
	if address == "" || address == "0.0.0.0" || address == "::" || strings.EqualFold(address, "localhost") {
		return false
	}
	ip := net.ParseIP(address)
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified()
}

func isInternalControlPath(path string) bool {
	return path == "/server/healthz" || strings.HasPrefix(path, "/server/tor/")
}

func torConfigUpdaterFrom(value any) interface{ UpdateConfig(config.Tor) error } {
	updater, _ := value.(interface{ UpdateConfig(config.Tor) error })
	return updater
}

func i2pConfigUpdaterFrom(value any) interface{ UpdateConfig(config.I2P) error } {
	updater, _ := value.(interface{ UpdateConfig(config.I2P) error })
	return updater
}

// BuildStartupURL builds an absolute URL from the server's current configured
// origin, or reports unresolved when startup has no safe public host.
func (s *Server) BuildStartupURL(path string) (string, bool) {
	return s.resolver.BuildStartupURL(path)
}

func (s *Server) BuildStartupURLVariant(proto, port, path string) (string, bool) {
	return s.resolver.BuildStartupURLVariant(proto, port, path)
}

func (s *Server) refreshStartupOrigin(cfg *config.Config) {
	proto, port := startupOriginSettings(cfg, s.startupScheme)
	if s.resolver != nil {
		s.resolver.SetStartupOrigin(proto, s.resolver.StartupHost(fqdn.GetDisplayHost(s.binaryName, mode.IsAppModeDev())), port, cfg.Server.BaseURL)
	}
	if s.activeRequests != nil {
		s.activeRequests.SetLimit(cfg.Server.Limits.MaxActiveRequests)
	}
	if s.requestBodyLimit != nil {
		if size, err := config.ParseSize(cfg.Server.Limits.MaxBodySize, 10<<20); err == nil {
			s.requestBodyLimit.Store(size)
		}
	}
	readTimeout, _ := config.ParseDuration(cfg.Server.Limits.ReadTimeout, 30*time.Second)
	writeTimeout, _ := config.ParseDuration(cfg.Server.Limits.WriteTimeout, 30*time.Second)
	idleTimeout, _ := config.ParseDuration(cfg.Server.Limits.IdleTimeout, 120*time.Second)
	s.applyServerTimeouts(serverTimeouts{read: readTimeout, write: writeTimeout, idle: idleTimeout})
}

func startupOriginSettings(cfg *config.Config, configuredScheme string) (string, string) {
	ports := strings.Split(strings.TrimSpace(cfg.Server.Port), ",")
	for i := range ports {
		ports[i] = strings.TrimSpace(ports[i])
	}
	if len(ports) == 2 {
		return "https", ports[1]
	}
	if len(ports) == 0 || ports[0] == "" {
		return "http", ""
	}
	if cfg.Server.TLS.Enabled || ports[0] == "443" || configuredScheme == "https" {
		return "https", ports[0]
	}
	return "http", ports[0]
}

func (s *Server) applyServerTimeouts(next serverTimeouts) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.timeoutMu.Lock()
	previous := s.serverTimeouts
	s.serverTimeouts = next
	s.timeoutMu.Unlock()
	if !s.started || s.closing || previous == next {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, endpoint := range s.endpoints {
		old := endpoint.activeServer()
		updated := &http.Server{
			Addr:                         old.Addr,
			Handler:                      old.Handler,
			DisableGeneralOptionsHandler: old.DisableGeneralOptionsHandler,
			TLSConfig:                    old.TLSConfig,
			ReadTimeout:                  next.read,
			ReadHeaderTimeout:            old.ReadHeaderTimeout,
			WriteTimeout:                 next.write,
			IdleTimeout:                  next.idle,
			MaxHeaderBytes:               old.MaxHeaderBytes,
			TLSNextProto:                 old.TLSNextProto,
			ConnState:                    old.ConnState,
			ErrorLog:                     old.ErrorLog,
			BaseContext:                  old.BaseContext,
			ConnContext:                  old.ConnContext,
		}
		if err := endpoint.swap(updated, ctx); err != nil {
			s.logServerTimeoutReloadError(err)
		}
	}
}

func (s *Server) logServerTimeoutReloadError(err error) {
	if s.contactDeps == nil || s.contactDeps.audit == nil {
		return
	}
	_ = s.contactDeps.audit.Write(applog.Entry{
		Time: time.Now().UTC(), Event: "config.reload_failed", Category: "system",
		Severity: applog.SeverityWarn,
		Details:  map[string]any{"area": "server.limits.timeouts", "error_category": "graceful_drain", "error": err.Error()},
		Result:   applog.ResultFailure,
	})
}

func (s *Server) RefreshStartupOrigin() {
	if s.runtimeDeps != nil {
		if cfg := s.runtimeDeps.currentConfig(); cfg != nil {
			s.refreshStartupOrigin(cfg)
		}
	}
}

// apiRouteHandlers attaches runtime handlers to the API route contracts. The
// route metadata is declared once by swagger.RouteRegistry; this map contains
// only the runtime dependencies needed to serve those contracts.
func apiRouteHandlers(fd *frontendDeps, hd *healthDeps, ld *linkDeps, rd *reportDeps, cfg *config.Config, opts Options, apiRouter, middlewareHandler http.Handler, registry *routecontract.Registry) map[string]http.HandlerFunc {
	graphql := graphQLHandler(apiRouter, registry)
	binaryDir := cfg.CLI.BinaryDownload.Dir
	if binaryDir == "" {
		binaryDir = filepath.Join(opts.DataDir, "cli")
	}
	cli := &cliUpdateDeps{cfg: cfg, version: opts.Version, binaryDir: binaryDir, resolver: fd.resolver, audit: opts.AuditLog, operatorToken: fd.operatorToken}
	cli.tor = opts.Tor
	cli.i2p = opts.I2P
	mcpEndpoint := mcpHandler(fd, middlewareHandler)
	handlers := map[string]http.HandlerFunc{
		"getHomepage":             fd.homepageAPIHandler,
		"getRootHealth":           fd.healthzHTMLHandler(hd),
		"getAPIHealth":            hd.healthHandler(),
		"getVersionedAPIRoot":     cli.autodiscoverHandler,
		"getCLIAutodiscover":      cli.autodiscoverHandler,
		"downloadCLIBinary":       cli.binaryHandler,
		"getOpenAPIAlias":         openAPIHandler(fd).ServeHTTP,
		"executeGraphQLAlias":     graphql.ServeHTTP,
		"executeGraphQLAliasGet":  graphql.ServeHTTP,
		"handleMCPAlias":          mcpEndpoint.ServeHTTP,
		"handleRootMCP":           mcpEndpoint.ServeHTTP,
		"getHealth":               hd.healthHandler(),
		"getHealthText":           hd.healthHandler(),
		"getAboutPage":            fd.pageContentAPIHandler("about"),
		"getPrivacyPage":          fd.privacyAPIHandler,
		"getHelpPage":             fd.pageContentAPIHandler("help"),
		"getMCPHelp":              fd.mcpHelpAPIHandler,
		"getTermsPage":            fd.pageContentAPIHandler("terms"),
		"getSecurityInfo":         fd.securityAPIHandler,
		"getSecurityThanks":       fd.securityThanksAPIHandler,
		"handleMCP":               mcpEndpoint.ServeHTTP,
		"getOpenAPI":              openAPIHandler(fd).ServeHTTP,
		"executeGraphQL":          graphql.ServeHTTP,
		"executeGraphQLGet":       graphql.ServeHTTP,
		"getPreferences":          fd.preferenceAPISnapshotHandler,
		"updatePreferences":       fd.preferenceAPISaveHandler,
		"syncPreferences":         fd.preferenceSyncHandler,
		"importSyncedPreferences": fd.preferenceSyncImportHandler,
		"checkAuthorization":      authCheckHandler,
		"listTokens":              fd.tokenAPISnapshotHandler,
		"createToken":             fd.tokenAPICreateHandler,
		"issuePrimaryToken":       fd.tokenAPIIssueHandler,
		"revealPrimaryToken":      fd.tokenAPIActionHandler,
		"rotatePrimaryToken":      fd.tokenAPIActionHandler,
		"revokePrimaryToken":      fd.tokenAPIActionHandler,
		"revealLinkedToken":       fd.tokenAPIActionHandler,
		"rotateLinkedToken":       fd.tokenAPIActionHandler,
		"updateToken":             fd.tokenAPIActionHandler,
		"revokeToken":             fd.tokenAPIActionHandler,
		"getSecurityPolicy":       fd.securityPolicyAPIHandler,
		"getDPO":                  fd.dpoAPIHandler,
		"getContactForm":          fd.contactAPIHandler,
		"submitContactForm":       fd.contactAPIHandler,
		"report":                  rd.handler(""),
		"listLinks":               ld.listLinksHandler,
		"createLink":              ld.requireLinkWriteScope(ld.createLinkHandler),
		"getLink":                 ld.getLinkHandler,
		"updateLink":              ld.requireLinkWriteScope(ld.updateLinkHandler),
		"deleteLink":              ld.requireLinkWriteScope(ld.deleteLinkHandler),
		"getLinkStats":            ld.statsHandler,
	}
	if opts.Metrics != nil {
		prom := metricsAuth(cfg.Server.Metrics, cfg.Server.Metrics.Auth.Tokens.Prometheus, promhttp.HandlerFor(opts.Metrics.Registry, promhttp.HandlerOpts{}).ServeHTTP)
		grafana := metricsAuth(cfg.Server.Metrics, cfg.Server.Metrics.Auth.Tokens.Grafana, grafanaDashboardHandler())
		loki := metricsAuth(cfg.Server.Metrics, cfg.Server.Metrics.Auth.Tokens.Loki, lokiStatusHandler(opts.RemoteLogs))
		handlers["getMetrics"] = prom
		handlers["getPrometheusMetrics"] = prom
		handlers["getGrafanaMetrics"] = grafana
		handlers["getLokiMetrics"] = loki
		handlers["getServerMetrics"] = prom
		handlers["getServerPrometheusMetrics"] = prom
		handlers["getServerGrafanaMetrics"] = grafana
		handlers["getServerLokiMetrics"] = loki
		handlers["getAPIMetrics"] = prom
		handlers["getAPIPrometheusMetrics"] = prom
		handlers["getAPIGrafanaMetrics"] = grafana
		handlers["getAPILokiMetrics"] = loki
		handlers["getRootMetrics"] = prom
		handlers["getRootPrometheusMetrics"] = prom
		handlers["getRootGrafanaMetrics"] = grafana
		handlers["getRootLokiMetrics"] = loki
	}
	handlers["redirectShortLink"] = ld.resolveHandler
	handlers["getLinkStatsPage"] = fd.statsHTMLHandler(ld)
	return handlers
}

func mountContractRoutes(router chi.Router, registry *routecontract.Registry, include func(string) bool) {
	for _, route := range registry.Snapshot() {
		if !include(route.Path) || route.Handler == nil {
			continue
		}
		path := route.Path
		for _, prefix := range []string{"/api", "/cli"} {
			if strings.HasPrefix(path, prefix+"/") {
				path = strings.TrimPrefix(path, prefix)
				break
			}
		}
		router.Method(route.Method, path, route.Handler)
	}
}

func mountUnversionedAPIRoutes(router chi.Router, registry *routecontract.Registry) {
	for _, route := range registry.Snapshot() {
		if !strings.HasPrefix(route.Path, "/api/") || route.Path == "/api/{api_version}" ||
			strings.HasPrefix(route.Path, "/api/{api_version}/") || route.Handler == nil {
			continue
		}
		handler := apiResponseFormatMiddlewareWithRegistry(route.Handler, registry)
		router.Method(route.Method, route.Path, handler)
	}
}

// mountVersionedAPIRoutes mounts only routes present in the shared route
// contract. The enclosing /api router supplies API response negotiation and
// this router supplies the {api_version} segment.
func mountVersionedAPIRoutes(router chi.Router, registry *routecontract.Registry) {
	for _, route := range registry.Snapshot() {
		const prefix = "/api/{api_version}"
		if !strings.HasPrefix(route.Path, prefix+"/") {
			continue
		}
		handler := route.Handler
		if handler == nil {
			if strings.HasPrefix(route.Path, prefix+"/server/metrics") {
				continue
			}
			panic("server: route contract has no runtime handler for " + route.OperationID)
		}
		path := strings.TrimPrefix(route.Path, prefix)
		router.Method(route.Method, path, handler)
	}
}

func newRateLimiter(cfg config.RateLimit, backend cache.Cache, m *metrics.Metrics, secret string, store db.Handle) *RateLimiter {
	if observer, ok := backend.(interface {
		SetLookupObserver(cache.CacheLookupObserver)
	}); ok {
		observer.SetLookupObserver(m)
	}
	if counter, ok := backend.(rateCounter); ok {
		rl := NewRateLimiter(cfg, counter)
		rl.SetMetrics(m)
		rl.ConfigurePersistence(secret, store)
		return rl
	}
	rl := NewRateLimiter(cfg)
	rl.SetMetrics(m)
	rl.ConfigurePersistence(secret, store)
	return rl
}

type registeredAPIRoute struct {
	Method string
	Path   string
}

func collectAPIRoutes(r chi.Router) []registeredAPIRoute {
	seen := make(map[registeredAPIRoute]struct{})
	_ = chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(route, "/api/") && !strings.HasPrefix(route, "/cli/") && route != "/mcp" && route != "/healthz" && route != "/metrics" && !strings.HasPrefix(route, "/metrics/") && route != "/server/metrics" && !strings.HasPrefix(route, "/server/metrics/") && route != "/{slug}" && route != "/{slug}/stats" {
			return nil
		}
		seen[registeredAPIRoute{Method: strings.ToLower(method), Path: route}] = struct{}{}
		return nil
	})
	result := make([]registeredAPIRoute, 0, len(seen))
	for route := range seen {
		result = append(result, route)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Path == result[j].Path {
			return result[i].Method < result[j].Method
		}
		return result[i].Path < result[j].Path
	})
	return result
}

func collectRegisteredRoutes(r chi.Router) []registeredAPIRoute {
	seen := make(map[registeredAPIRoute]struct{})
	_ = chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		seen[registeredAPIRoute{Method: strings.ToLower(method), Path: route}] = struct{}{}
		return nil
	})
	result := make([]registeredAPIRoute, 0, len(seen))
	for route := range seen {
		result = append(result, route)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Path == result[j].Path {
			return result[i].Method < result[j].Method
		}
		return result[i].Path < result[j].Path
	})
	return result
}

func parsePortSetting(value string) ([]string, error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return nil, fmt.Errorf("server: port must be one number or an HTTP,HTTPS pair")
	}
	ports := make([]string, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("server: invalid port %q", part)
		}
		ports[i] = strconv.Itoa(port)
	}
	return ports, nil
}

// Start begins serving and blocks until the listener or listeners stop
// (normally via Shutdown). A configured HTTP,HTTPS pair starts both at once;
// a TLS-enabled single listener serves HTTPS. Certificates are supplied
// dynamically through TLSConfig.GetCertificate.
func (s *Server) Start() error {
	s.lifecycleMu.Lock()
	if s.portErr != nil {
		s.lifecycleMu.Unlock()
		return s.portErr
	}
	if s.started || s.closing {
		s.lifecycleMu.Unlock()
		return fmt.Errorf("server: cannot start a server that is already started or shutting down")
	}
	if s.listeners == nil {
		s.listeners = make(map[string]net.Listener)
	}
	for _, srv := range s.servers {
		listener := s.listeners[srv.Addr]
		if listener == nil {
			var fallback bool
			var err error
			listener, fallback, err = netutil.ListenTCP(srv.Addr)
			if err != nil {
				s.lifecycleMu.Unlock()
				_ = s.shutdownServers()
				return fmt.Errorf("server: listen %s: %w", srv.Addr, err)
			}
			if fallback {
				s.warnIPv4ListenerFallback()
			}
			srv.Addr = listener.Addr().String()
			s.listeners[srv.Addr] = listener
		}
		s.timeoutMu.Lock()
		srv.ReadTimeout = s.serverTimeouts.read
		srv.WriteTimeout = s.serverTimeouts.write
		srv.IdleTimeout = s.serverTimeouts.idle
		s.timeoutMu.Unlock()
		s.endpoints = append(s.endpoints, newHTTPSEndpoint(srv, listener, s.serveErrors))
	}
	s.started = true
	for _, endpoint := range s.endpoints {
		endpoint.start()
	}
	if s.onReady != nil {
		s.onReady()
	}
	s.lifecycleMu.Unlock()
	select {
	case err := <-s.serveErrors:
		_ = s.shutdownServers()
		return err
	case <-s.stopped:
		return nil
	}
}

// SelfHealthCheck probes the already-bound clearnet listener directly,
// bypassing proxy settings and accepting maintenance-mode 503 responses.
func (s *Server) SelfHealthCheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.lifecycleMu.Lock()
	if !s.started || len(s.endpoints) == 0 {
		s.lifecycleMu.Unlock()
		return fmt.Errorf("healthcheck_self: HTTP listener is unavailable")
	}
	endpoint := s.endpoints[0]
	for _, candidate := range s.endpoints {
		candidate.mu.Lock()
		tlsEnabled := candidate.current != nil && candidate.current.TLSConfig != nil
		candidate.mu.Unlock()
		if tlsEnabled {
			endpoint = candidate
			break
		}
	}
	listener := endpoint.broker.listener
	endpoint.mu.Lock()
	tlsEnabled := endpoint.current != nil && endpoint.current.TLSConfig != nil
	endpoint.mu.Unlock()
	path := s.healthPath
	s.lifecycleMu.Unlock()
	if listener == nil {
		return fmt.Errorf("healthcheck_self: bound listener is unavailable")
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("healthcheck_self: unsupported listener address")
	}
	ip := healthCheckLoopbackIP(address.IP)
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if tlsEnabled {
		scheme = "https"
		// The certificate is selected for the public host, but the self-probe
		// deliberately connects through loopback without hostname verification.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer transport.CloseIdleConnections()
	url := scheme + "://" + net.JoinHostPort(ip.String(), strconv.Itoa(address.Port)) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("healthcheck_self: build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck_self: request failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		return fmt.Errorf("healthcheck_self: unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

func healthCheckLoopbackIP(boundIP net.IP) net.IP {
	if boundIP != nil && boundIP.To4() == nil {
		return net.IPv6loopback
	}
	return net.IPv4(127, 0, 0, 1)
}

// RefreshHealthChecks refreshes the scheduled public health snapshot. Core
// probes run every call; dataset checks are bounded to once per minute unless
// a data update explicitly requests an immediate refresh.
func (s *Server) RefreshHealthChecks(ctx context.Context) error {
	if s == nil || s.healthDeps == nil {
		return nil
	}
	s.healthDeps.refreshHealthChecks(ctx, false)
	return nil
}

// RefreshHealthDatasets immediately refreshes registered dataset statuses
// after their backing files or loaded managers change.
func (s *Server) RefreshHealthDatasets(_ context.Context) error {
	if s == nil || s.healthDeps == nil {
		return nil
	}
	s.healthDeps.refreshDatasetChecks()
	return nil
}

func serve(server *http.Server, listener net.Listener, fallbackWarning func()) error {
	var err error
	if listener == nil {
		var fallback bool
		listener, fallback, err = netutil.ListenTCP(server.Addr)
		if err == nil && fallback {
			fallbackWarning()
		}
		if err == nil {
			server.Addr = listener.Addr().String()
		}
	}
	if err == nil && listener != nil && server.TLSConfig != nil {
		err = server.ServeTLS(listener, "", "")
	} else if err == nil && listener != nil {
		err = server.Serve(listener)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: listen %s: %w", server.Addr, err)
	}
	return nil
}

var ipv4ListenerFallbackWarning sync.Once

func (s *Server) warnIPv4ListenerFallback() {
	ipv4ListenerFallbackWarning.Do(func() {
		fmt.Fprintln(os.Stderr, ipv4ListenerFallbackWarningText(s.binaryName, s.outputLang))
	})
}

func ipv4ListenerFallbackWarningText(binaryName, lang string) string {
	return i18n.TranslateFormat(lang, "cli.startup.ipv4_fallback", map[string]string{"binary_name": binaryName})
}

// Shutdown gracefully stops the server, waiting up to 30s for in-flight
// requests to finish, per the AI.md PART 8 "Shutdown Timeouts" table.
func (s *Server) Shutdown() error {
	if s.healthDeps != nil {
		s.healthDeps.setShuttingDown()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.shutdownOverlays(ctx)
	if s.brandingWatcherCancel != nil {
		s.brandingWatcherCancel()
		<-s.brandingWatcherDone
	}
	s.lifecycleMu.Lock()
	s.closing = true
	s.stopOnce.Do(func() {
		if s.stopped != nil {
			close(s.stopped)
		}
	})
	errs := s.shutdownEndpointsLocked(ctx)
	s.lifecycleMu.Unlock()
	if err := s.stats.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("flush request statistics: %w", err))
	}
	if s.reportLimiter != nil {
		if err := s.reportLimiter.stopPersistence(ctx); err != nil {
			errs = append(errs, fmt.Errorf("flush report rate-limit counters: %w", err))
		}
	}
	if s.runtimeDeps != nil && s.runtimeDeps.rateLimiter != nil {
		if err := s.runtimeDeps.rateLimiter.stopPersistence(ctx); err != nil {
			errs = append(errs, fmt.Errorf("flush API rate-limit counters: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (s *Server) shutdownServers() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.lifecycleMu.Lock()
	s.closing = true
	s.stopOnce.Do(func() {
		if s.stopped != nil {
			close(s.stopped)
		}
	})
	errs := s.shutdownEndpointsLocked(ctx)
	s.lifecycleMu.Unlock()
	return errors.Join(errs...)
}

func (s *Server) shutdownEndpointsLocked(ctx context.Context) []error {
	var errs []error
	if len(s.endpoints) > 0 {
		for _, endpoint := range s.endpoints {
			if err := endpoint.shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
	} else {
		for _, listener := range s.listeners {
			if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, server := range s.servers {
			if err := server.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// ReleaseExpiredBlocks drops expired temporary IP blocks and blocks that
// have become allowlisted. It returns the number released and any persistence
// error so the scheduler can retry, per AI.md PART 11 "Auto-Release".
//
// Enforcement never depends on this running: BlockStore.Blocked treats an
// expired entry as released at read time, so a missed sweep can only cost
// memory, never keep an address blocked past its window.
func (s *Server) ReleaseExpiredBlocks() (int, error) {
	if s.blocks == nil {
		return 0, nil
	}
	expired, err := s.blocks.ReleaseExpired(time.Now())
	if err != nil {
		return expired, err
	}
	allowlisted, err := s.blocks.ReleaseAllowlisted(s.allowlist)
	return expired + allowlisted, err
}

// Addr returns the configured listen address.
func (s *Server) Addr() string {
	return s.httpServer.Addr
}

// mustSubFS returns the dir subtree of embedFS, per AI.md PART 7 "Embedded
// Assets": the embed directive keeps the "static/" prefix, but
// http.FileServer must be rooted at the directory's own contents so
// "/static/css/x.css" maps to "css/x.css" inside the FS. Panics only if
// the embed itself is malformed (dir missing), which would already be a
// build-time failure — see src/server/embed.go.
func mustSubFS(embedFS fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(embedFS, dir)
	if err != nil {
		panic(fmt.Sprintf("server: embedded %q missing: %v", dir, err))
	}
	return sub
}
