package server

import (
	"bytes"
	"fmt"
	"image/png"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/config"
)

func TestPWARoutesServeManifestWithoutStaticOfflinePage(t *testing.T) {
	router := chi.NewRouter()
	registerPWARoutes(router, "1.2.3", "abc1234")

	tests := []struct {
		path        string
		contentType string
		contains    string
	}{
		{path: "/manifest.json", contentType: "application/manifest+json", contains: `"display":"standalone"`},
	}
	missing := httptest.NewRecorder()
	router.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/offline.html", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("/offline.html status = %d, want 404", missing.Code)
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tt.contentType {
				t.Errorf("Content-Type = %q, want %q", got, tt.contentType)
			}
			if !strings.Contains(rec.Body.String(), tt.contains) {
				t.Errorf("body does not contain %q", tt.contains)
			}
			if tt.path == "/manifest.json" && !strings.Contains(rec.Body.String(), `"src":"/static/icons/icon-180.png?v=1.2.3-abc1234"`) {
				t.Error("manifest does not include a version-stamped 180x180 icon")
			}
		})
	}
}

func TestManifestETagChangesWithBranding(t *testing.T) {
	baseRouter := chi.NewRouter()
	registerPWARoutes(baseRouter, "1.2.3", "abc1234")
	baseRec := httptest.NewRecorder()
	baseRouter.ServeHTTP(baseRec, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	baseETag := baseRec.Header().Get("ETag")

	cfg := config.Default("")
	cfg.Server.Branding.Favicon = "/custom-favicon.png"
	brandedRouter := chi.NewRouter()
	registerPWARoutes(brandedRouter, "1.2.3", "abc1234", newBrandingStateStore(cfg))
	request := httptest.NewRequest(http.MethodGet, "/manifest.json", nil)
	request.Header.Set("If-None-Match", baseETag)
	brandedRec := httptest.NewRecorder()
	brandedRouter.ServeHTTP(brandedRec, request)
	if brandedRec.Code != http.StatusOK {
		t.Fatalf("changed manifest with stale ETag returned %d, want 200", brandedRec.Code)
	}
	if got := brandedRec.Header().Get("ETag"); got == baseETag || got == "" {
		t.Fatalf("branded manifest ETag = %q, want a new value distinct from %q", got, baseETag)
	}
	if !strings.Contains(brandedRec.Body.String(), "/branding/favicon?size=180") {
		t.Fatal("branded manifest does not reference the configured favicon")
	}
}

func TestPWAServiceWorkerUsesBuildStampAndNoCache(t *testing.T) {
	router := chi.NewRouter()
	registerPWARoutes(router, "1.2.3", "abc1234")
	req := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "qurvynex-cache-v1.2.3-abc1234") {
		t.Errorf("service worker does not include the build cache stamp")
	}
	if strings.Contains(rec.Body.String(), "__BUILD_STAMP__") {
		t.Errorf("service worker contains an unresolved build-stamp placeholder")
	}
	if !strings.Contains(rec.Body.String(), `response.headers.get("X-Offline-Cache") === "public"`) {
		t.Errorf("service worker does not require the public-page cache signal")
	}
	if !strings.Contains(rec.Body.String(), `deletePageVariants(cache, request)`) {
		t.Errorf("service worker does not remove a stale cached copy of a private page")
	}
	for _, required := range []string{
		`const VARIANT_KEY = OFFLINE_PREFIX + "current-variant"`,
		`data.type === "OFFLINE_VARIANT"`,
		`validVariant(variant)`,
		`cache.put(offlineKey(variant, url), response.clone())`,
		`cache.match(offlineKey(variant, url))`,
	} {
		if !strings.Contains(rec.Body.String(), required) {
			t.Errorf("service worker is missing offline variant behavior %q", required)
		}
	}
	if !strings.Contains(rec.Body.String(), `qurvynex-offline-strings`) || !strings.Contains(rec.Body.String(), `offline-strings.json`) {
		t.Errorf("service worker does not load translated offline strings")
	}
	if strings.Contains(rec.Body.String(), `"/offline.html"`) || !strings.Contains(rec.Body.String(), "offlineFallbackResponse()") {
		t.Errorf("service worker must synthesize its offline fallback without a static page")
	}
	for _, required := range []string{
		"const NAV_TIMEOUT_MS = 8000",
		"async function fetchNavigation(request)",
		"const deadline = Date.now() + NAV_TIMEOUT_MS",
		"const remaining = deadline - Date.now()",
		"return withTimeout(fetch(request), remaining)",
		"event.respondWith(fetchNavigation(request)",
		"if (response.redirected) {",
		"return response;",
		"response.ok && !response.redirected",
		"if (!response.ok || response.redirected) throw",
		"await currentVariant(cache)",
		"return response && response.ok && !response.redirected ? response : null",
		"rest.slice(slash) + new URL(key.url).search === wanted.pathname + wanted.search",
		"cache.delete(key)",
		"/static/favicon.ico?v=1.2.3-abc1234",
		"/static/images/qurvynex-og.png?v=1.2.3-abc1234",
		"/static/splash/iphone-1179x2556.png?v=1.2.3-abc1234",
		"/static/splash/iphone-1284x2778.png?v=1.2.3-abc1234",
	} {
		if !strings.Contains(rec.Body.String(), required) {
			t.Errorf("service worker missing required recovery rule %q", required)
		}
	}
	if strings.Contains(rec.Body.String(), "ignoreVary") || strings.Contains(rec.Body.String(), "caches.match(request)") {
		t.Error("service worker must use the current build cache and honor Cache API Vary matching")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", got)
	}
	if got := rec.Header().Get("ETag"); got != `"1.2.3-abc1234"` {
		t.Errorf("ETag = %q, want build-stamp ETag", got)
	}
	conditional := httptest.NewRequest(http.MethodGet, "/sw.js", nil)
	conditional.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	conditionalRec := httptest.NewRecorder()
	router.ServeHTTP(conditionalRec, conditional)
	if conditionalRec.Code != http.StatusNotModified {
		t.Errorf("conditional service worker status = %d, want 304", conditionalRec.Code)
	}
}

func TestAppRecoveryWatchdogIsBoundedAndSelfContained(t *testing.T) {
	body, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"}, 10000)",
		"qurvynex_recovered",
		"getRegistrations()",
		"registration.unregister()",
		"window.caches.keys()",
		"window.caches.delete(key)",
		"Promise.allSettled([unregister, clearCaches])",
		"recoveryPanel(recoveryStrings())",
		"panel.append(heading, message, link)",
	} {
		if !strings.Contains(string(body), required) {
			t.Errorf("app recovery watchdog is missing %q", required)
		}
	}
}

func TestOrdinaryTabsRemoveTheirServiceWorkerAndAppCaches(t *testing.T) {
	body, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(body)
	for _, required := range []string{
		`function isInstalledApp()`,
		`function serviceWorkerRequired()`,
		`meta[name="service-worker"][content="required"]`,
		`registration.scope === scope`,
		`key.indexOf("qurvynex-") === 0`,
		`if (!isInstalledApp() && !required)`,
		`removeServiceWorkers().catch`,
		`registration.update().catch`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("PWA worker lifecycle is missing %q", required)
		}
	}
}

func TestPWAResourcesUseConfiguredBaseURL(t *testing.T) {
	resolver := NewProxyResolver(nil)
	resolver.SetStartupOrigin("https", "example.com", "443", "/myproject")
	router := chi.NewRouter()
	registerPWARoutes(router, "1.2.3", "abc1234", resolver)

	manifest := httptest.NewRecorder()
	router.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	for _, expected := range []string{`"start_url":"/myproject/?source=pwa"`, `"scope":"/myproject/"`, `"src":"/myproject/static/icons/icon-180.png?v=1.2.3-abc1234"`} {
		if !strings.Contains(manifest.Body.String(), expected) {
			t.Errorf("manifest missing %q: %s", expected, manifest.Body.String())
		}
	}

	worker := httptest.NewRecorder()
	router.ServeHTTP(worker, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	if !strings.Contains(worker.Body.String(), `"/myproject/static/css/common.css`) {
		t.Error("service worker precache paths do not include the configured base URL")
	}
	workerSource := worker.Body.String()
	precacheStart := strings.Index(workerSource, "const PRECACHE = [")
	if precacheStart < 0 {
		t.Fatal("service worker precache list is missing")
	}
	precacheEnd := strings.Index(workerSource[precacheStart:], "];")
	if precacheEnd < 0 {
		t.Fatal("service worker precache list is not closed")
	}
	precache := workerSource[precacheStart : precacheStart+precacheEnd]
	for _, generated := range []string{"runtime.css", "swagger-theme.css", "graphql-theme.css"} {
		if strings.Contains(precache, generated) {
			t.Errorf("generated stylesheet %q must not be precached", generated)
		}
	}
	networkFirst := strings.Index(workerSource, "if (GENERATED_CSS.test(scopedPath))")
	if networkFirst < 0 {
		t.Fatal("generated stylesheet network-first handler is missing")
	}
	if !strings.Contains(workerSource, `const scopedPath = url.pathname.startsWith(SCOPE_PATH)`) {
		t.Fatal("service worker asset routing must resolve paths relative to its registration scope")
	}
	if !strings.Contains(workerSource, `scopedPath.startsWith("/api/")`) {
		t.Fatal("service worker must leave base-URL-prefixed API requests network-only")
	}
	staticFallback := strings.Index(workerSource[networkFirst:], `if (scopedPath.startsWith("/static/"))`)
	if staticFallback < 0 {
		t.Fatal("generated stylesheets must use network-first handling before the static cache-first handler")
	}
	if got, want := worker.Header().Get("Service-Worker-Allowed"), "/myproject/"; got != want {
		t.Errorf("Service-Worker-Allowed = %q, want %q", got, want)
	}
}

func TestEmbeddedArtworkDimensions(t *testing.T) {
	assets := map[string][2]int{
		"static/icons/favicon-16.png":        {16, 16},
		"static/icons/favicon-32.png":        {32, 32},
		"static/icons/favicon-48.png":        {48, 48},
		"static/icons/icon-72.png":           {72, 72},
		"static/icons/icon-96.png":           {96, 96},
		"static/icons/icon-128.png":          {128, 128},
		"static/icons/icon-144.png":          {144, 144},
		"static/icons/icon-152.png":          {152, 152},
		"static/icons/icon-180.png":          {180, 180},
		"static/icons/icon-192.png":          {192, 192},
		"static/icons/icon-384.png":          {384, 384},
		"static/icons/icon-512.png":          {512, 512},
		"static/icons/icon-maskable-192.png": {192, 192},
		"static/icons/icon-maskable-512.png": {512, 512},
		"static/icons/apple-touch-icon.png":  {180, 180},
		"static/images/qurvynex-og.png":      {1200, 630},
		"static/splash/iphone-1179x2556.png": {1179, 2556},
		"static/splash/iphone-1284x2778.png": {1284, 2778},
	}
	for path, want := range assets {
		data, err := fs.ReadFile(StaticFS, path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		config, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if config.Width != want[0] || config.Height != want[1] {
			t.Errorf("%s dimensions = %dx%d, want %dx%d", path, config.Width, config.Height, want[0], want[1])
		}
	}
	icon, err := fs.ReadFile(StaticFS, "static/favicon.ico")
	if err != nil {
		t.Fatal(err)
	}
	if len(icon) < 6 || icon[0] != 0 || icon[1] != 0 || icon[2] != 1 || icon[3] != 0 || icon[4] != 3 {
		t.Fatalf("favicon.ico header does not describe a three-image ICO file")
	}
}

func TestPWAUpdateReloadsOnlyAfterAcceptanceAndHasFallback(t *testing.T) {
	appJS, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(appJS)
	if got := strings.Count(script, `navigator.serviceWorker.addEventListener("controllerchange"`); got != 1 {
		t.Fatalf("controllerchange listeners = %d, want exactly one", got)
	}
	for _, required := range []string{
		`if (updateAccepted) reloadOnce();`,
		`window.setTimeout(reloadOnce, 5000);`,
		`registration.waiting.postMessage({ type: "SKIP_WAITING" });`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("PWA update script missing required behavior %q", required)
		}
	}
}

func TestPWAReportsOfflineVariantToActiveWorkerOnOnlineLoads(t *testing.T) {
	appJS, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(appJS)
	for _, required := range []string{
		`meta[name="offline-variant"]`,
		`navigator.onLine`,
		`navigator.serviceWorker.ready.then`,
		`worker.postMessage({ type: "OFFLINE_VARIANT", variant: variant })`,
	} {
		if !strings.Contains(script, required) {
			t.Errorf("application script is missing offline variant reporting %q", required)
		}
	}
}

func TestPWAHeadRoutesHaveEmptyBodiesAndCorrectLengths(t *testing.T) {
	router := chi.NewRouter()
	registerPWARoutes(router, "1.2.3", "abc1234")
	for _, path := range []string{"/manifest.json", "/sw.js"} {
		t.Run(path, func(t *testing.T) {
			get := httptest.NewRecorder()
			router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, path, nil))
			head := httptest.NewRecorder()
			router.ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
			if head.Code != http.StatusOK {
				t.Fatalf("HEAD status = %d", head.Code)
			}
			if head.Body.Len() != 0 {
				t.Fatalf("HEAD wrote %d body bytes", head.Body.Len())
			}
			if got, want := head.Header().Get("Content-Length"), fmt.Sprint(get.Body.Len()); got != want {
				t.Errorf("HEAD Content-Length = %q, want %q", got, want)
			}
		})
	}
}

func TestStaticAssetCacheRequiresCurrentBuildStamp(t *testing.T) {
	h := staticAssetHandler("1.2.3-abc1234")
	for _, tt := range []struct {
		name   string
		target string
		want   string
	}{
		{name: "current stamp", target: "/static/js/app.js?v=1.2.3-abc1234", want: "public, max-age=31536000, immutable"},
		{name: "missing stamp", target: "/static/js/app.js", want: "no-cache"},
		{name: "stale stamp", target: "/static/js/app.js?v=1.2.2-abc1234", want: "no-cache"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != tt.want {
				t.Errorf("Cache-Control = %q, want %q", got, tt.want)
			}
			if got := rec.Header().Get("ETag"); got != `"1.2.3-abc1234"` {
				t.Errorf("ETag = %q, want build-stamp ETag", got)
			}
		})
	}
	conditional := httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil)
	conditional.Header.Set("If-None-Match", `"1.2.3-abc1234"`)
	conditionalRec := httptest.NewRecorder()
	h.ServeHTTP(conditionalRec, conditional)
	if conditionalRec.Code != http.StatusNotModified {
		t.Errorf("conditional static status = %d, want 304", conditionalRec.Code)
	}
}
