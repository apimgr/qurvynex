package server

import (
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/health"
	"github.com/apimgr/qurvynex/src/security"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"
)

type healthyPageTestScheduler struct{}

func (healthyPageTestScheduler) Healthy() bool { return true }

// TestRegisteredServerPagesConform checks every static frontend page plus the
// registry-backed preference/help pages and representative not-found pages.
func TestRegisteredServerPagesConform(t *testing.T) {
	assertPageCSSConformance(t)
	fd, ld := testFrontendDeps(t)
	fd.cfg.Server.Privacy.Data.Sold = true
	fd.cfg.Server.Compliance.GDPR = true
	router := chi.NewRouter()
	router.Use(frontendErrorContextMiddleware(fd))
	router.NotFound(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
	}))
	registry := health.NewRegistry()
	registry.Register("geoip_country", false, func() string { return "ok" })
	registry.Register("blocklist_ads", false, func() string { return "degraded" })
	registry.Register("blocklist_custom_feed", false, func() string { return "error" })
	registry.Register("data_countries", false, func() string { return "ok" })
	registry.Register("data_weather_archive", false, func() string { return "degraded" })
	hd := &healthDeps{sqlDB: ld.sqlDB, dataDir: t.TempDir(), startTime: time.Now(), stats: &Stats{}, version: "test", buildDate: "2026-01-01", scheduler: healthyPageTestScheduler{}, datasetRegistry: registry}
	fd.cfg.Server.Healthz.Root.Enabled = true
	fd.registerFrontendRoutes(router, hd, ld)
	router.Get("/healthz", fd.healthzHTMLHandler(hd))
	router.Get("/server/preferences", fd.preferencesHandler)
	registerPreferencePages(router, fd, fd.cfg)

	paths := pageConformanceInventory(fd)
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			requestPath := path
			if path == "/server/contact" {
				requestPath += "?type=abuse"
			}
			req := httptest.NewRequest(http.MethodGet, requestPath, nil)
			req.Header.Set("Accept", "text/html")
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "test-csrf-session"})
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Header().Get("Content-Type") == "" || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s content type = %q, body %s", path, rec.Header().Get("Content-Type"), rec.Body.String())
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("registered/static GET %s status = %d, want 200: %s", path, rec.Code, rec.Body.String())
			}
			if path == "/server/preferences" && strings.Contains(rec.Body.String(), `id="cookie-consent"`) {
				t.Error("preferences page must not render the cookie-consent banner")
			}
			root, err := html.Parse(strings.NewReader(rec.Body.String()))
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			assertPageConformance(t, router, root, path)
			assertNoSubmitIDFields(t, root, path)
			assertFooterRendering(t, root)
			if path == "/server/healthz" {
				assertHealthPageRendering(t, root, rec.Body.String())
			}
			if path == "/server/contact" {
				assertContactHoneypotConformance(t, root)
			}
		})
	}
	securityID := security.SecurityID(fd.installSecret, time.Now())
	securityReq := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+url.QueryEscape(securityID), nil)
	securityReq.Header.Set("Accept", "text/html")
	securityReq.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "test-csrf-session"})
	securityRec := httptest.NewRecorder()
	router.ServeHTTP(securityRec, securityReq)
	if securityRec.Code != http.StatusOK {
		t.Fatalf("security contact page status = %d, want 200: %s", securityRec.Code, securityRec.Body.String())
	}
	securityRoot, err := html.Parse(strings.NewReader(securityRec.Body.String()))
	if err != nil {
		t.Fatalf("parse security contact page: %v", err)
	}
	assertPageConformance(t, router, securityRoot, "/server/contact")
	var securityForm, requiredControl *html.Node
	var securityBreadcrumbs int
	var securityBreadcrumbCorrect bool
	var findSecurityForm func(*html.Node)
	findSecurityForm = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "nav" && nodeHasClass(node, "breadcrumb") {
			securityBreadcrumbs++
			securityBreadcrumbCorrect = securityBreadcrumbCorrect || hasDescendantHref(node, "/server/security")
		}
		if node.Type == html.ElementNode && node.Data == "form" && nodeHasClass(node, "contact-form") {
			securityForm = node
		}
		if node.Type == html.ElementNode && (node.Data == "input" || node.Data == "textarea" || node.Data == "select") && hasAttribute(node, "required") {
			requiredControl = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findSecurityForm(child)
		}
	}
	findSecurityForm(securityRoot)
	if securityBreadcrumbs != 1 || !securityBreadcrumbCorrect {
		t.Errorf("security contact page has %d breadcrumbs, want one link to /server/security", securityBreadcrumbs)
	}
	if securityForm == nil || hasAttribute(securityForm, "novalidate") {
		t.Error("security contact form must enable native browser validation")
	}
	if securityForm != nil {
		securityCard := nearestElement(securityForm, "section")
		if securityCard == nil || !nodeHasClass(securityCard, "section-card") {
			t.Error("security contact form must be inside a labelled section card")
		}
	}
	if requiredControl == nil {
		t.Error("security contact form has no native required control")
	}
	for _, path := range []string{"/not-a-real-short-code", "/server/security/report/not-a-real-report", "/server/not-registered"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("unknown route %s status = %d, want 404", path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Errorf("browser error %s content type = %q, want HTML", path, rec.Header().Get("Content-Type"))
			continue
		}
		root, err := html.Parse(strings.NewReader(rec.Body.String()))
		if err != nil {
			t.Errorf("parse error page %s: %v", path, err)
			continue
		}
		assertPageConformance(t, router, root, path)
	}
	for hub, entries := range map[string][]preferenceHubEntry{
		"/server/preferences": registeredPreferencePages(fd.cfg, "en"),
		"/server/help":        registeredHelpPages(fd.cfg, "en"),
	} {
		req := httptest.NewRequest(http.MethodGet, hub, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		for _, entry := range entries {
			if countHTMLAttribute(rec.Body.String(), "href", entry.Path) != 1 {
				t.Errorf("hub %s must link registered page %s exactly once", hub, entry.Path)
			}
		}
	}
}

func assertNoSubmitIDFields(t *testing.T, root *html.Node, path string) {
	t.Helper()
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && attrValue(node, "name") == "submit_id" {
			t.Errorf("%s rendered a forbidden submit_id field", path)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
}

func assertContactHoneypotConformance(t *testing.T, root *html.Node) {
	t.Helper()
	var honeypot, hiddenContainer, label *html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			if node.Data == "input" && attrValue(node, "name") == "website" && attrValue(node, "type") == "text" {
				honeypot = node
			}
			if node.Data == "label" && attrValue(node, "for") == "contact-website" {
				label = node
			}
			if nodeHasClass(node, "contact-honeypot") && nodeHasClass(node, "visually-hidden") && attrValue(node, "aria-hidden") == "true" {
				hiddenContainer = node
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if honeypot == nil || hiddenContainer == nil || !isDescendantOf(honeypot, hiddenContainer) {
		t.Fatal("contact website honeypot must be inside the aria-hidden contact-honeypot container")
	}
	labelText := ""
	if label != nil {
		labelText = strings.TrimSpace(nodeText(label))
	}
	if labelText != "Leave this field empty" {
		t.Errorf("contact website honeypot label = %q, want %q", labelText, "Leave this field empty")
	}
	for _, attribute := range []string{"tabindex", "autocomplete"} {
		if attribute == "tabindex" && attrValue(honeypot, attribute) != "-1" || attribute == "autocomplete" && attrValue(honeypot, attribute) != "off" {
			t.Errorf("honeypot %s = %q", attribute, attrValue(honeypot, attribute))
		}
	}
	if hasAttribute(honeypot, "disabled") {
		t.Error("honeypot must remain enabled so it is submitted")
	}
	var focusable int
	var countFocusable func(*html.Node)
	countFocusable = func(node *html.Node) {
		if node.Type == html.ElementNode && node != hiddenContainer && node != honeypot {
			if node.Data == "a" && attrValue(node, "href") != "" || node.Data == "button" || node.Data == "input" && attrValue(node, "type") != "hidden" || node.Data == "select" || node.Data == "textarea" || hasAttribute(node, "tabindex") && attrValue(node, "tabindex") != "-1" {
				focusable++
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			countFocusable(child)
		}
	}
	countFocusable(hiddenContainer)
	if focusable != 0 {
		t.Errorf("aria-hidden honeypot container has %d additional focusable descendants", focusable)
	}
}

func assertHealthPageRendering(t *testing.T, root *html.Node, rendered string) {
	t.Helper()
	if strings.Contains(rendered, "health.check.unknown") {
		t.Error("health page rendered a missing check label")
	}
	for _, label := range []string{"🌍 GeoIP country", "🛡️ Blocklist: ads", "📄 Data: countries"} {
		if !strings.Contains(rendered, label) {
			t.Errorf("health page is missing finite check label %q", label)
		}
	}
	for _, want := range []string{"<code>custom_feed</code>", "<code>weather_archive</code>"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("health page is missing dynamic check id markup %q", want)
		}
	}

	var statuses int
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "span" && nodeHasClass(node, "status") {
			statuses++
			class := attrValue(node, "class")
			text := nodeText(node)
			pairs := map[string]string{"status-ok": "✅", "status-warning": "⚠️", "status-error": "❌"}
			matched := false
			for statusClass, icon := range pairs {
				if strings.Contains(class, statusClass) {
					matched = strings.Contains(text, icon)
					break
				}
			}
			if !matched {
				t.Errorf("health status cell lacks a specified class and icon: class=%q text=%q", class, text)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if statuses < 9 {
		t.Errorf("health page rendered %d status cells, want at least 9", statuses)
	}

	var stats, refreshLink, autoRefresh, countdown, lastChecked bool
	var inspect func(*html.Node)
	inspect = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "dl" && attrValue(node, "class") == "info-list stats-grid" {
			stats = true
			var labels int
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == html.ElementNode && child.Data == "dt" {
					labels++
				}
			}
			if labels != 3 {
				t.Errorf("health statistics list has %d labels, want 3", labels)
			}
		}
		if node.Type == html.ElementNode && node.Data == "p" && nodeHasClass(node, "auto-refresh") {
			autoRefresh = true
		}
		if node.Type == html.ElementNode && node.Data == "a" && attrValue(node, "href") == "/server/healthz" && nodeText(node) == "Refresh" {
			refreshLink = true
		}
		if node.Type == html.ElementNode && node.Data == "span" && attrValue(node, "id") == "countdown" {
			countdown = true
		}
		if node.Type == html.ElementNode && node.Data == "time" && attrValue(node, "datetime") != "" {
			lastChecked = lastChecked || strings.Contains(nodeText(node.Parent), "Last checked")
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			inspect(child)
		}
	}
	inspect(root)
	if !stats || !refreshLink || autoRefresh || countdown || !lastChecked {
		t.Errorf("health page missing no-JavaScript refresh contract: stats=%t refresh_link=%t auto_refresh=%t countdown=%t last_checked=%t", stats, refreshLink, autoRefresh, countdown, lastChecked)
	}
}

func assertFooterRendering(t *testing.T, root *html.Node) {
	t.Helper()
	var footer *html.Node
	var find func(*html.Node)
	find = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "footer" && nodeHasClass(node, "site-footer") {
			footer = node
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			find(child)
		}
	}
	find(root)
	if footer == nil {
		t.Fatal("page is missing the application footer")
	}
	var linksRow *html.Node
	var inspect func(*html.Node)
	inspect = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "p" && nodeHasClass(node, "footer-links") {
			linksRow = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			inspect(child)
		}
	}
	inspect(footer)
	want := []struct{ href, label string }{
		{"/server/about", "About"}, {"/server/privacy", "Privacy"}, {"/server/terms", "Terms"},
		{"/server/help", "Help"}, {"/server/docs/swagger", "API"},
		{"/server/preferences", "Preferences"}, {"/server/preferences#language", "English"},
	}
	var links []*html.Node
	if linksRow != nil {
		for child := linksRow.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && child.Data == "a" {
				links = append(links, child)
			}
		}
	}
	if len(links) != len(want) {
		t.Errorf("footer has %d standard links, want %d", len(links), len(want))
	}
	for index, expected := range want {
		if index >= len(links) {
			break
		}
		if attrValue(links[index], "href") != expected.href || strings.TrimSpace(nodeText(links[index])) != expected.label {
			t.Errorf("footer link %d = (%q, %q), want (%q, %q)", index, attrValue(links[index], "href"), strings.TrimSpace(nodeText(links[index])), expected.href, expected.label)
		}
	}
	for _, rowClass := range []string{"footer-onion", "footer-i2p"} {
		var row *html.Node
		var findRow func(*html.Node)
		findRow = func(node *html.Node) {
			if node.Type == html.ElementNode && node.Data == "p" && nodeHasClass(node, rowClass) {
				row = node
				return
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				findRow(child)
			}
		}
		findRow(footer)
		if row == nil {
			continue
		}
		children := elementChildren(row)
		if len(children) != 3 || children[0].Data != "a" || children[1].Data != "code" || children[2].Data != "button" {
			t.Errorf("%s footer address row must place its icon link, wrapping code address, and copy button together", rowClass)
		}
	}
}

func isDescendantOf(node, ancestor *html.Node) bool {
	for current := node; current != nil; current = current.Parent {
		if current == ancestor {
			return true
		}
	}
	return false
}

func assertPageCSSConformance(t *testing.T) {
	t.Helper()
	var css strings.Builder
	for _, path := range []string{"static/css/common.css", "static/css/components.css", "static/css/public.css"} {
		data, err := fs.ReadFile(StaticFS, path)
		if err != nil {
			t.Fatalf("read embedded stylesheet %s: %v", path, err)
		}
		css.Write(data)
	}
	styles := css.String()
	bareChrome := regexp.MustCompile(`(?m)(^|[,}])\s*(?:header|footer|nav|main)(?:\s*[,>{+~.#:[\]]|\s*$)`)
	if match := bareChrome.FindString(styles); match != "" {
		t.Errorf("stylesheet contains bare chrome element selector %q", strings.TrimSpace(match))
	}
	if strings.Contains(styles, "body{overflow-x:hidden") || strings.Contains(styles, "body { overflow-x: hidden") {
		t.Error("body hides horizontal overflow instead of preventing wide page content")
	}
	if regexp.MustCompile(`(?m)(^|[,\s])#main-content(?:[\s.#:[>+~]|$)`).MatchString(styles) {
		t.Error("shared stylesheet uses the main-content ID for layout")
	}
	for _, rule := range []string{"body", ".site-main", ".site-header", ".site-footer", ".nav-panel", ".nav-overlay", ".nav-checkbox:checked"} {
		if !strings.Contains(styles, rule) {
			t.Errorf("shared stylesheet is missing required layout or drawer selector %q", rule)
		}
	}
	honeypotRule := regexp.MustCompile(`(?s)\.visually-hidden\s*,\s*\.contact-honeypot\s*\{[^}]*clip:\s*rect\(0,\s*0,\s*0,\s*0\);`)
	if !honeypotRule.MatchString(styles) {
		t.Error("contact honeypot must use the shared visually-hidden utility")
	}
}

func TestUpdateBannerUsesServerRenderedTranslations(t *testing.T) {
	script, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	for _, required := range []string{
		`getElementById("banner-dock")`,
		`labels.updateAvailable`,
		`labels.updateNow`,
		`labels.updateLater`,
		`textContent = labels.`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("app.js does not use server-rendered update label %q", required)
		}
	}
	for _, literal := range []string{"A new version is available", "Update Now"} {
		if strings.Contains(string(script), literal) {
			t.Errorf("app.js contains untranslated update label %q", literal)
		}
	}
}

func TestToastDismissUsesExitAnimation(t *testing.T) {
	script, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	styles, err := fs.ReadFile(StaticFS, "static/css/components.css")
	if err != nil {
		t.Fatalf("read components.css: %v", err)
	}
	if !strings.Contains(string(script), `classList.add("toast-removing")`) {
		t.Error("toast dismissal must trigger the toast-removing exit state")
	}
	if !strings.Contains(string(styles), ".toast-removing") || !strings.Contains(string(styles), "@keyframes toast-fade-out") {
		t.Error("toast-removing must have a CSS exit animation")
	}
}

func TestToastDismissControlUsesLocalizedAccessibleName(t *testing.T) {
	script, err := fs.ReadFile(StaticFS, "static/js/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	source := string(script)
	for _, required := range []string{
		`container.getAttribute("data-dismiss-label")`,
		`close.setAttribute("aria-label", dismissLabel)`,
		`close.setAttribute("title", dismissLabel)`,
	} {
		if !strings.Contains(source, required) {
			t.Errorf("toast dismiss control does not use localized accessible name %q", required)
		}
	}
}

func TestRenderedPageLinksAndAssetsUseRequestBaseURL(t *testing.T) {
	resolver := NewProxyResolver(nil)
	resolver.SetStartupOrigin("https", "example.com", "443", "/myproject")
	handler := baseURLMiddleware(resolver)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := homePageData{Base: PageData{SiteName: "Qurvynex", Lang: "en", Dir: "ltr", Theme: "dark", CurrentPath: "/", Title: "Qurvynex", TitleSeparator: " | ", Robots: "index,follow", AssetStamp: "test"}}
		_ = renderPage(&requestAwareResponseWriter{ResponseWriter: w, request: r}, http.StatusOK, "home", data)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/myproject/", nil))
	for _, expected := range []string{`href="/myproject/list"`, `src="/myproject/static/js/app.js?v=test"`} {
		if !strings.Contains(rec.Body.String(), expected) {
			t.Errorf("rendered page missing %q", expected)
		}
	}
}

func pageConformanceInventory(fd *frontendDeps) []string {
	paths := []string{
		"/", "/list", "/healthz", "/server/about", "/server/privacy", "/server/help",
		"/server/docs/swagger", "/server/docs/graphql", "/server/terms",
		"/server/contact", "/server/ccpa", "/server/security",
		"/server/security/policy", "/server/security/thanks", "/server/dpo",
		"/server/healthz", "/server/preferences",
	}
	for _, entry := range append(registeredPreferencePages(fd.cfg, "en"), registeredHelpPages(fd.cfg, "en")...) {
		paths = append(paths, entry.Path)
	}
	return paths
}

func pageConformanceRoutePatterns(fd *frontendDeps) []string {
	paths := pageConformanceInventory(fd)
	return append(paths, "/server/security/report/{tracking_id}", "/{slug}/stats")
}

func TestRenderPageFailureWritesFallbackResponse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		accept string
		want   string
	}{
		{name: "browser", accept: "text/html", want: "text/html"},
		{name: "API client", accept: "application/json", want: "application/json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Accept", tc.accept)
			w := &requestAwareResponseWriter{ResponseWriter: rec, request: req}
			if err := renderPage(w, http.StatusOK, "missing-template", nil); err == nil {
				t.Fatal("renderPage() error = nil, want missing-template error")
			}
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); !strings.Contains(got, tc.want) {
				t.Errorf("Content-Type = %q, want %q", got, tc.want)
			}
			if rec.Body.Len() == 0 {
				t.Error("fallback body is empty")
			}
		})
	}
}

func TestOperatorHeaderFragmentIsRenderedInAnnouncementRegion(t *testing.T) {
	plain := httptest.NewRecorder()
	if err := renderPage(plain, http.StatusOK, "home", homePageData{Base: PageData{SiteName: "Qurvynex", Lang: "en", Dir: "ltr", Theme: "dark", CurrentPath: "/", Title: "Qurvynex", TitleSeparator: " | ", Robots: "index,follow"}}); err != nil {
		t.Fatal(err)
	}
	withFragment := httptest.NewRecorder()
	data := homePageData{Base: PageData{SiteName: "Qurvynex", Lang: "en", Dir: "ltr", Theme: "dark", CurrentPath: "/", Title: "Qurvynex", TitleSeparator: " | ", Robots: "index,follow", OperatorHeader: template.HTML(`<span id="operator-fragment">Notice</span>`)}}
	if err := renderPage(withFragment, http.StatusOK, "home", data); err != nil {
		t.Fatal(err)
	}
	plainHeader := siteHeaderNode(t, plain.Body.String())
	fragmentHeader := siteHeaderNode(t, withFragment.Body.String())
	plainChildren := elementChildren(plainHeader)
	fragmentChildren := elementChildren(fragmentHeader)
	if len(fragmentChildren) != len(plainChildren) {
		t.Fatalf("operator header changed the shared header child count")
	}
	fragmentRoot, err := html.Parse(strings.NewReader(withFragment.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var all []*html.Node
	collectHTMLNodes(fragmentRoot, &all)
	fragment := findByID(all, "operator-fragment")
	if fragment == nil || !hasClassAncestor(fragment, "site-banner") {
		t.Fatal("operator header fragment was not preserved in the announcement region")
	}
	for i := range plainChildren {
		if plainChildren[i].Data != fragmentChildren[i].Data || attrValue(plainChildren[i], "class") != attrValue(fragmentChildren[i], "class") || attrValue(plainChildren[i], "href") != attrValue(fragmentChildren[i], "href") {
			t.Fatalf("operator fragment changed shared header child %d", i)
		}
	}
}

func collectHTMLNodes(node *html.Node, nodes *[]*html.Node) {
	*nodes = append(*nodes, node)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		collectHTMLNodes(child, nodes)
	}
}

func siteHeaderNode(t *testing.T, source string) *html.Node {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	var found *html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "header" && nodeHasClass(node, "site-header") {
			found = node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if found == nil {
		t.Fatal("page has no shared site header")
	}
	return found
}

func elementChildren(node *html.Node) []*html.Node {
	var children []*html.Node
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	return children
}

func countHTMLAttribute(source, key, value string) int {
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return 0
	}
	count := 0
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		for _, attr := range node.Attr {
			if node.Type == html.ElementNode && attr.Key == key && attr.Val == value {
				count++
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	return count
}

func assertPageConformance(t *testing.T, router chi.Router, root *html.Node, path string) {
	t.Helper()
	var all []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		all = append(all, node)
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	count := func(tag string) int {
		n := 0
		for _, node := range all {
			if node.Type == html.ElementNode && node.Data == tag {
				n++
			}
		}
		return n
	}
	if count("main") != 1 || count("h1") != 1 {
		t.Errorf("%s has %d main elements and %d h1 elements; want one each", path, count("main"), count("h1"))
	}
	assertInstallActionScope(t, all, path)
	toastRegion := findByID(all, "toast-container")
	if toastRegion == nil || attrValue(toastRegion, "role") != "region" || attrValue(toastRegion, "aria-live") != "polite" {
		t.Errorf("%s toast container must be a polite live region", path)
	} else {
		for _, name := range []string{"data-toast-duration", "data-toast-warning-duration"} {
			if _, err := strconv.Atoi(attrValue(toastRegion, name)); err != nil {
				t.Errorf("%s toast container %s is not an integer duration", path, name)
			}
		}
	}
	pageHeaders, pageLeads := 0, 0
	mainContent := findByID(all, "main-content")
	for _, node := range all {
		if node.Type != html.ElementNode {
			continue
		}
		if node.Data == "header" && nodeHasClass(node, "page-header") {
			pageHeaders++
		}
		if node.Data == "p" && nodeHasClass(node, "page-lead") {
			pageLeads++
		}
		if node.Data == "h2" && isDescendantOf(node, mainContent) {
			section := nearestElement(node.Parent, "section")
			if section == nil || attrValue(section, "aria-labelledby") != attrValue(node, "id") || (path == "/" && nodeHasClass(section, "section-card")) || (path != "/" && !nodeHasClass(section, "section-card")) {
				t.Errorf("%s h2 is not the accessible heading of the required section", path)
			}
		}
	}
	if pageHeaders != 1 || pageLeads != 1 {
		t.Errorf("%s has %d page headers and %d leads, want one each", path, pageHeaders, pageLeads)
	}
	containerModifiers := 0
	for _, node := range all {
		if node.Type == html.ElementNode && node.Data == "div" && nodeHasClass(node, "container") {
			for _, modifier := range []string{"container-sm", "container-md", "container-lg"} {
				if nodeHasClass(node, modifier) {
					containerModifiers++
				}
			}
		}
	}
	if containerModifiers != 1 {
		t.Errorf("%s has %d shared width modifiers, want exactly one", path, containerModifiers)
	}
	main := findByID(all, "main-content")
	var firstMainElement *html.Node
	if main != nil {
		for child := main.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode {
				firstMainElement = child
				break
			}
		}
	}
	if firstMainElement == nil || firstMainElement.Data != "div" || !nodeHasClass(firstMainElement, "container") {
		t.Errorf("%s main content must begin with its single shared container", path)
	} else {
		for child := main.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && child != firstMainElement {
				t.Errorf("%s has a direct main-content child outside its shared container", path)
			}
		}
	}
	for _, node := range all {
		if node.Type == html.ElementNode && node.Data == "h1" && !nodeHasClass(node, "page-title") {
			t.Errorf("%s h1 is missing .page-title", path)
		}
	}
	for _, node := range all {
		if node.Type != html.ElementNode {
			continue
		}
		attrs := map[string]string{}
		for _, attr := range node.Attr {
			attrs[strings.ToLower(attr.Key)] = attr.Val
			key := strings.ToLower(attr.Key)
			if key == "style" || strings.HasPrefix(key, "on") {
				t.Errorf("%s contains forbidden %s attribute on <%s>", path, key, node.Data)
			}
		}
		switch node.Data {
		case "style":
			t.Errorf("%s contains a style element", path)
		case "img":
			if _, ok := attrs["alt"]; !ok {
				t.Errorf("%s has an image without alt", path)
			}
		case "script":
			if attrs["type"] != "application/ld+json" && strings.TrimSpace(nodeText(node)) != "" {
				t.Errorf("%s contains an executable inline script", path)
			}
		case "form":
			if strings.EqualFold(attrs["method"], http.MethodPost) && !hasDescendantInput(node, "csrf_token") {
				t.Errorf("%s has a POST form without csrf_token", path)
			}
		case "input", "select", "textarea":
			if attrs["type"] != "hidden" && attrs["type"] != "submit" && !controlHasLabel(node, attrs, all) {
				t.Errorf("%s has an unlabeled <%s> control", path, node.Data)
			}
		case "table":
			if !hasDescendantTag(node, "thead") || !hasClassAncestor(node, "table-wrapper") {
				t.Errorf("%s has a table without thead or .table-wrapper", path)
			}
		}
	}
	assertSkipLinkOrder(t, all, path)
	assertBodyChromeConformance(t, all, path)
	assertPageBreadcrumb(t, all, path)
	assertHeaderConformance(t, all, path)
	assertInternalLinks(t, router, all, path)
}

func nearestElement(node *html.Node, tag string) *html.Node {
	for current := node; current != nil; current = current.Parent {
		if current.Type == html.ElementNode && current.Data == tag {
			return current
		}
	}
	return nil
}

func nodeHasClass(node *html.Node, class string) bool {
	for _, attr := range node.Attr {
		if attr.Key == "class" && containsClass(attr.Val, class) {
			return true
		}
	}
	return false
}

func controlHasLabel(node *html.Node, attrs map[string]string, all []*html.Node) bool {
	if id := attrs["id"]; id != "" {
		for _, candidate := range all {
			if candidate.Type == html.ElementNode && candidate.Data == "label" {
				for _, attr := range candidate.Attr {
					if attr.Key == "for" && attr.Val == id {
						return true
					}
				}
			}
		}
	}
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "label" {
			return true
		}
	}
	return false
}

func assertHeaderConformance(t *testing.T, nodes []*html.Node, path string) {
	t.Helper()
	var header *html.Node
	for _, node := range nodes {
		if node.Type == html.ElementNode && node.Data == "header" {
			for _, attr := range node.Attr {
				if attr.Key == "class" && containsClass(attr.Val, "site-header") {
					header = node
				}
			}
		}
	}
	if header == nil {
		t.Errorf("%s has no shared site header", path)
		return
	}
	var children []*html.Node
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	if len(children) != 4 || children[0].Data != "a" || !nodeHasClass(children[0], "site-brand") || children[1].Data != "nav" || !nodeHasClass(children[1], "nav-links") || children[2].Data != "label" || !nodeHasClass(children[2], "nav-toggle") || children[3].Data != "div" || !nodeHasClass(children[3], "site-header-actions") {
		t.Errorf("%s shared header elements do not follow brand, navigation, hamburger, actions order", path)
	}
	var nav *html.Node
	for _, node := range nodes {
		if node.Type == html.ElementNode && node.Data == "nav" && nodeHasID(node, "navigation") {
			nav = node
		}
	}
	if nav == nil {
		t.Errorf("%s header has no navigation landmark", path)
		return
	}
	activeFound := false
	for child := nav.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && (child.Data != "a" || (attrValue(child, "href") != "/" && attrValue(child, "href") != "/list")) {
			t.Errorf("%s navigation includes non-section item <%s href=%q>", path, child.Data, attrValue(child, "href"))
		}
		if child.Type == html.ElementNode && child.Data == "a" && attrValue(child, "href") == path && attrValue(child, "aria-current") == "page" && nodeHasClass(child, "nav-link") {
			activeFound = true
		}
	}
	if (path == "/" || path == "/list") && !activeFound {
		t.Errorf("%s navigation has no active current-page link", path)
	}
	themeForm := findDescendantByClass(header, "theme-toggle-form")
	if path == "/server/preferences" {
		if themeForm != nil || hasDescendantInput(header, "csrf_token") || hasDescendantInput(header, "theme") {
			t.Errorf("%s header duplicates the theme form carried by the preferences page", path)
		}
	} else if !hasDescendantInput(header, "csrf_token") || !hasDescendantInput(header, "theme") || themeForm == nil || attrValue(themeForm, "action") != "/server/preferences" || !strings.EqualFold(attrValue(themeForm, "method"), http.MethodPost) {
		t.Errorf("%s header theme switch is not a CSRF-protected POST form", path)
	}
	if !nodeHasClass(children[3], "site-header-actions") || (path != "/server/preferences" && findDescendantByClass(header, "theme-button") == nil) || findDescendantByClass(header, "site-header-link") == nil {
		t.Errorf("%s shared header is missing a required header vocabulary class", path)
	}
	if preferences := findDescendantByClass(header, "site-header-link"); preferences != nil && findDescendantByTag(preferences, "svg") == nil {
		t.Errorf("%s preferences header control must use an inline SVG icon", path)
	}
	if button := findDescendantByClass(header, "theme-button"); button != nil {
		for _, icon := range []string{"icon-dark", "icon-light", "icon-auto"} {
			if findDescendantByClass(button, icon) == nil {
				t.Errorf("%s theme button is missing its %s SVG", path, icon)
			}
		}
	}
	if attrValue(findByID(nodes, "nav-toggle"), "type") != "checkbox" || !hasLabelFor(nodes, "nav-toggle") {
		t.Errorf("%s mobile navigation toggle is not a labeled checkbox", path)
	}
	if attrValue(findByID(nodes, "nav-toggle"), "aria-label") == "" || attrValue(findDescendantByClass(header, "nav-toggle"), "aria-label") == "" {
		t.Errorf("%s navigation checkbox or hamburger label has no accessible name", path)
	}
	checkbox := findByID(nodes, "nav-toggle")
	if checkbox != nil {
		allowed := map[string]bool{"type": true, "id": true, "class": true, "aria-label": true}
		for _, attr := range checkbox.Attr {
			if !allowed[attr.Key] {
				t.Errorf("%s nav checkbox has forbidden %s attribute", path, attr.Key)
			}
		}
		if attrValue(checkbox, "aria-label") == "" {
			t.Errorf("%s nav checkbox has no aria-label", path)
		}
	}
	for _, class := range []string{"nav-checkbox", "site-header", "site-brand", "nav-links", "nav-toggle", "site-header-actions", "site-header-link", "theme-toggle-form", "theme-button", "nav-panel", "nav-close", "nav-overlay"} {
		if !cssContainsClassRule(t, class) {
			t.Errorf("%s shared CSS has no rule for .%s", path, class)
		}
	}
}

func assertBodyChromeConformance(t *testing.T, nodes []*html.Node, path string) {
	t.Helper()
	body := nearestElement(findByID(nodes, "main-content"), "body")
	if body == nil {
		t.Errorf("%s has no body", path)
		return
	}
	if len(body.Attr) != 1 || body.Attr[0].Key != "class" {
		t.Errorf("%s body attributes = %#v, want only class", path, body.Attr)
	}
	var children []*html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	index := 0
	consume := func(ok bool, name string) {
		if !ok || index >= len(children) {
			t.Errorf("%s body child %d is not %s", path, index, name)
			return
		}
		index++
	}
	consume(len(children) > 0 && children[0].Data == "a" && nodeHasClass(children[0], "skip-link"), "first skip link")
	consume(index < len(children) && children[index].Data == "a" && nodeHasClass(children[index], "skip-link"), "second skip link")
	if index < len(children) && nodeHasClass(children[index], "site-banner") {
		index++
	}
	consume(index < len(children) && children[index].Data == "div" && nodeHasID(children[index], "banner-dock"), "banner dock")
	dock := findByID(nodes, "banner-dock")
	for _, key := range []string{"data-update-available", "data-update-now", "data-update-later"} {
		if attrValue(dock, key) == "" {
			t.Errorf("%s banner dock has no translated %s label", path, key)
		}
	}
	consume(index < len(children) && children[index].Data == "input" && nodeHasID(children[index], "nav-toggle"), "nav checkbox")
	consume(index < len(children) && children[index].Data == "header" && nodeHasClass(children[index], "site-header"), "site header")
	consume(index < len(children) && children[index].Data == "main" && nodeHasID(children[index], "main-content"), "main content")
	if !nodeHasClass(findByID(nodes, "main-content"), "site-main") {
		t.Errorf("%s main content is missing site-main layout class", path)
	}
	consume(index < len(children) && children[index].Data == "footer" && nodeHasClass(children[index], "site-footer"), "site footer")
	consume(index < len(children) && children[index].Data == "div" && nodeHasID(children[index], "nav-panel"), "navigation panel")
	consume(index < len(children) && children[index].Data == "label" && nodeHasClass(children[index], "nav-overlay"), "navigation overlay")
	consume(index < len(children) && children[index].Data == "div" && nodeHasID(children[index], "toast-container"), "toast region")
	consume(index < len(children) && children[index].Data == "dialog", "dialog")
	if index < len(children) && children[index].Data == "noscript" {
		index++
	}
	consume(index < len(children) && children[index].Data == "script", "final script")
	if index != len(children) {
		t.Errorf("%s body has %d unexpected child elements after required shell", path, len(children)-index)
	}
	if index == len(children) && len(children) > 0 && children[len(children)-1].Data != "script" {
		t.Errorf("%s script is not the final body child", path)
	}
}

func assertInstallActionScope(t *testing.T, nodes []*html.Node, path string) {
	t.Helper()
	help := path == "/server/help"
	install := findByID(nodes, "install")
	var action *html.Node
	for _, node := range nodes {
		if node.Type == html.ElementNode && hasAttribute(node, "data-install-action") {
			action = node
		}
		text := strings.ToLower(strings.TrimSpace(node.Data))
		if node.Type == html.TextNode && strings.Contains(text, "install") {
			if !help || !hasIDAncestor(node, "install") {
				t.Errorf("%s contains install wording outside Help #install", path)
			}
		}
	}
	if help {
		if install == nil || install.Data != "section" || action == nil || !hasIDAncestor(action, "install") {
			t.Errorf("%s must contain the Help #install section and its install action", path)
		}
	} else if install != nil || action != nil {
		t.Errorf("%s contains Help-only install markup", path)
	}
}

func hasIDAncestor(node *html.Node, id string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if attrValue(parent, "id") == id {
			return true
		}
	}
	return false
}

func hasAttribute(node *html.Node, key string) bool {
	if node == nil {
		return false
	}
	for _, attr := range node.Attr {
		if attr.Key == key {
			return true
		}
	}
	return false
}

func findDescendantByClass(node *html.Node, class string) *html.Node {
	if node == nil {
		return nil
	}
	if node.Type == html.ElementNode && nodeHasClass(node, class) {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findDescendantByClass(child, class); found != nil {
			return found
		}
	}
	return nil
}

func findDescendantByTag(node *html.Node, tag string) *html.Node {
	if node == nil {
		return nil
	}
	if node.Type == html.ElementNode && node.Data == tag {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findDescendantByTag(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func cssContainsClassRule(t *testing.T, class string) bool {
	t.Helper()
	for _, file := range []string{"static/css/common.css", "static/css/components.css", "static/css/public.css"} {
		data, err := fs.ReadFile(StaticFS, file)
		if err != nil {
			t.Fatalf("read embedded stylesheet %s: %v", file, err)
		}
		if strings.Contains(string(data), "."+class) {
			return true
		}
	}
	return false
}

func findByID(nodes []*html.Node, id string) *html.Node {
	for _, node := range nodes {
		if node.Type == html.ElementNode && attrValue(node, "id") == id {
			return node
		}
	}
	return nil
}

func hasLabelFor(nodes []*html.Node, id string) bool {
	for _, node := range nodes {
		if node.Type == html.ElementNode && node.Data == "label" && attrValue(node, "for") == id {
			return true
		}
	}
	return false
}

func nodeHasID(node *html.Node, id string) bool {
	return attrValue(node, "id") == id
}

func attrValue(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func assertInternalLinks(t *testing.T, router chi.Router, nodes []*html.Node, page string) {
	t.Helper()
	for _, node := range nodes {
		if node.Type != html.ElementNode || node.Data != "a" {
			continue
		}
		href := attrValue(node, "href")
		parsed, err := url.Parse(href)
		if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Path == "" {
			continue
		}
		path := parsed.EscapedPath()
		if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/.well-known/") {
			continue
		}
		ctx := chi.NewRouteContext()
		if !router.Match(ctx, http.MethodGet, path) {
			t.Errorf("%s has unresolved internal link %q", page, href)
		}
	}
}

func nodeText(node *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return b.String()
}

func hasDescendantInput(node *html.Node, name string) bool {
	if node.Type == html.ElementNode && node.Data == "input" {
		for _, attr := range node.Attr {
			if attr.Key == "name" && attr.Val == name {
				return true
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if hasDescendantInput(child, name) {
			return true
		}
	}
	return false
}

func hasDescendantTag(node *html.Node, tag string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == tag || hasDescendantTag(child, tag) {
			return true
		}
	}
	return false
}

func hasClassAncestor(node *html.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type != html.ElementNode {
			continue
		}
		for _, attr := range parent.Attr {
			if attr.Key == "class" && containsClass(attr.Val, class) {
				return true
			}
		}
	}
	return false
}

func containsClass(classList, class string) bool {
	for _, item := range strings.Fields(classList) {
		if item == class {
			return true
		}
	}
	return false
}

func assertSkipLinkOrder(t *testing.T, nodes []*html.Node, path string) {
	t.Helper()
	var first []string
	for _, node := range nodes {
		if node.Type != html.ElementNode {
			continue
		}
		href := ""
		for _, attr := range node.Attr {
			if attr.Key == "href" {
				href = attr.Val
			}
		}
		focusable := node.Data == "button" || node.Data == "input" || node.Data == "select" || node.Data == "textarea" || (node.Data == "a" && href != "")
		if focusable {
			first = append(first, href)
			if len(first) == 2 {
				break
			}
		}
	}
	if len(first) != 2 || first[0] != "#main-content" || first[1] != "#navigation" {
		t.Errorf("%s first focusable links = %v, want main then navigation skip links", path, first)
	}
}

func assertPageBreadcrumb(t *testing.T, nodes []*html.Node, path string) {
	t.Helper()
	var expected string
	switch path {
	case "/server/preferences/tokens", "/server/preferences/sync":
		expected = "/server/preferences"
	case "/server/help/mcp":
		expected = "/server/help"
	}
	count, correct := 0, false
	for _, node := range nodes {
		if node.Type != html.ElementNode || node.Data != "nav" {
			continue
		}
		for _, attr := range node.Attr {
			if attr.Key == "class" && containsClass(attr.Val, "breadcrumb") {
				count++
				correct = correct || hasDescendantHref(node, expected)
			}
		}
	}
	if expected == "" && (path == "/server/preferences" || path == "/server/help") && count != 0 {
		t.Errorf("hub %s has a breadcrumb", path)
	}
	if expected != "" && (count != 1 || !correct) {
		t.Errorf("sub-page %s has %d breadcrumbs to parent %s", path, count, expected)
	}
}

func hasDescendantHref(node *html.Node, href string) bool {
	if node.Type == html.ElementNode && node.Data == "a" {
		for _, attr := range node.Attr {
			if attr.Key == "href" && attr.Val == href {
				return true
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if hasDescendantHref(child, href) {
			return true
		}
	}
	return false
}
