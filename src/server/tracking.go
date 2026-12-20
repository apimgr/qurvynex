package server

import (
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/qurvynex/src/config"
)

type tracker struct {
	tags string
	body string
}

func jsString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackerFor(cfg config.Tracking) (tracker, bool) {
	if config.ValidateTracking(cfg) != nil || cfg.Type == "" || cfg.Type == "none" {
		return tracker{}, false
	}
	base := strings.TrimRight(cfg.URL, "/")
	id := html.EscapeString(cfg.ID)
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return tracker{tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`, body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)};gtag('js',new Date());gtag('config'," + jsString(cfg.ID) + ");"}, true
		}
		return tracker{tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`, body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;ga('create'," + jsString(cfg.ID) + ",'auto');ga('send','pageview');"}, true
	case "matomo", "piwik":
		return tracker{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + jsString(base+"/matomo.php") + "]);_paq.push(['setSiteId'," + jsString(cfg.ID) + "]);var g=document.createElement('script');g.async=true;g.src=" + jsString(base+"/matomo.js") + ";document.head.appendChild(g);"}, true
	case "owa":
		return tracker{body: "var owa_baseUrl=" + jsString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];owa_cmds.push(['setSiteId'," + jsString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if base != "" {
			src = base + "/tracker.js"
		}
		return tracker{tags: `<script defer src="` + html.EscapeString(src) + `" data-site="` + id + `"></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if base != "" {
			src = base + "/js/script.js"
		}
		return tracker{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return tracker{tags: `<script defer src="` + html.EscapeString(base+"/script.js") + `" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return tracker{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		beacon, _ := json.Marshal(map[string]string{"token": cfg.ID})
		return tracker{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='` + html.EscapeString(string(beacon)) + `'></script>`}, true
	default:
		return tracker{}, false
	}
}

func trackingMarkup(cfg config.Tracking, consent, overlay bool) template.HTML {
	if !consent || overlay {
		return ""
	}
	t, ok := trackerFor(cfg)
	if !ok {
		return ""
	}
	markup := t.tags
	if t.body != "" {
		markup += `<script async src="/server/tracking.js"></script>`
	}
	return template.HTML(markup)
}

func trackingNoscript(cfg config.Tracking, consent, overlay bool) template.HTML {
	if !consent || overlay || cfg.Type != "simple" {
		return ""
	}
	return template.HTML(`<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade" /></noscript>`)
}

func (fd *frontendDeps) trackingScriptHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	cfg := fd.cfg
	if current := fd.branding.load(cfg); current != nil && current.Config != nil {
		cfg = current.Config
	}
	if (fd.resolver != nil && fd.resolver.IsOverlay(r)) || !readConsent(r).Analytics || !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		http.NotFound(w, r)
		return
	}
	t, ok := trackerFor(cfg.Server.Tracking)
	if !ok || t.body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = w.Write([]byte(t.body))
}
