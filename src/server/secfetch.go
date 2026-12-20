// Fetch Metadata request validation, per AI.md PART 11 "Sec-Fetch-*
// Request Validation".
package server

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/security"
)

// stateChangingMethod reports whether the method mutates server state and
// therefore gets Fetch Metadata validation, per AI.md PART 11's
// "Validated on" column: POST/PUT/PATCH/DELETE.
func stateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// secFetchMiddleware rejects cross-site and navigation-form state changes
// that a browser has labelled with Fetch Metadata headers, per AI.md
// PART 11 "Sec-Fetch-* Request Validation".
//
// Validation is present-and-bad reject only: older browsers omit these
// headers entirely, and their absence is treated as a legacy pass-through
// that falls through to the CSRF token check — which still runs either
// way, per the spec's defense-in-depth note.
func (d *deps) secFetchMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !frontendRequestPath(r.URL.Path) || !d.cfgHeaders.SecFetchValidation {
			next.ServeHTTP(w, r)
			return
		}
		site := r.Header.Get("Sec-Fetch-Site")
		dest := r.Header.Get("Sec-Fetch-Dest")
		if dest == "iframe" && site != "same-origin" && site != "none" && !d.frameAncestorAllows(r) {
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}
		if stateChangingMethod(r.Method) && r.Header.Get("Sec-Fetch-User") == "?0" {
			token := ExtractToken(r)
			if token != "" && security.CompareServerToken(token, d.operatorToken()) {
				sendError(w, r, apperr.New(apperr.CodeForbidden))
				return
			}
		}
		if !stateChangingMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		// A Bearer/API token is not carried by a cross-site form POST, so
		// its presence rules out the browser-driven CSRF class this layer
		// defends against.
		hasToken := ExtractToken(r) != ""

		if site == "cross-site" && !hasToken && !isCSRFExempt(r.URL.Path, d.currentCSRFConfig()) {
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (d *deps) frameAncestorAllows(r *http.Request) bool {
	cfg := d.currentConfig()
	if cfg == nil && d.headers != nil {
		cfg = d.headers.cfg
	}
	if cfg == nil {
		return false
	}
	csp := cfg.Web.CSP
	sources := strings.TrimSpace(csp.Override("frame-ancestors"))
	if sources == "" {
		sources = "'self' " + csp.Extra("frame-ancestors")
	}
	if sources == "" {
		return false
	}
	ancestor := r.Header.Get("Origin")
	if ancestor == "" {
		if ref, err := url.Parse(r.Header.Get("Referer")); err == nil && ref.Scheme != "" && ref.Host != "" {
			ancestor = ref.Scheme + "://" + ref.Host
		}
	}
	if ancestor == "" {
		return false
	}
	parsedAncestor, err := url.Parse(ancestor)
	if err != nil || parsedAncestor.Scheme == "" || parsedAncestor.Host == "" {
		return false
	}
	for _, source := range strings.Fields(sources) {
		if source == "*" || source == ancestor {
			return true
		}
		if strings.HasPrefix(source, "https://*.") || strings.HasPrefix(source, "http://*.") {
			parts := strings.SplitN(source, "://*.", 2)
			if len(parts) == 2 && strings.EqualFold(parsedAncestor.Scheme, parts[0]) && strings.HasSuffix(strings.ToLower(parsedAncestor.Hostname()), "."+strings.ToLower(parts[1])) {
				return true
			}
		}
	}
	return false
}

// isCSRFExempt reports whether path is covered by the CSRF exempt-path
// list the Sec-Fetch-Site rule defers to.
func isCSRFExempt(path string, csrf config.CSRF) bool {
	for _, prefix := range csrf.ExemptPaths {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}
