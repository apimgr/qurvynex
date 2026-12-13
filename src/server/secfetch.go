// Fetch Metadata request validation, per AI.md PART 11 "Sec-Fetch-*
// Request Validation".
package server

import (
	"net/http"
	"strings"

	"github.com/apimgr/shortner/src/apperr"
	"github.com/apimgr/shortner/src/config"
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
		if !frontendRequestPath(r.URL.Path) || !d.cfgHeaders.SecFetchValidation || !stateChangingMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		// A Bearer/API token is not carried by a cross-site form POST, so
		// its presence rules out the browser-driven CSRF class this layer
		// defends against.
		hasToken := ExtractToken(r) != ""

		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" && !hasToken && !isCSRFExempt(r.URL.Path, d.currentCSRFConfig()) {
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}

		next.ServeHTTP(w, r)
	})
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
