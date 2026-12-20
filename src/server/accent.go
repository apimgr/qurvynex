package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/apimgr/qurvynex/src/config"
)

func (fd *frontendDeps) runtimeCSS() (string, string) {
	settings := fd.branding.load(fd.cfg)
	cfg := fd.cfg
	if settings.Config != nil {
		cfg = settings.Config
	}
	accent := strings.TrimSpace(settings.Accent)
	validAccent := config.IsValidAccent(accent)
	duration := cfg.Server.Notifications.WebUI.Duration
	warningDuration := cfg.Server.Notifications.WebUI.WarningDuration
	var css strings.Builder
	css.WriteString("@layer tokens{\n")
	if validAccent {
		dark := config.AccentForTheme(accent, "dark")
		light := config.AccentForTheme(accent, "light")
		fmt.Fprintf(&css, ":root{--color-primary:%s;--color-primary-bg:%s}\n", dark, accentTint(dark, 15))
		fmt.Fprintf(&css, "html.theme-light{--color-primary:%s;--color-primary-bg:%s}\n", light, accentTint(light, 12))
		fmt.Fprintf(&css, "@media(prefers-color-scheme:light){html.theme-auto{--color-primary:%s;--color-primary-bg:%s}}\n", light, accentTint(light, 12))
	}
	fmt.Fprintf(&css, ":root{--toast-duration:%ss;--toast-duration-warning:%ss}\n", strconv.Itoa(duration), strconv.Itoa(warningDuration))
	css.WriteString("}\n")
	body := css.String()
	sum := sha256.Sum256([]byte(body))
	return body, fmt.Sprintf("%x", sum[:])
}

func (fd *frontendDeps) runtimeCSSStamp(_ *http.Request) string {
	_, stamp := fd.runtimeCSS()
	return stamp
}

func (fd *frontendDeps) runtimeCSSHandler(w http.ResponseWriter, r *http.Request) {
	css, stamp := fd.runtimeCSS()
	if stamp == "" {
		http.NotFound(w, r)
		return
	}
	etag := `"` + stamp + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(css)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(css))
	}
}

func accentTint(value string, alpha int) string {
	color, err := strconv.ParseUint(strings.TrimPrefix(value, "#"), 16, 24)
	if err != nil {
		return "transparent"
	}
	return fmt.Sprintf("rgba(%d,%d,%d,%.2f)", (color>>16)&255, (color>>8)&255, color&255, float64(alpha)/100)
}
