package server

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/apimgr/shortner/src/fqdn"
	"github.com/apimgr/shortner/src/mode"
)

func dualPortRedirectMiddleware(httpsPort, binaryName string, resolver *ProxyResolver, next http.Handler) http.Handler {
	primaryHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn.GetDisplayHost(binaryName, mode.IsAppModeDev()))), ".")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || remoteIsLoopback(r.RemoteAddr) {
			next.ServeHTTP(w, r)
			return
		}
		if overlayFromContext(r.Context()) != OverlayNone || isOverlayHostname(r.Host) {
			next.ServeHTTP(w, r)
			return
		}
		host := primaryHost
		requestHost := strings.TrimSpace(r.Host)
		if parsed, _, err := net.SplitHostPort(requestHost); err == nil {
			requestHost = parsed
		}
		requestHost = strings.TrimSuffix(strings.ToLower(strings.Trim(requestHost, "[]")), ".")
		if requestHost != "" && resolver != nil && resolver.requestHostAllowed(requestHost) {
			host = requestHost
		} else if requestHost != "" && requestHost == primaryHost {
			host = requestHost
		}
		if net.ParseIP(host) != nil && strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		port, err := strconv.Atoi(httpsPort)
		if err == nil && port != 443 {
			host = net.JoinHostPort(strings.Trim(host, "[]"), httpsPort)
		}
		destination := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, destination.String(), http.StatusPermanentRedirect)
	})
}

func isOverlayHostname(hostport string) bool {
	host := strings.TrimSpace(hostport)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func remoteIsLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(remote), "[]")
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
