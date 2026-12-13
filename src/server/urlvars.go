// URL & FQDN detection and the trusted-proxies trust gate, per AI.md
// PART 12 "Trusted Proxies" and PART 8 "URL Detection".
package server

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/shortner/src/fqdn"
)

// alwaysTrustedCIDRs are the private/loopback/link-local ranges trusted
// regardless of configuration, per AI.md PART 12 "Trusted Proxies".
var alwaysTrustedCIDRs = []string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
	"169.254.0.0/16",
	"fe80::/10",
}

// ProxyResolver evaluates the trusted_proxies gate and resolves
// {proto}/{fqdn}/{port} and the client IP from reverse-proxy headers, per
// AI.md PART 12 "Trusted Proxies" and PART 8 "URL Detection". Hostname
// entries in `additional` are refreshed every five minutes.
type ProxyResolver struct {
	nets           []*net.IPNet
	additional     []string
	additionalNets []*net.IPNet
	trustMu        sync.RWMutex
	refreshMu      sync.Mutex
	ips            map[string]bool
	lastDNSUpdate  time.Time
	startupOrigin  atomic.Pointer[urlOrigin]
	baseURL        atomic.Pointer[string]
	// overlayMu guards overlayHosts, which holds the live `.onion` and
	// `.b32.i2p` addresses (AI.md PART 31). They are only known once the
	// provider has published them, and change on every regeneration, so
	// they are set after construction rather than read from server.yml.
	overlayMu      sync.RWMutex
	overlayHosts   map[OverlayNetwork]string
	domainLearning domainLearningState
}

type urlOrigin struct {
	proto string
	host  string
	port  string
	base  string
}

// NewProxyResolver builds a resolver trusting the always-trusted private
// ranges plus every IP/CIDR/hostname in additional. Hostnames are refreshed
// every five minutes; a lookup failure omits that entry rather than failing
// startup, per the Config Validation Rule.
func NewProxyResolver(additional []string) *ProxyResolver {
	r := &ProxyResolver{ips: make(map[string]bool), additional: append([]string(nil), additional...)}
	for _, cidr := range alwaysTrustedCIDRs {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			r.nets = append(r.nets, n)
		}
	}
	r.refreshAdditional(true)
	return r
}

// refreshAdditional refreshes configured address and DNS entries at startup
// and every five minutes thereafter.
func (r *ProxyResolver) refreshAdditional(force bool) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if !force && time.Since(r.lastDNSUpdate) < 5*time.Minute {
		return
	}
	r.lastDNSUpdate = time.Now()
	resolved := make(map[string]bool)
	additionalNets := make([]*net.IPNet, 0)
	for _, entry := range r.additional {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			additionalNets = append(additionalNets, network)
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			resolved[ip.String()] = true
			continue
		}
		if addrs, err := net.LookupHost(entry); err == nil {
			for _, a := range addrs {
				if ip := net.ParseIP(a); ip != nil {
					resolved[ip.String()] = true
				}
			}
		}
	}
	r.trustMu.Lock()
	r.ips = resolved
	r.additionalNets = additionalNets
	r.trustMu.Unlock()
}

// IsTrustedPeer reports whether remoteAddr (an "IP:port" or bare IP, as
// found in http.Request.RemoteAddr) is a trusted reverse proxy.
func (r *ProxyResolver) IsTrustedPeer(remoteAddr string) bool {
	r.refreshAdditional(false)
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	r.trustMu.RLock()
	trusted := r.ips[ip.String()]
	if !trusted {
		for _, n := range r.additionalNets {
			if n.Contains(ip) {
				trusted = true
				break
			}
		}
	}
	r.trustMu.RUnlock()
	if trusted {
		return true
	}
	for _, n := range r.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// forwardedForHeaders are checked in priority order for the client IP, per
// AI.md PART 8 "Client IP Detection". Only honored from a trusted peer.
var forwardedForHeaders = []string{
	"CF-Connecting-IP",
	"True-Client-IP",
	"X-Real-IP",
}

// ResolveClientIP returns the request's client IP, honoring reverse-proxy
// headers only when the immediate TCP peer is trusted, per AI.md PART 8
// "Client IP Detection" and PART 12 "Middleware ordering — preserve the
// original TCP peer".
func (r *ProxyResolver) ResolveClientIP(req *http.Request) string {
	// AI.md PART 31 "Tor Request Logging & Identity": the peer of an overlay
	// request is the local daemon on loopback, so it is never a client
	// identifier. Substituting here covers every consumer at once — access
	// logs, audit trails, rate-limit keys, blocklists — so 127.0.0.1 can
	// never be recorded as a Tor client IP.
	if identity := r.OverlayClientIdentity(req); identity != "" {
		return identity
	}
	if !r.IsTrustedPeer(req.RemoteAddr) {
		return stripPort(req.RemoteAddr)
	}
	for _, h := range forwardedForHeaders {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	if v := req.Header.Get("X-Forwarded-For"); v != "" {
		parts := strings.Split(v, ",")
		if leftmost := strings.TrimSpace(parts[0]); leftmost != "" {
			return leftmost
		}
	}
	if v := strings.TrimSpace(req.Header.Get("X-Client-IP")); v != "" {
		return v
	}
	return stripPort(req.RemoteAddr)
}

// stripPort removes a trailing ":port" from addr, if present.
func stripPort(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// GetURLVars resolves {proto}, {fqdn}, {port} for req, per AI.md PART 8
// "URL Detection". Proxy headers are only honored from a trusted peer.
//
// AI.md PART 12 "Tor Request Detection" makes overlay detection priority 0:
// it is evaluated before any reverse-proxy header, is always trusted with no
// trusted_proxies check, forces `http` (an overlay address can never be
// https), and strips the port so an absolute URL is always
// `http://{onion_address}{path}`.
func (r *ProxyResolver) GetURLVars(req *http.Request) (proto, fqdn, port string) {
	if network := r.OverlayOf(req); network != OverlayNone {
		host := req.Host
		if OverlayHostNetwork(host) != network {
			// The connection arrived on the overlay backend listener but the
			// client sent some other Host. The overlay address is the only
			// name this request may be answered under, so fall back to the
			// running service's own address rather than echoing the clearnet
			// host back over the onion.
			if overlayHost := r.overlayHost(network); overlayHost != "" {
				host = overlayHost
			}
		}
		overlayFQDN, _ := splitHostPort(host)
		return "http", overlayFQDN, ""
	}

	trusted := r.IsTrustedPeer(req.RemoteAddr)

	proto = "http"
	if req.TLS != nil {
		proto = "https"
	}
	// Priority per AI.md PART 8 "{proto} Resolution": X-Forwarded-Proto,
	// X-Forwarded-Ssl, X-Url-Scheme, Front-End-Https (Microsoft), then the
	// TLS state of the connection, then "http".
	if trusted {
		switch {
		case req.Header.Get("X-Forwarded-Proto") != "":
			proto = strings.ToLower(strings.TrimSpace(strings.Split(req.Header.Get("X-Forwarded-Proto"), ",")[0]))
		case strings.EqualFold(req.Header.Get("X-Forwarded-Ssl"), "on"):
			proto = "https"
		case strings.EqualFold(req.Header.Get("X-Forwarded-Ssl"), "off"):
			proto = "http"
		case strings.EqualFold(req.Header.Get("X-Url-Scheme"), "https"):
			proto = "https"
		case strings.EqualFold(req.Header.Get("X-Url-Scheme"), "http"):
			proto = "http"
		case strings.EqualFold(req.Header.Get("Front-End-Https"), "on"):
			proto = "https"
		}
	}

	host := req.Host
	forwardedHost := false
	if trusted {
		for _, h := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
				host = v
				forwardedHost = true
				break
			}
		}
	}
	fqdn, hostPort := splitHostPort(host)
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	port = hostPort
	// X-Real-Port is the nginx alternative to X-Forwarded-Port (AI.md
	// PART 8 "Port Detection").
	if trusted {
		for _, h := range []string{"X-Forwarded-Port", "X-Real-Port"} {
			if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
				port = v
				break
			}
		}
		if forwardedHost {
			r.observeTrustedURL(fqdn, proto, port)
		}
	}
	if !validResolvedHost(fqdn) || !r.requestHostAllowed(fqdn) {
		if origin := r.startupOrigin.Load(); origin != nil {
			return origin.proto, origin.host, origin.port
		}
		return proto, "", ""
	}
	return proto, fqdn, port
}

func validResolvedHost(host string) bool {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.EqualFold(host, "localhost") || len(host) > 253 || strings.ContainsAny(host, " /\\@?#") {
		return false
	}
	if net.ParseIP(host) != nil {
		return !net.ParseIP(host).IsLoopback()
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !validHostnameCharacter(char) {
				return false
			}
		}
	}
	return true
}

func validHostnameCharacter(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-'
}

func validBaseURLCharacter(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-'
}

func (r *ProxyResolver) requestHostAllowed(host string) bool {
	r.domainLearning.mu.RLock()
	devMode, projectName := r.domainLearning.devMode, r.domainLearning.projectName
	r.domainLearning.mu.RUnlock()
	if !fqdn.IsValidHost(host, devMode, projectName) {
		return false
	}
	domains := fqdn.GetAllDomains()
	if len(domains) == 0 {
		return true
	}
	return r.domainLearning.AllowsHost(host, domains)
}

// splitHostPort splits a "host" or "host:port" value into its parts. If
// host has no port, port is "".
func splitHostPort(host string) (fqdn, port string) {
	if h, p, err := net.SplitHostPort(host); err == nil {
		return h, p
	}
	return host, ""
}

// BuildURL builds an absolute URL for reqPath using req's resolved
// {proto}/{fqdn}/{port}, per AI.md PART 8 "URL Builder". Default ports
// (80/443) are stripped.
func (r *ProxyResolver) BuildURL(req *http.Request, reqPath string) string {
	proto, fqdn, port := r.GetURLVars(req)
	path := normalizeURLPath(reqPath)
	if fqdn == "" {
		return path
	}
	var b strings.Builder
	b.WriteString(proto)
	b.WriteString("://")
	b.WriteString(formatURLHost(fqdn))
	if port != "" && !isDefaultPort(proto, port) {
		b.WriteByte(':')
		b.WriteString(port)
	}
	base := r.ResolveBaseURL(req)
	if base != "/" && path != "/" {
		path = base + path
	} else if base != "/" {
		path = base + "/"
	}
	b.WriteString(path)
	return b.String()
}

// BuildAbsoluteURL constructs a public absolute URL when a safe host resolves.
func (r *ProxyResolver) BuildAbsoluteURL(req *http.Request, reqPath string) (string, bool) {
	proto, host, _ := r.GetURLVars(req)
	if host == "" {
		return "", false
	}
	if proto != "http" && proto != "https" {
		return "", false
	}
	return r.BuildURL(req, reqPath), true
}

// ResolveBaseURL selects a trusted proxy prefix, then the configured prefix.
func (r *ProxyResolver) ResolveBaseURL(req *http.Request) string {
	if req != nil && r.IsTrustedPeer(req.RemoteAddr) {
		for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := strings.TrimSpace(req.Header.Get(header)); value != "" {
				if prefix, ok := normalizeBaseURL(value); ok {
					return prefix
				}
			}
		}
	}
	if value := r.baseURL.Load(); value != nil && *value != "" {
		return *value
	}
	return "/"
}

func normalizeBaseURL(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return "/", true
	}
	if strings.ContainsAny(value, "?#\\") {
		return "", false
	}
	segments := make([]string, 0)
	for _, segment := range strings.Split(strings.Trim(value, "/"), "/") {
		if segment == "" {
			continue
		}
		if segment == "." || segment == ".." {
			return "", false
		}
		for _, char := range segment {
			if !validBaseURLCharacter(char) {
				return "", false
			}
		}
		segments = append(segments, segment)
	}
	if len(segments) == 0 {
		return "/", true
	}
	return "/" + strings.Join(segments, "/"), true
}

func normalizeURLPath(value string) string {
	if value == "" {
		return "/"
	}
	if !strings.HasPrefix(value, "/") {
		return "/" + value
	}
	return value
}

// SetStartupOrigin atomically replaces the config-backed URL origin used
// before any request arrives. Empty hosts disable startup URL generation.
func (r *ProxyResolver) SetStartupOrigin(proto, host, port, base string) {
	if normalized, ok := normalizeBaseURL(base); ok {
		base = normalized
	} else {
		base = "/"
	}
	baseValue := base
	r.baseURL.Store(&baseValue)
	host = strings.TrimSpace(host)
	if !validResolvedHost(host) || (proto != "http" && proto != "https") {
		r.startupOrigin.Store(nil)
		return
	}
	r.startupOrigin.Store(&urlOrigin{proto: proto, host: host, port: port, base: base})
}

// BuildStartupURL builds an absolute URL from the current configured origin
// without consulting request headers, Host, or server.fqdn.
func (r *ProxyResolver) BuildStartupURL(reqPath string) (string, bool) {
	origin := r.startupOrigin.Load()
	if origin == nil {
		return "", false
	}
	return buildStartupURL(*origin, reqPath)
}

func (r *ProxyResolver) BuildStartupURLVariant(proto, port, reqPath string) (string, bool) {
	origin := r.startupOrigin.Load()
	if origin == nil || (proto != "http" && proto != "https") {
		return "", false
	}
	variant := *origin
	variant.proto = proto
	variant.port = port
	return buildStartupURL(variant, reqPath)
}

func buildStartupURL(origin urlOrigin, reqPath string) (string, bool) {
	path := reqPath
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if origin.base != "/" {
		path = origin.base + path
	}
	port := origin.port
	if port != "" && !isDefaultPort(origin.proto, port) {
		return origin.proto + "://" + formatURLHost(origin.host) + ":" + port + path, true
	}
	return origin.proto + "://" + formatURLHost(origin.host) + path, true
}

func formatURLHost(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return host
}

// isDefaultPort reports whether port is the implicit default for proto.
func isDefaultPort(proto, port string) bool {
	return (proto == "http" && port == "80") || (proto == "https" && port == "443")
}
