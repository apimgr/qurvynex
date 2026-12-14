// Package fqdn implements validated host resolution, development-TLD
// detection, and display URL selection per AI.md PART 15.
package fqdn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

var publicIPv4 atomic.Value
var publicIPv6 atomic.Value
var domainLogMu sync.Mutex
var loggedDomainEntries = make(map[string]struct{})

type trustedPeerContextKey struct{}

var publicIPLookupURLs = []string{
	"http://ifcfg.us",
	"http://ifconfig.co/ip",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

// devOnlyTLDs are the static reserved/local TLDs that never get a public
// Let's Encrypt certificate, per AI.md PART 15 "Static Dev TLDs".
var devOnlyTLDs = map[string]bool{
	"local": true, "test": true, "example": true, "invalid": true,
	"localhost": true, "lan": true, "internal": true, "home": true,
	"localdomain": true, "home.arpa": true, "intranet": true,
	"corp": true, "private": true,
}

// GetAllDomains returns every domain in the DOMAIN env var (comma-
// separated), trimmed, in the order given. Returns nil if DOMAIN is unset.
func GetAllDomains() []string {
	domain := os.Getenv("DOMAIN")
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ",")
	domains := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		d := NormalizeDomainEntry(p)
		if d == "" {
			logDomainEntry("WARN", p, "invalid DOMAIN entry")
			continue
		}
		if strings.TrimSpace(p) != d {
			logDomainEntry("INFO", p, "normalized DOMAIN entry to "+d)
		}
		if _, ok := seen[d]; ok {
			logDomainEntry("INFO", p, "duplicate DOMAIN entry after normalization: "+d)
			continue
		}
		seen[d] = struct{}{}
		if IsValidHost(d, true, "") {
			domains = append(domains, d)
		} else {
			logDomainEntry("WARN", p, "invalid DOMAIN entry")
		}
	}
	if len(domains) == 0 {
		return nil
	}
	return domains
}

// NormalizeDomainEntry converts an operator-supplied DOMAIN value to a bare,
// lowercase host. The scheme is discarded and never affects protocol choice.
func NormalizeDomainEntry(entry string) string {
	e := strings.TrimSpace(entry)
	if i := strings.Index(e, "://"); i >= 0 {
		scheme := strings.ToLower(e[:i])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		e = e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if strings.Contains(e, "@") {
		return ""
	}
	if host, _, err := net.SplitHostPort(e); err == nil {
		e = host
	}
	return strings.TrimSuffix(strings.ToLower(e), ".")
}

func logDomainEntry(level, entry, message string) {
	key := level + "\x00" + entry + "\x00" + message
	domainLogMu.Lock()
	if _, logged := loggedDomainEntries[key]; logged {
		domainLogMu.Unlock()
		return
	}
	loggedDomainEntries[key] = struct{}{}
	domainLogMu.Unlock()
	loggedEntry := NormalizeDomainEntry(entry)
	if loggedEntry == "" {
		loggedEntry = "<invalid DOMAIN entry>"
	}
	log.Printf("%s %s: %s", level, message, loggedEntry)
}

// GetFQDN resolves a validated host without inventing localhost when no
// safe value is available. Development mode permits local and project TLDs.
func GetFQDN(projectName string, devMode bool) string {
	for _, candidate := range GetAllDomains() {
		lower := strings.ToLower(candidate)
		if strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
			continue
		}
		if IsValidHost(candidate, devMode, projectName) {
			return candidate
		}
	}
	if hostname, err := os.Hostname(); err == nil && hostname != "" && !isLoopback(hostname) && IsValidHost(hostname, devMode, projectName) {
		return hostname
	}
	if hostname := os.Getenv("HOSTNAME"); hostname != "" && !isLoopback(hostname) && IsValidHost(hostname, devMode, projectName) {
		return hostname
	}
	if ipv6 := GlobalIPv6(); ipv6 != "" {
		return ipv6
	}
	return GlobalIPv4()
}

// WithTrustedPeer marks a request whose original TCP peer passed trusted-proxy
// validation. Forwarding headers are ignored unless this marker is present.
func WithTrustedPeer(r *http.Request) *http.Request {
	if r == nil {
		return nil
	}
	return r.WithContext(context.WithValue(r.Context(), trustedPeerContextKey{}, true))
}

// GetHostFromRequest resolves trusted forwarding headers, then an allowed
// request Host, before falling back to static host sources.
func GetHostFromRequest(r *http.Request, projectName string, devMode bool) string {
	if r != nil {
		if trusted, _ := r.Context().Value(trustedPeerContextKey{}).(bool); trusted {
			for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
				if value := requestHostValue(r.Header.Get(header)); allowedRequestHost(value, devMode, projectName) {
					return value
				}
			}
		}
		if host := requestHostValue(r.Host); allowedRequestHost(host, devMode, projectName) {
			return host
		}
	}
	return GetFQDN(projectName, devMode)
}

func requestHostValue(value string) string {
	value = strings.TrimSpace(strings.Split(value, ",")[0])
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

func allowedRequestHost(host string, devMode bool, projectName string) bool {
	if !validRequestHostname(host, devMode, projectName) {
		return false
	}
	domains := GetAllDomains()
	for _, allowed := range domains {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	if len(domains) >= 2 {
		base := effectiveBase(domains[0])
		if base != "" {
			allSameBase := true
			for _, allowed := range domains[1:] {
				if effectiveBase(allowed) != base {
					allSameBase = false
					break
				}
			}
			if allSameBase && !strings.EqualFold(host, base) && effectiveBase(host) == base {
				return true
			}
		}
	}
	return IsOwnIdentityHost(host)
}

func validRequestHostname(host string, devMode bool, projectName string) bool {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return true
	}
	if IsValidHost(host, devMode, projectName) {
		return true
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/\\@?#\x00\r\n\t ") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			isASCIIAlphaNumeric := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
			if !isASCIIAlphaNumeric && r != '-' {
				return false
			}
		}
	}
	return true
}

// IsOwnIdentityHost reports whether host names this node itself without relying
// on request-controlled data.
func IsOwnIdentityHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		interfaces, err := net.Interfaces()
		if err != nil {
			return false
		}
		for _, networkInterface := range interfaces {
			addresses, err := networkInterface.Addrs()
			if err != nil {
				continue
			}
			for _, address := range addresses {
				var interfaceIP net.IP
				switch typed := address.(type) {
				case *net.IPNet:
					interfaceIP = typed.IP
				case *net.IPAddr:
					interfaceIP = typed.IP
				default:
					interfaceIP, _, _ = net.ParseCIDR(address.String())
				}
				if interfaceIP == nil {
					interfaceIP = net.ParseIP(address.String())
				}
				if interfaceIP != nil && interfaceIP.Equal(ip) {
					return true
				}
			}
		}
		return false
	}
	hostname, err := os.Hostname()
	if err != nil {
		return false
	}
	return strings.EqualFold(host, strings.TrimSuffix(strings.TrimSpace(hostname), "."))
}

func effectiveBase(host string) string {
	base, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return base
}

// IsValidHost accepts DNS names with a public suffix. In development mode it
// also accepts project-specific and reserved local names. IP literals are
// addresses, not host names, and are never accepted here.
func IsValidHost(host string, devMode bool, projectName string) bool {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, "/\\@?#\x00\r\n\t ") || strings.HasSuffix(host, ".") {
		return false
	}
	lower := strings.ToLower(host)
	if strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
		return false
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return false
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			default:
				return false
			}
		}
	}
	if devMode && (IsDevTLD(host, projectName) || !strings.Contains(host, ".")) {
		return true
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

// GetDisplayURL returns one usable URL, or an empty string when no safe host
// resolves. Development-only names fall back to a global interface address.
func GetDisplayURL(projectName string, port int, isHTTPS, devMode bool) string {
	host := GetDisplayHost(projectName, devMode)
	if host == "" {
		return ""
	}
	return formatURL(host, port, isHTTPS)
}

// GetDisplayHost prefers a production host and falls back from development
// names to a global address suitable for remote access.
func GetDisplayHost(projectName string, devMode bool) string {
	host := GetFQDN(projectName, devMode)
	if host != "" && !IsDevTLD(host, projectName) {
		return host
	}
	if ip := GlobalIPv6(); ip != "" {
		return "[" + ip + "]"
	}
	if ip := GlobalIPv4(); ip != "" {
		return ip
	}
	return ""
}

func formatURL(host string, port int, isHTTPS bool) string {
	scheme, defaultPort := "http", 80
	if isHTTPS {
		scheme, defaultPort = "https", 443
	}
	if port <= 0 || port == defaultPort {
		return scheme + "://" + host
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// isLoopback reports whether host is "localhost" or a loopback IP.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// getGlobalIPv6 returns the first public IPv6 address on any local
// interface, excluding loopback/link-local/unique-local ranges.
func getGlobalIPv6() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			ip := ipnet.IP
			if ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				return ip.String()
			}
		}
	}
	return ""
}

// GlobalIPv4 returns the last validated public IPv4 address discovered by
// the scheduled external lookup, or "" when no lookup has succeeded.
func GlobalIPv4() string {
	if value, ok := publicIPv4.Load().(string); ok && value != "" {
		return value
	}
	return ""
}

// GlobalIPv6 returns the last validated public IPv6 lookup result, or a
// global unicast IPv6 address from a local interface as the specified fallback.
func GlobalIPv6() string {
	if value, ok := publicIPv6.Load().(string); ok && value != "" {
		return value
	}
	return getGlobalIPv6()
}

// RefreshPublicIPs refreshes public IPv4 and IPv6 addresses independently
// over their respective network families. A local IPv6 address remains the
// fallback when every external IPv6 provider fails.
func RefreshPublicIPs(ctx context.Context) error {
	type result struct {
		family string
		ip     net.IP
		err    error
	}
	results := make(chan result, 2)
	for _, family := range []string{"tcp4", "tcp6"} {
		go func(family string) {
			client := publicIPClientForFamily(family)
			ip, err := lookupPublicIP(ctx, family, publicIPLookupURLs, client)
			results <- result{family: family, ip: ip, err: err}
		}(family)
	}
	var errs []error
	successes := 0
	for range 2 {
		item := <-results
		if item.err != nil {
			if item.family == "tcp6" {
				if fallback := getGlobalIPv6(); fallback != "" {
					publicIPv6.Store(fallback)
					successes++
					continue
				}
			}
			errs = append(errs, fmt.Errorf("%s lookup: %w", item.family, item.err))
			continue
		}
		successes++
		if item.family == "tcp4" {
			publicIPv4.Store(item.ip.String())
		} else {
			publicIPv6.Store(item.ip.String())
		}
	}
	if successes == 0 {
		return errors.Join(errs...)
	}
	return nil
}

func publicIPClientForFamily(family string) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, family, address)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func lookupPublicIP(ctx context.Context, family string, urls []string, client *http.Client) (net.IP, error) {
	var errs []error
	for _, endpoint := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		response, err := client.Do(req)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", endpoint, err))
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 65))
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("%s: HTTP %d", endpoint, response.StatusCode))
			continue
		}
		if readErr != nil || closeErr != nil {
			errs = append(errs, errors.Join(readErr, closeErr))
			continue
		}
		if len(body) > 64 {
			errs = append(errs, fmt.Errorf("%s: response exceeds 64 bytes", endpoint))
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(string(body)))
		if !isPublicFamilyIP(ip, family) {
			errs = append(errs, fmt.Errorf("%s: response is not a bare public address for %s", endpoint, family))
			continue
		}
		return ip, nil
	}
	return nil, errors.Join(errs...)
}

func isPublicFamilyIP(ip net.IP, family string) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if family == "tcp4" {
		return ip.To4() != nil
	}
	return ip.To4() == nil
}

// IsDevTLD reports whether host is a development-only TLD that must never
// receive a public Let's Encrypt certificate, per AI.md PART 15 "Dev TLD
// Handling": the project's own name as a TLD (and `{project_name}.local` /
// `{project_name}.test`), plus the static RFC 6761 / locally-reserved TLD
// set.
func IsDevTLD(host, projectName string) bool {
	lower := strings.ToLower(host)

	if projectName != "" {
		pn := strings.ToLower(projectName)
		if lower == pn || strings.HasSuffix(lower, "."+pn) {
			return true
		}
	}

	for tld := range devOnlyTLDs {
		if lower == tld || strings.HasSuffix(lower, "."+tld) {
			return true
		}
	}

	return false
}
