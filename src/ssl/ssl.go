// Package ssl builds the server's TLS configuration and ACME challenge handlers.
package ssl

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/certmgr"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/mode"
)

// Options contains the inputs required to configure TLS for a server.
type Options struct {
	Config       *config.Config
	ConfigDir    string
	InternalName string
	OutputLang   string
	Database     db.Handle
	OnRenewed    func(host string, notAfter time.Time)
}

// BuildTLSConfig returns the TLS config and HTTP-01 challenge wrapper for the
// configured listener. TLS is active when server.ssl.enabled is true, on
// port 443, or on the second port of a dual-port listener.
func BuildTLSConfig(opts Options) (*tls.Config, func(http.Handler) http.Handler, error) {
	cfg := opts.Config
	if cfg == nil {
		return nil, nil, fmt.Errorf("tls: configuration is required")
	}
	if !cfg.Server.TLS.Enabled && !portIncludes(cfg.Server.Port, 443) && len(strings.Split(cfg.Server.Port, ",")) != 2 {
		return nil, nil, nil
	}
	if (cfg.Server.TLS.Cert == "") != (cfg.Server.TLS.Key == "") {
		return nil, nil, fmt.Errorf("tls: server.ssl.cert and server.ssl.key must be configured together")
	}
	minVersion := uint16(tls.VersionTLS12)
	switch strings.TrimSpace(cfg.Server.TLS.MinVersion) {
	case "", "TLS1.2":
	case "TLS1.3":
		minVersion = tls.VersionTLS13
	default:
		return nil, nil, fmt.Errorf("tls: unsupported server.ssl.min_version %q", cfg.Server.TLS.MinVersion)
	}
	letsencrypt := cfg.Server.TLS.LetsEncrypt
	domains := tlsDomains(letsencrypt.Domains, fqdn.GetFQDN(opts.InternalName, mode.IsAppModeDev()))
	host := domains[0]
	if cfg.Server.TLS.Cert != "" {
		certPath, err := resolveConfigPath(opts.ConfigDir, cfg.Server.TLS.Cert)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: resolve server.ssl.cert: %w", err)
		}
		keyPath, err := resolveConfigPath(opts.ConfigDir, cfg.Server.TLS.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: resolve server.ssl.key: %w", err)
		}
		if err := certmgr.ValidateCertificateFiles(certPath, keyPath, domains); err != nil {
			return nil, nil, fmt.Errorf("tls: configured certificate is invalid: %w", err)
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: load configured certificate: %w", err)
		}
		return &tls.Config{MinVersion: minVersion, Certificates: []tls.Certificate{certificate}}, nil, nil
	}

	if !letsencrypt.Enabled {
		found, err := certmgr.FindCertificateForDomains(opts.ConfigDir, domains)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: search configured certificates: %w", err)
		}
		if found == nil {
			paths := certmgr.LookupOrder(opts.ConfigDir, host)
			checked := make([]string, 0, len(paths))
			for _, candidate := range paths {
				checked = append(checked, candidate.CertPath)
			}
			return nil, nil, fmt.Errorf("tls: no valid certificate found; checked %s; set server.ssl.letsencrypt.enabled to request one", strings.Join(checked, ", "))
		}
		certificate, err := tls.LoadX509KeyPair(found.CertPath, found.KeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: load certificate from %s: %w", found.CertPath, err)
		}
		return &tls.Config{MinVersion: minVersion, Certificates: []tls.Certificate{certificate}}, nil, nil
	}
	if fqdn.IsDevTLD(host, opts.InternalName) {
		return nil, nil, fmt.Errorf("tls: %q is a dev-only TLD, skipping certificate issuance", host)
	}
	if letsencrypt.Challenge == "dns-01" {
		if letsencrypt.DNSProvider == "" {
			return nil, nil, fmt.Errorf("tls: server.ssl.letsencrypt.dns_provider is required for dns-01")
		}
		credentials, err := config.DNSCredentialValues(cfg)
		if err != nil {
			return dnsTLSFailureConfig(err), nil, err
		}
		tlsConfig, err := certmgr.NewDNSTLSConfig(opts.ConfigDir, host, letsencrypt.DNSProvider, letsencrypt.Email, credentials, domains, letsencrypt.Staging, func(notAfter time.Time, renewed bool) {
			stamp := time.Now().UTC().Format(time.RFC3339)
			if opts.Database != nil {
				if err := db.SetSecret(context.Background(), opts.Database, db.SecretDNSValidatedAt, stamp); err != nil {
					fmt.Fprintln(os.Stderr, dnsTimestampFailureMessage(opts.OutputLang, opts.InternalName))
				}
			}
			if renewed && opts.OnRenewed != nil {
				opts.OnRenewed(host, notAfter)
			}
		})
		if err != nil {
			return dnsTLSFailureConfig(err), nil, err
		}
		tlsConfig.MinVersion = minVersion
		return tlsConfig, nil, nil
	}

	tlsConfig, manager := certmgr.NewTLSConfig(opts.ConfigDir, domains, letsencrypt.Email, letsencrypt.Staging, func(notAfter time.Time) {
		if opts.OnRenewed != nil {
			opts.OnRenewed(host, notAfter)
		}
	})
	var challengeHandler func(http.Handler) http.Handler
	if letsencrypt.Challenge == "http-01" {
		challengeHandler = func(fallback http.Handler) http.Handler {
			return certmgr.HTTPHandler(manager, fallback)
		}
		protocols := tlsConfig.NextProtos[:0]
		for _, protocol := range tlsConfig.NextProtos {
			if protocol != "acme-tls/1" {
				protocols = append(protocols, protocol)
			}
		}
		tlsConfig.NextProtos = protocols
	}
	tlsConfig.MinVersion = minVersion
	return tlsConfig, challengeHandler, nil
}

func tlsDomains(configured []string, resolved string) []string {
	if len(configured) > 0 {
		return append([]string(nil), configured...)
	}
	domains := []string{resolved}
	seen := map[string]struct{}{strings.ToLower(strings.TrimSpace(resolved)): {}}
	for _, domain := range fqdn.GetAllDomains() {
		domain = strings.TrimSpace(domain)
		key := strings.ToLower(domain)
		if domain == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func dnsTimestampFailureMessage(lang, binaryName string) string {
	return i18n.TranslateFormat(lang, "cli.startup.dns_timestamp_failed", map[string]string{
		"binary_name": binaryName,
	})
}

func resolveConfigPath(configDir, value string) (string, error) {
	if filepath.IsAbs(value) {
		return filepath.Clean(value), nil
	}
	return filepath.Abs(filepath.Join(configDir, value))
}

func dnsTLSFailureConfig(cause error) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, cause
		},
	}
}

func portIncludes(setting string, wanted int) bool {
	for _, part := range strings.Split(setting, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && port == wanted {
			return true
		}
	}
	return false
}
