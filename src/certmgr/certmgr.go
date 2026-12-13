// Package certmgr implements the AI.md PART 15 "Certificate Lookup Order",
// "Certificate Directory Structure", "Certificate Management Ownership",
// and "Renewal Rules" sections: given a config directory and FQDN, find the
// best existing certificate (system certbot, app-managed, or user-local),
// validate it, and decide whether an app-managed certificate is due for
// renewal.
//
// ACME issuance is split between autocert's HTTP-01/TLS-ALPN-01 path in
// acme.go and lego's configurable DNS-01 path in dns.go.
package certmgr

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RenewalWindow is how long before expiry an app-managed certificate is
// considered due for renewal, per AI.md PART 15 "Renewal Rules":
// "{config_dir}/ssl/letsencrypt/{fqdn}/ | Daily (03:00) | 30 days or fewer".
const RenewalWindow = 30 * 24 * time.Hour

// Tier identifies which of the four AI.md PART 15 "Certificate Lookup
// Order" locations a certificate was found in.
type Tier string

// The four lookup-order tiers, in priority order (see LookupOrder).
const (
	TierSystemDomain Tier = "system-domain" // /etc/letsencrypt/live/domain/
	TierSystemFQDN   Tier = "system-fqdn"   // /etc/letsencrypt/live/{fqdn}/
	TierAppManaged   Tier = "app-managed"   // {config_dir}/ssl/letsencrypt/{fqdn}/
	TierStaging      Tier = "staging"       // {config_dir}/ssl/letsencrypt/staging/{fqdn}/
	TierLocal        Tier = "local"         // {config_dir}/ssl/local/{fqdn}/
)

// ManagesRenewal reports whether the app auto-renews a certificate found at
// this tier, per AI.md PART 15 "Certificate Management Ownership": only
// TierAppManaged is the app's responsibility.
func (t Tier) ManagesRenewal() bool {
	return t == TierAppManaged
}

// candidate is one entry in the certificate lookup order.
type candidate struct {
	Tier     Tier
	CertPath string
	KeyPath  string
}

// LookupOrder returns the four candidate certificate locations for fqdn,
// in the exact priority order from AI.md PART 15 "Certificate Lookup
// Order".
func LookupOrder(configDir, fqdn string) []candidate {
	return []candidate{
		{TierSystemDomain, "/etc/letsencrypt/live/domain/fullchain.pem", "/etc/letsencrypt/live/domain/privkey.pem"},
		{TierSystemFQDN,
			filepath.Join("/etc/letsencrypt/live", fqdn, "fullchain.pem"),
			filepath.Join("/etc/letsencrypt/live", fqdn, "privkey.pem")},
		{TierAppManaged, filepath.Join(AppManagedDir(configDir, fqdn), "fullchain.pem"), filepath.Join(AppManagedDir(configDir, fqdn), "privkey.pem")},
		{TierLocal, filepath.Join(LocalDir(configDir, fqdn), "cert.pem"), filepath.Join(LocalDir(configDir, fqdn), "key.pem")},
	}
}

// AppManagedDir is {config_dir}/ssl/letsencrypt/{fqdn}, per AI.md PART 15
// "Certificate Directory Structure".
func AppManagedDir(configDir, fqdn string) string {
	return filepath.Join(configDir, "ssl", "letsencrypt", fqdn)
}

// StagingDir keeps test-CA certificates separate from every production lookup
// path so a staging certificate can never be served after switching modes.
func StagingDir(configDir, fqdn string) string {
	return filepath.Join(configDir, "ssl", "letsencrypt", "staging", fqdn)
}

// LocalDir is {config_dir}/ssl/local/{fqdn}, per AI.md PART 15
// "Certificate Directory Structure".
func LocalDir(configDir, fqdn string) string {
	return filepath.Join(configDir, "ssl", "local", fqdn)
}

// Found describes a matched, validated certificate.
type Found struct {
	Tier     Tier
	CertPath string
	KeyPath  string
	NotAfter time.Time
}

// FindCertificate walks LookupOrder(configDir, fqdn) and returns the first
// candidate that exists, is readable, is not expired, and whose CN/SAN
// matches fqdn, per AI.md PART 15 "Certificate Validation". Returns
// (nil, nil) — not an error — if nothing matches; the caller decides
// whether to request a new certificate.
func FindCertificate(configDir, fqdn string) (*Found, error) {
	return FindCertificateForDomains(configDir, []string{fqdn})
}

// FindCertificateForDomains finds the first certificate that is valid for
// every configured name, in the same lookup order as FindCertificate.
func FindCertificateForDomains(configDir string, domains []string) (*Found, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	primary := domains[0]
	for _, c := range LookupOrder(configDir, primary) {
		notAfter, ok := validateCertFilesForDomains(c.CertPath, c.KeyPath, domains)
		if ok && !isStagingCertificate(c.CertPath) {
			return &Found{Tier: c.Tier, CertPath: c.CertPath, KeyPath: c.KeyPath, NotAfter: notAfter}, nil
		}
	}
	return nil, nil
}

func isStagingCertificate(certPath string) bool {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToUpper(cert.Issuer.String()), "(STAGING)")
}

func findStagingCertificate(configDir string, domains []string) (*Found, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	dir := StagingDir(configDir, domains[0])
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	notAfter, ok := validateCertFilesForDomains(certPath, keyPath, domains)
	if !ok {
		return nil, nil
	}
	return &Found{Tier: TierStaging, CertPath: certPath, KeyPath: keyPath, NotAfter: notAfter}, nil
}

func findConfiguredCertificate(configDir string, domains []string, staging bool) (*Found, error) {
	if staging {
		return findStagingCertificate(configDir, domains)
	}
	return FindCertificateForDomains(configDir, domains)
}

func validateCertFilesForDomains(certPath, keyPath string, domains []string) (time.Time, bool) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return time.Time{}, false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return time.Time{}, false
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	if time.Now().After(cert.NotAfter) {
		return time.Time{}, false
	}
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			matched := false
			for _, certificateDomain := range cert.DNSNames {
				if strings.EqualFold(certificateDomain, domain) {
					matched = true
					break
				}
			}
			if !matched {
				return time.Time{}, false
			}
			continue
		}
		if err := cert.VerifyHostname(domain); err != nil {
			return time.Time{}, false
		}
	}
	return cert.NotAfter, true
}

// ValidateCertificateFiles verifies that a certificate/key pair is readable
// and covers every configured hostname.
func ValidateCertificateFiles(certPath, keyPath string, domains []string) error {
	if len(domains) == 0 {
		return fmt.Errorf("certmgr: at least one certificate domain is required")
	}
	if _, ok := validateCertFilesForDomains(certPath, keyPath, domains); !ok {
		return fmt.Errorf("certmgr: certificate is unreadable, expired, or does not cover every configured domain")
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return fmt.Errorf("certmgr: certificate and key do not form a valid pair")
	}
	return nil
}

// NeedsRenewal reports whether a certificate expiring at notAfter is
// within the RenewalWindow, per AI.md PART 15 "Renewal Rules".
func NeedsRenewal(notAfter time.Time) bool {
	return !notAfter.After(time.Now().Add(RenewalWindow))
}

// SaveAppManagedCertificate writes certPEM/keyPEM to
// {config_dir}/ssl/letsencrypt/{fqdn}/{fullchain,privkey}.pem, per AI.md
// PART 15 "Certificate Directory Structure". The key file is written 0600
// (owner-read-only); the certificate is not secret and is written 0644.
func SaveAppManagedCertificate(configDir, fqdn string, certPEM, keyPEM []byte) (resultErr error) {
	return saveCertificateToDir(AppManagedDir(configDir, fqdn), certPEM, keyPEM)
}

func saveStagingCertificate(configDir, fqdn string, certPEM, keyPEM []byte) error {
	return saveCertificateToDir(StagingDir(configDir, fqdn), certPEM, keyPEM)
}

func saveCertificateToDir(dir string, certPEM, keyPEM []byte) (resultErr error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("certmgr: create %s: %w", dir, err)
	}
	certTemp, err := writeAtomicTemp(dir, "fullchain.pem", certPEM, 0o644)
	if err != nil {
		return fmt.Errorf("certmgr: stage fullchain.pem: %w", err)
	}
	defer func() {
		if err := os.Remove(certTemp); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("certmgr: remove temporary fullchain.pem: %w", err))
		}
	}()
	keyTemp, err := writeAtomicTemp(dir, "privkey.pem", keyPEM, 0o600)
	if err != nil {
		return fmt.Errorf("certmgr: stage privkey.pem: %w", err)
	}
	defer func() {
		if err := os.Remove(keyTemp); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("certmgr: remove temporary privkey.pem: %w", err))
		}
	}()
	if err := os.Rename(certTemp, filepath.Join(dir, "fullchain.pem")); err != nil {
		return fmt.Errorf("certmgr: replace fullchain.pem: %w", err)
	}
	if err := os.Rename(keyTemp, filepath.Join(dir, "privkey.pem")); err != nil {
		return fmt.Errorf("certmgr: replace privkey.pem: %w", err)
	}
	return nil
}

func writeAtomicTemp(dir, name string, data []byte, mode os.FileMode) (string, error) {
	file, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return "", err
	}
	path := file.Name()
	cleanup := func(cause error) (string, error) {
		_ = file.Close()
		_ = os.Remove(path)
		return "", cause
	}
	if err := file.Chmod(mode); err != nil {
		return cleanup(err)
	}
	if _, err := file.Write(data); err != nil {
		return cleanup(err)
	}
	if err := file.Sync(); err != nil {
		return cleanup(err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}
