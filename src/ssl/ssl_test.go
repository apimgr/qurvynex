package ssl

import (
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/config"
)

func TestDNSTimestampFailureMessageIsLocalized(t *testing.T) {
	for _, lang := range []string{"ar", "de", "en", "es", "fr", "it", "ja", "zh"} {
		t.Run(lang, func(t *testing.T) {
			message := dnsTimestampFailureMessage(lang, "qurvynex")
			if strings.Contains(message, "dns_timestamp_failed") || !strings.Contains(message, "qurvynex") {
				t.Fatalf("dnsTimestampFailureMessage(%q) = %q", lang, message)
			}
		})
	}
}

func TestBuildTLSConfigDoesNotIssueWithoutExplicitLetsEncryptEnable(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.Default("")
	cfg.Server.TLS.Enabled = true
	_, _, err := BuildTLSConfig(Options{Config: cfg, ConfigDir: t.TempDir(), InternalName: "qurvynex"})
	if err == nil || !strings.Contains(err.Error(), "letsencrypt.enabled") {
		t.Fatalf("BuildTLSConfig error = %v, want explicit issuance-disabled error", err)
	}
}

func TestBuildTLSConfigUsesConfiguredChallengeWhenIssuanceEnabled(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.Default("")
	cfg.Server.TLS.Enabled = true
	cfg.Server.TLS.LetsEncrypt.Enabled = true
	cfg.Server.TLS.LetsEncrypt.Challenge = "http-01"
	cfg.Server.TLS.LetsEncrypt.Email = "admin@example.com"
	cfg.Server.TLS.LetsEncrypt.Staging = true
	tlsConfig, challenge, err := BuildTLSConfig(Options{Config: cfg, ConfigDir: t.TempDir(), InternalName: "qurvynex"})
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig == nil || challenge == nil {
		t.Fatalf("BuildTLSConfig() returned TLS=%t challenge=%t", tlsConfig != nil, challenge != nil)
	}
	for _, protocol := range tlsConfig.NextProtos {
		if protocol == "acme-tls/1" {
			t.Fatal("HTTP-01 configuration must not advertise the TLS-ALPN challenge protocol")
		}
	}
}

func TestBuildTLSConfigUsesTLSALPNChallengeOnly(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := config.Default("")
	cfg.Server.TLS.Enabled = true
	cfg.Server.TLS.LetsEncrypt.Enabled = true
	cfg.Server.TLS.LetsEncrypt.Challenge = "tls-alpn-01"
	tlsConfig, challenge, err := BuildTLSConfig(Options{Config: cfg, ConfigDir: t.TempDir(), InternalName: "qurvynex"})
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig == nil || challenge != nil {
		t.Fatalf("BuildTLSConfig() returned TLS=%t HTTP challenge=%t", tlsConfig != nil, challenge != nil)
	}
	for _, protocol := range tlsConfig.NextProtos {
		if protocol == "acme-tls/1" {
			return
		}
	}
	t.Fatal("TLS-ALPN-01 configuration does not advertise its challenge protocol")
}
