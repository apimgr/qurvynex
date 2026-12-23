package ssl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestTLSListenerNegotiatesHybridAndAcceptsClassicalClients(t *testing.T) {
	configDir := t.TempDir()
	certPath, keyPath := writeTLSListenerTestCertificate(t, configDir)
	cfg := config.Default("")
	cfg.Server.TLS.Enabled = true
	cfg.Server.TLS.Cert = certPath
	cfg.Server.TLS.Key = keyPath
	cfg.Server.TLS.LetsEncrypt.Domains = []string{"localhost"}
	serverTLS, _, err := BuildTLSConfig(Options{Config: cfg, ConfigDir: configDir, InternalName: "qurvynex"})
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	if serverTLS == nil {
		t.Fatal("BuildTLSConfig returned no TLS config")
	}
	if len(serverTLS.CurvePreferences) != 0 {
		t.Fatalf("production listener CurvePreferences = %v, want Go defaults", serverTLS.CurvePreferences)
	}

	for _, test := range []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "hybrid", curve: tls.X25519MLKEM768},
		{name: "classical", curve: tls.X25519},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			tlsListener := tls.NewListener(listener, serverTLS)
			t.Cleanup(func() {
				if err := tlsListener.Close(); err != nil {
					t.Errorf("close TLS listener: %v", err)
				}
			})

			type handshakeResult struct {
				curve tls.CurveID
				err   error
			}
			serverResult := make(chan handshakeResult, 1)
			go func() {
				connection, acceptErr := tlsListener.Accept()
				if acceptErr != nil {
					serverResult <- handshakeResult{err: acceptErr}
					return
				}
				tlsConnection := connection.(*tls.Conn)
				if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
					closeErr := connection.Close()
					serverResult <- handshakeResult{err: errors.Join(handshakeErr, closeErr)}
					return
				}
				curve := tlsConnection.ConnectionState().CurveID
				closeErr := connection.Close()
				if closeErr != nil {
					serverResult <- handshakeResult{err: fmt.Errorf("close server connection: %w", closeErr)}
					return
				}
				serverResult <- handshakeResult{curve: curve}
			}()

			clientTLS := &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{test.curve},
			}
			client, err := tls.Dial("tcp", listener.Addr().String(), clientTLS)
			if err != nil {
				t.Fatalf("TLS dial with %v: %v", test.curve, err)
			}
			clientCurve := client.ConnectionState().CurveID
			if err := client.Close(); err != nil {
				t.Errorf("close client: %v", err)
			}
			if clientCurve != test.curve {
				t.Errorf("client negotiated curve %v, want %v", clientCurve, test.curve)
			}
			result := <-serverResult
			if result.err != nil {
				t.Fatalf("server TLS handshake: %v", result.err)
			}
			if result.curve != test.curve {
				t.Errorf("server negotiated curve %v, want %v", result.curve, test.curve)
			}
		})
	}
}

func writeTLSListenerTestCertificate(t *testing.T, directory string) (string, string) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate certificate key: %v", err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal certificate key: %v", err)
	}
	certPath := filepath.Join(directory, "listener.crt")
	keyPath := filepath.Join(directory, "listener.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write certificate key: %v", err)
	}
	return certPath, keyPath
}
