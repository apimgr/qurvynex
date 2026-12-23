package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/apimgr/qurvynex/src/certmgr"
	"gopkg.in/yaml.v3"
)

const dnsCredentialPrefix = "enc:v1:"

var dnsMigrationDegraded atomic.Bool
var legacyDNSProviderConflict atomic.Bool
var legacyDNSProviderConflictWarning atomic.Bool

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// DNSMigrationDegraded reports whether a legacy DNS credential could not be
// migrated safely during this process lifetime.
func DNSMigrationDegraded() bool {
	return dnsMigrationDegraded.Load() || legacyDNSProviderConflict.Load()
}

func resetLegacyDNSProviderConflict() {
	legacyDNSProviderConflict.Store(false)
	legacyDNSProviderConflictWarning.Store(false)
}

func markLegacyDNSProviderConflict() {
	legacyDNSProviderConflict.Store(true)
	if legacyDNSProviderConflictWarning.CompareAndSwap(false, true) {
		log.Printf("config: conflicting legacy DNS provider aliases were preserved; configuration health is degraded")
	}
}

// MigrateLegacyDNSCredentials converts encrypted legacy JSON credentials in
// config sources into the canonical flat encrypted secrets map.
func MigrateLegacyDNSCredentials(configPath string, cfg *Config) error {
	files, err := migrationConfigFiles(configPath)
	if err != nil {
		dnsMigrationDegraded.Store(true)
		return err
	}
	legacyPaths := []string{"server.ssl.dns01.credentials_encrypted", "server.ssl.letsencrypt.credentials_encrypted"}
	key, keyErr := DecodeEncryptionKey(cfg)
	credentials := make(map[string]string, len(cfg.Server.TLS.LetsEncrypt.DNSCredentials))
	for name, value := range cfg.Server.TLS.LetsEncrypt.DNSCredentials {
		credentials[name] = value
	}
	provider := cfg.Server.TLS.LetsEncrypt.DNSProvider
	type source struct {
		path     string
		original []byte
		doc      *yaml.Node
		found    []string
	}
	var sources []source
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			dnsMigrationDegraded.Store(true)
			return readErr
		}
		doc, parseErr := parseConfigDocument(data)
		if parseErr != nil {
			dnsMigrationDegraded.Store(true)
			return fmt.Errorf("config: parse legacy DNS credentials in %s", filepath.Base(file))
		}
		found := []string{}
		for _, oldPath := range legacyPaths {
			if yamlPathValue(doc.Content[0], oldPath) != nil {
				found = append(found, oldPath)
			}
		}
		if len(found) > 0 {
			sources = append(sources, source{file, data, doc, found})
		}
	}
	if len(sources) == 0 {
		return nil
	}
	for _, item := range sources {
		if err := writeAtomic(item.path+".bak", item.original, 0o600); err != nil {
			dnsMigrationDegraded.Store(true)
			return fmt.Errorf("config: preserve legacy DNS credential source %s: %w", filepath.Base(item.path), err)
		}
	}
	if keyErr != nil || provider == "" {
		dnsMigrationDegraded.Store(true)
		return fmt.Errorf("config: legacy DNS credentials could not be migrated")
	}
	for _, item := range sources {
		for _, oldPath := range item.found {
			node := yamlPathValue(item.doc.Content[0], oldPath)
			if node.Kind != yaml.ScalarNode || !strings.HasPrefix(node.Value, dnsCredentialPrefix) {
				dnsMigrationDegraded.Store(true)
				return fmt.Errorf("config: invalid legacy DNS credential encoding")
			}
			plain, decryptErr := decryptDNSCredential(key, node.Value)
			if decryptErr != nil {
				dnsMigrationDegraded.Store(true)
				return fmt.Errorf("config: decrypt legacy DNS credentials")
			}
			decoded, decodeErr := decodeLegacyDNSCredentialJSON(plain)
			if decodeErr != nil || len(decoded) == 0 {
				dnsMigrationDegraded.Store(true)
				return fmt.Errorf("config: invalid legacy DNS credential JSON")
			}
			if _, providerErr := certmgr.NewDNSChallengeProvider(provider, decoded); providerErr != nil {
				dnsMigrationDegraded.Store(true)
				return fmt.Errorf("config: invalid legacy DNS provider or credentials")
			}
			for name, value := range decoded {
				if !dnsCredentialNamePattern.MatchString(name) || value == "" {
					dnsMigrationDegraded.Store(true)
					return fmt.Errorf("config: invalid legacy DNS credential field")
				}
				if _, exists := credentials[name]; exists {
					dnsMigrationDegraded.Store(true)
					return fmt.Errorf("config: legacy DNS credential collision")
				}
				sealed, sealErr := encryptDNSCredential(key, value)
				if sealErr != nil {
					dnsMigrationDegraded.Store(true)
					return fmt.Errorf("config: encrypt legacy DNS credential")
				}
				credentials[name] = sealed
			}
		}
	}
	updated := *cfg
	updated.Server.TLS.LetsEncrypt.DNSCredentials = credentials
	for _, item := range sources {
		current, readErr := os.ReadFile(item.path)
		if readErr != nil || !bytes.Equal(current, item.original) {
			dnsMigrationDegraded.Store(true)
			return fmt.Errorf("config: source changed during DNS credential migration")
		}
	}
	if err := SaveSecrets(configPath, &updated); err != nil {
		dnsMigrationDegraded.Store(true)
		return fmt.Errorf("config: persist migrated DNS credentials: %w", err)
	}
	for _, item := range sources {
		current, readErr := os.ReadFile(item.path)
		if readErr != nil || !bytes.Equal(current, item.original) {
			dnsMigrationDegraded.Store(true)
			return fmt.Errorf("config: source changed during DNS credential migration")
		}
	}
	for _, item := range sources {
		for _, oldPath := range item.found {
			removeYAMLPath(item.doc.Content[0], oldPath)
		}
		data, encodeErr := encodeYAML(item.doc)
		if encodeErr != nil {
			dnsMigrationDegraded.Store(true)
			return encodeErr
		}
		if err := writeAtomic(item.path, data, 0o600); err != nil {
			dnsMigrationDegraded.Store(true)
			return err
		}
	}
	cfg.Server.TLS.LetsEncrypt.DNSCredentials = credentials
	dnsMigrationDegraded.Store(false)
	return nil
}

func decodeLegacyDNSCredentialJSON(value string) (map[string]string, error) {
	decoder := json.NewDecoder(bytes.NewBufferString(value))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, fmt.Errorf("expected a JSON object")
	}
	credentials := map[string]string{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read credential name")
		}
		name, ok := keyToken.(string)
		if !ok {
			return nil, fmt.Errorf("credential name is not a string")
		}
		if _, exists := credentials[name]; exists {
			return nil, fmt.Errorf("duplicate credential name")
		}
		var credential string
		if err := decoder.Decode(&credential); err != nil {
			return nil, fmt.Errorf("credential value is not a string")
		}
		credentials[name] = credential
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, fmt.Errorf("invalid JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON content")
	}
	return credentials, nil
}

// SealDNSCredentials encrypts plaintext DNS values in-place and validates
// already encrypted entries. The caller persists cfg atomically when changed.
func SealDNSCredentials(cfg *Config) (bool, error) {
	if cfg.secretsUnreadable {
		return false, nil
	}
	credentials := cfg.Server.TLS.LetsEncrypt.DNSCredentials
	if len(credentials) == 0 {
		return false, nil
	}
	key, err := DecodeEncryptionKey(cfg)
	if err != nil {
		return false, fmt.Errorf("config: DNS credentials require a valid server.security.encryption_key")
	}
	changed := false
	for name, value := range credentials {
		if IsDNSKeyFileCredential(name) {
			continue
		}
		if strings.HasPrefix(value, dnsCredentialPrefix) {
			if _, err := decryptDNSCredential(key, value); err != nil {
				return false, fmt.Errorf("config: invalid encrypted DNS credential %s", name)
			}
			continue
		}
		sealed, err := encryptDNSCredential(key, value)
		if err != nil {
			return false, fmt.Errorf("config: encrypt DNS credential %s: %w", name, err)
		}
		credentials[name] = sealed
		changed = true
	}
	return changed, nil
}

// DNSCredentialValues decrypts the flat lego environment map for the
// immediate provider-construction call. Values are never logged or serialized.
func DNSCredentialValues(cfg *Config) (map[string]string, error) {
	credentials := cfg.Server.TLS.LetsEncrypt.DNSCredentials
	if len(credentials) == 0 {
		return map[string]string{}, nil
	}
	hasCredential := false
	for name := range credentials {
		if !IsDNSKeyFileCredential(name) {
			hasCredential = true
			break
		}
	}
	if !hasCredential {
		return map[string]string{}, nil
	}
	key, err := DecodeEncryptionKey(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: DNS credentials require a valid server.security.encryption_key")
	}
	values := make(map[string]string, len(credentials))
	for name, value := range credentials {
		if IsDNSKeyFileCredential(name) {
			continue
		}
		if strings.HasPrefix(value, dnsCredentialPrefix) {
			value, err = decryptDNSCredential(key, value)
			if err != nil {
				return nil, fmt.Errorf("config: decrypt DNS credential %s", name)
			}
		}
		values[name] = value
	}
	return values, nil
}

// ReencryptDNSCredentials migrates stored DNS credentials during key
// rotation without exposing values beyond this in-memory operation.
func ReencryptDNSCredentials(cfg *Config, oldKey, newKey []byte) error {
	for name, sealed := range cfg.Server.TLS.LetsEncrypt.DNSCredentials {
		if !strings.HasPrefix(sealed, dnsCredentialPrefix) {
			return fmt.Errorf("config: plaintext DNS credential %s cannot be rotated safely", name)
		}
		plain, err := decryptDNSCredential(oldKey, sealed)
		if err != nil {
			return fmt.Errorf("config: decrypt DNS credential %s for key rotation", name)
		}
		rotated, err := encryptDNSCredential(newKey, plain)
		if err != nil {
			return fmt.Errorf("config: re-encrypt DNS credential %s", name)
		}
		cfg.Server.TLS.LetsEncrypt.DNSCredentials[name] = rotated
	}
	return nil
}

func encryptDNSCredential(key []byte, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	payload := aead.Seal(nonce, nonce, []byte(value), nil)
	return dnsCredentialPrefix + base64.StdEncoding.EncodeToString(payload), nil
}

func decryptDNSCredential(key []byte, value string) (string, error) {
	encoded := strings.TrimPrefix(value, dnsCredentialPrefix)
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(payload) < aead.NonceSize() {
		return "", fmt.Errorf("encrypted value is too short")
	}
	nonce, ciphertext := payload[:aead.NonceSize()], payload[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
