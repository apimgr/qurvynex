package config

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const dnsUpdateTSIGFile = "DNSUPDATE_TSIG_FILE"
const rfc2136TSIGFile = "RFC2136_TSIG_FILE"

const maxDNSKeyFileSize = 1 << 20

type DNSKeyFileImport struct {
	SettingPath  string
	ResolvedPath string
	Nameserver   string
	KeyName      string
	Secret       string
	Algorithm    string
	WarnReadable bool
}

type DNSKeyFileError struct {
	Reason string
}

func (e *DNSKeyFileError) Error() string {
	return "invalid DNS key file: " + e.Reason
}

func IsDNSKeyFileCredential(name string) bool {
	return name == dnsUpdateTSIGFile || name == rfc2136TSIGFile
}

func PeekDNSKeyFilePath(configDir string) (string, error) {
	probe := peekServerStartupProbe(filepath.Join(configDir, "server.yml"))
	if value := probe.Server.SSL.LetsEncrypt.DNSCredentials[dnsUpdateTSIGFile]; value != "" {
		return strings.TrimSpace(value), nil
	}
	return "", nil
}

func ReadDNSKeyFile(configDir, settingPath string) (DNSKeyFileImport, error) {
	resolved, err := resolveDNSKeyFilePath(configDir, settingPath)
	if err != nil {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "invalid_path"}
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		if os.IsNotExist(err) {
			return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "missing"}
		}
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "unreadable"}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "symlink"}
	}
	if !info.Mode().IsRegular() {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "not_regular"}
	}
	file, err := os.Open(resolved)
	if err != nil {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "unreadable"}
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "changed"}
	}
	data, err := io.ReadAll(io.LimitReader(file, maxDNSKeyFileSize+1))
	if err != nil {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "unreadable"}
	}
	if len(data) > maxDNSKeyFileSize {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: "oversized"}
	}
	values, parseErr := parseDNSKeyFile(data)
	if parseErr != nil {
		return DNSKeyFileImport{}, &DNSKeyFileError{Reason: parseErr.Error()}
	}
	return DNSKeyFileImport{
		SettingPath:  settingPath,
		ResolvedPath: resolved,
		Nameserver:   values.Nameserver,
		KeyName:      values.KeyName,
		Secret:       values.Secret,
		Algorithm:    values.Algorithm,
		WarnReadable: info.Mode().Perm()&0o044 != 0,
	}, nil
}

func resolveDNSKeyFilePath(configDir, settingPath string) (string, error) {
	if settingPath == "" {
		return "", fmt.Errorf("empty path")
	}
	if filepath.IsAbs(settingPath) {
		return settingPath, nil
	}
	clean := filepath.Clean(settingPath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("relative path escapes ssl directory")
	}
	return filepath.Join(configDir, "ssl", clean), nil
}

type dnsKeyFileValues struct {
	Nameserver string
	KeyName    string
	Secret     string
	Algorithm  string
}

func parseDNSKeyFile(data []byte) (dnsKeyFileValues, error) {
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "key ") {
			return parseBINDDNSKeyFile(data)
		}
	}
	return parseCertbotDNSKeyFile(data)
}

func parseBINDDNSKeyFile(data []byte) (dnsKeyFileValues, error) {
	var values dnsKeyFileValues
	inside, closed := false, false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(scanner.Text()), ";"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !inside {
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[0] != "key" || fields[2] != "{" {
				return dnsKeyFileValues{}, fmt.Errorf("invalid")
			}
			name, ok := unquoteDNSKeyValue(fields[1])
			if !ok || name == "" {
				return dnsKeyFileValues{}, fmt.Errorf("invalid")
			}
			values.KeyName = name
			inside = true
			continue
		}
		if line == "}" {
			closed = true
			break
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		value, ok := unquoteDNSKeyValue(fields[1])
		if !ok {
			return dnsKeyFileValues{}, fmt.Errorf("invalid")
		}
		switch strings.Trim(fields[0], `"`) {
		case "algorithm":
			values.Algorithm = value
		case "secret":
			values.Secret = value
		}
	}
	if scanner.Err() != nil || !inside || !closed {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	return validateDNSKeyFileValues(values)
}

func parseCertbotDNSKeyFile(data []byte) (dnsKeyFileValues, error) {
	fields := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !strings.HasPrefix(name, "dns_rfc2136_") {
			continue
		}
		fields[name] = strings.TrimSpace(value)
	}
	server, name, secret := fields["dns_rfc2136_server"], fields["dns_rfc2136_name"], fields["dns_rfc2136_secret"]
	if server == "" || name == "" || secret == "" {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	port := strings.TrimSpace(fields["dns_rfc2136_port"])
	if port == "" {
		port = "53"
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	host := strings.TrimSpace(server)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if host == "" || strings.ContainsAny(host, " \t/\\") {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	values := dnsKeyFileValues{
		Nameserver: net.JoinHostPort(host, port),
		KeyName:    name,
		Secret:     secret,
		Algorithm:  fields["dns_rfc2136_algorithm"],
	}
	return validateDNSKeyFileValues(values)
}

func unquoteDNSKeyValue(value string) (string, bool) {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1], true
	}
	return value, value != ""
}

func validateDNSKeyFileValues(values dnsKeyFileValues) (dnsKeyFileValues, error) {
	values.Algorithm = normalizeDNSKeyAlgorithm(values.Algorithm)
	if values.Algorithm == "" {
		return dnsKeyFileValues{}, fmt.Errorf("unsupported_algorithm")
	}
	if values.KeyName == "" || values.Secret == "" {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	if _, err := base64.StdEncoding.DecodeString(values.Secret); err != nil {
		return dnsKeyFileValues{}, fmt.Errorf("invalid")
	}
	return values, nil
}

func normalizeDNSKeyAlgorithm(value string) string {
	algorithm := strings.ToLower(strings.TrimSpace(value))
	algorithm = strings.TrimSuffix(algorithm, ".")
	if !strings.HasPrefix(algorithm, "hmac-") {
		algorithm = "hmac-" + algorithm
	}
	switch algorithm {
	case "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512":
		return algorithm + "."
	default:
		return ""
	}
}

func ApplyDNSKeyFileImport(cfg *Config, imported DNSKeyFileImport) []string {
	if cfg == nil {
		return nil
	}
	credentials := cfg.Server.TLS.LetsEncrypt.DNSCredentials
	if credentials == nil {
		credentials = make(map[string]string)
		cfg.Server.TLS.LetsEncrypt.DNSCredentials = credentials
	}
	currentValues, err := DNSCredentialValues(cfg)
	if err != nil {
		return nil
	}
	pathChanged := credentials[dnsUpdateTSIGFile] != imported.SettingPath
	credentials[dnsUpdateTSIGFile] = imported.SettingPath
	updated := map[string]string{
		"DNSUPDATE_TSIG_KEY":       imported.KeyName,
		"DNSUPDATE_TSIG_SECRET":    imported.Secret,
		"DNSUPDATE_TSIG_ALGORITHM": imported.Algorithm,
	}
	if strings.TrimSpace(currentValues["DNSUPDATE_NAMESERVER"]) == "" && imported.Nameserver != "" {
		updated["DNSUPDATE_NAMESERVER"] = imported.Nameserver
	}
	changed := make([]string, 0, len(updated))
	for name, value := range updated {
		if currentValues[name] == value {
			continue
		}
		credentials[name] = value
		changed = append(changed, "ssl.letsencrypt.dns_credentials."+name)
	}
	if pathChanged {
		changed = append(changed, "ssl.letsencrypt.dns_credentials."+dnsUpdateTSIGFile)
	}
	sort.Strings(changed)
	return changed
}
