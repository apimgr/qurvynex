package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/fqdn"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/security"
)

var cliBinaryName = regexp.MustCompile(`^qurvynex-cli-(linux|darwin|windows|freebsd)-(amd64|arm64)(\.exe)?$`)

type cliBinaryVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliAutodiscoverDocument struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	API     struct {
		CurrentVersion string `json:"current_version"`
	} `json:"api"`
	URLs          []string                    `json:"urls"`
	Onion         string                      `json:"onion,omitempty"`
	I2P           string                      `json:"i2p,omitempty"`
	CLIVersions   map[string]cliBinaryVersion `json:"cli_versions"`
	CLIMinVersion string                      `json:"cli_min_version,omitempty"`
}

type cliUpdateDeps struct {
	cfg               *config.Config
	operatorToken     func() string
	version           string
	binaryDir         string
	tor               TorReporter
	i2p               I2PReporter
	resolver          *ProxyResolver
	audit             *applog.AuditLogger
	minVersionWarning sync.Once
	warnedArtifacts   sync.Map
}

func (d *cliUpdateDeps) autodiscoverHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, t(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	doc := cliAutodiscoverDocument{
		Name:        paths.ProjectName,
		Version:     d.version,
		CLIVersions: d.publishedCLIBinaries(),
	}
	publishedVersion := ""
	for _, artifact := range doc.CLIVersions {
		publishedVersion = artifact.Version
		break
	}
	if minimum, ok := validCLIMinVersion(d.cfg.Server.Update.CLIMinVersion, publishedVersion); ok {
		doc.CLIMinVersion = minimum
	} else if strings.TrimSpace(d.cfg.Server.Update.CLIMinVersion) != "" {
		d.minVersionWarning.Do(func() { log.Printf("config: invalid server.update.cli_min_version; omitting from autodiscover") })
	}
	doc.API.CurrentVersion = d.cfg.Server.APIVersion
	doc.URLs = d.autodiscoverOrigins(r)
	if d.cfg.Server.Tor.Expose && d.tor != nil {
		doc.Onion = d.tor.OnionAddress()
	}
	if d.cfg.Server.I2P.Expose && d.i2p != nil {
		doc.I2P = d.i2p.EepsiteAddress()
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(struct {
		OK   bool                    `json:"ok"`
		Data cliAutodiscoverDocument `json:"data"`
	}{true, doc}); err != nil {
		return
	}
}

func (d *cliUpdateDeps) publishedCLIBinaries() map[string]cliBinaryVersion {
	versions := make(map[string]cliBinaryVersion)
	version := d.publishedCLIVersion()
	if version == "" {
		return versions
	}
	manifest := readSHA256Manifest(filepath.Join(d.binaryDir, "sha256.txt"))
	for _, targetOS := range []string{"linux", "darwin", "windows", "freebsd"} {
		for _, targetArch := range []string{"amd64", "arm64"} {
			key := targetOS + "-" + targetArch
			name := paths.ProjectName + "-cli-" + key
			if targetOS == "windows" {
				name += ".exe"
			}
			sum, exists := manifest[name]
			actual, ok := hashRegularFile(filepath.Join(d.binaryDir, name))
			if ok && exists && subtle.ConstantTimeCompare([]byte(sum), []byte(actual)) == 1 {
				versions[key] = cliBinaryVersion{Version: version, SHA256: actual}
			} else if ok {
				if _, warned := d.warnedArtifacts.LoadOrStore(name, struct{}{}); !warned {
					log.Printf("cli update: checksum mismatch for %s; not publishing", name)
				}
			}
		}
	}
	return versions
}

func (d *cliUpdateDeps) publishedCLIVersion() string {
	path := filepath.Join(d.binaryDir, "version.txt")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128 {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	value := strings.TrimSpace(string(data))
	if cliVersionFormat(value) == "" {
		return ""
	}
	return value
}

func readSHA256Manifest(path string) map[string]string {
	manifest := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 1<<20 {
		return manifest
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 || !sha256Digest.MatchString(fields[0]) {
			continue
		}
		name := strings.TrimLeft(fields[1], "* ")
		if filepath.Base(name) == name && !strings.ContainsAny(name, `/\\`) {
			manifest[name] = fields[0]
		}
	}
	return manifest
}

func validCLIMinVersion(minimum, published string) (string, bool) {
	minimum = strings.TrimSpace(minimum)
	if minimum == "" {
		return "", true
	}
	format := cliVersionFormat(published)
	if format == "" || cliVersionFormat(minimum) != format {
		return "", false
	}
	return minimum, true
}

func cliVersionFormat(value string) string {
	if stableCLIVersion.MatchString(value) {
		return "stable"
	}
	if betaCLIVersion.MatchString(value) {
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err == nil {
			return "beta"
		}
	}
	if develCLIVersion.MatchString(value) {
		return "devel"
	}
	return ""
}

var (
	stableCLIVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	betaCLIVersion   = regexp.MustCompile(`^[0-9]{14}-beta$`)
	develCLIVersion  = regexp.MustCompile(`^[a-f0-9]{7,40}$`)
	sha256Digest     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (d *cliUpdateDeps) autodiscoverOrigins(r *http.Request) []string {
	if d.resolver == nil {
		return nil
	}
	proto, host, port := d.resolver.GetURLVars(r)
	if host == "" {
		return nil
	}
	seen := make(map[string]struct{})
	origins := make([]string, 0, len(fqdn.GetAllDomains())+1)
	add := func(name, port string) {
		name = strings.TrimSpace(name)
		if name == "" || strings.HasSuffix(strings.ToLower(name), ".onion") || strings.HasSuffix(strings.ToLower(name), ".b32.i2p") {
			return
		}
		if port != "" && !isDefaultPort(proto, port) {
			name = net.JoinHostPort(name, port)
		}
		origin := proto + "://" + name
		if _, ok := seen[origin]; ok {
			return
		}
		seen[origin] = struct{}{}
		origins = append(origins, origin)
	}
	add(host, port)
	for _, domain := range fqdn.GetAllDomains() {
		add(domain, "")
	}
	return origins
}

func (d *cliUpdateDeps) binaryHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, t(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if d.cfg != nil && d.cfg.CLI.BinaryDownload.RequireAuth {
		provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		expected := d.cfg.Server.Token
		if d.operatorToken != nil {
			expected = d.operatorToken()
		}
		if !security.CompareServerToken(provided, expected) {
			d.auditRejectedCLIToken(r, provided)
			http.Error(w, t(r, "errors.unauthorized"), http.StatusUnauthorized)
			return
		}
	}
	filename := chi.URLParam(r, "filename")
	if !cliBinaryName.MatchString(filename) || strings.ContainsAny(filename, `/\\`) {
		http.NotFound(w, r)
		return
	}
	match := cliBinaryName.FindStringSubmatch(filename)
	if match[1] != "windows" && match[3] != "" {
		http.NotFound(w, r)
		return
	}
	if match[1] == "windows" && match[3] == "" {
		filename += ".exe"
	}
	path := filepath.Join(d.binaryDir, filename)
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			log.Printf("cli update: close downloaded binary %q: %v", filepath.Base(path), err)
		}
	}()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	w.Header().Set("Cache-Control", "public, max-age=300")
	http.ServeContent(w, r, filepath.Base(path), info.ModTime().UTC().Round(time.Second), file)
}

func (d *cliUpdateDeps) auditRejectedCLIToken(r *http.Request, token string) {
	if d.audit == nil || !strings.HasPrefix(r.UserAgent(), paths.ProjectName+"-cli/") {
		return
	}
	details := map[string]any{}
	if token != "" {
		details["token_prefix"] = applog.MaskToken(token)
	}
	ip := r.RemoteAddr
	if d.resolver != nil {
		ip = d.resolver.ResolveClientIP(r)
	} else if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	_ = d.audit.Write(applog.Entry{
		Event:    "cli.token_rejected",
		Category: "security",
		Severity: applog.SeverityWarn,
		Actor:    applog.Actor{IP: ip},
		Details:  details,
		Source:   "cli",
		Result:   applog.ResultFailure,
	})
}

func hashRegularFile(path string) (sum string, ok bool) {
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() {
		if err := file.Close(); err != nil {
			sum = ""
			ok = false
		}
	}()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return "", false
	}
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
