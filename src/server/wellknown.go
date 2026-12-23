// The /.well-known namespace, /robots.txt, and /llms.txt, per AI.md
// PART 11 "Well-Known Files".
package server

import (
	"crypto/sha1"
	"encoding/base32"
	"fmt"
	"net/mail"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/pgp"
	"github.com/apimgr/qurvynex/src/routecontract"
	"github.com/apimgr/qurvynex/src/security"
	"github.com/apimgr/qurvynex/src/swagger"
)

// wellKnownDeps carries what the well-known handlers need. installSecret
// is the persisted `installation_secret` used to derive `{security_id}`;
// it is never logged and never appears anywhere but the security.txt
// Contact line, per AI.md PART 11 "Cryptographic Keys".
type wellKnownDeps struct {
	cfg                   *config.Config
	resolver              *ProxyResolver
	configDir             string
	dataDir               string
	branding              *brandingStateStore
	routes                *routecontract.Registry
	installSecret         string
	previousInstallSecret string
}

var llmCustomSectionWarning sync.Once

// wellKnownAllowlist is the complete set of allowlisted `/.well-known`
// entries, per AI.md PART 11 "Well-Known Support Matrix". Anything not
// listed here returns 404 and never redirects.
var wellKnownAllowlist = []string{
	"security.txt",
	"llms.txt",
	"pgp-key.asc",
	"openpgpkey/hu/{hash}",
	"openpgpkey/policy",
}

// registerWellKnownRoutes mounts /robots.txt, /llms.txt, and the whole
// /.well-known subtree. The subtree is a single wildcard handler rather
// than per-entry routes so the namespace contract (allowlist-only,
// GET/HEAD only, 404 never redirect, no directory index) is enforced in
// exactly one place and cannot be bypassed by a future route addition.
//
// /.well-known/acme-challenge is deliberately NOT handled here: it is a
// protocol-owned dynamic handler served by the ACME layer (src/certmgr,
// AI.md PART 15), and per the spec's serving-order rule nothing may
// override it.
func (wd *wellKnownDeps) registerWellKnownRoutes(r chi.Router) {
	r.HandleFunc("/robots.txt", wd.robotsHandler)
	r.HandleFunc("/llms.txt", wd.llmsHandler)
	r.HandleFunc("/.well-known/*", wd.wellKnownHandler)
}

// wellKnownHandler enforces the Well-Known Namespace Contract and
// dispatches to the entry's generator.
func (wd *wellKnownDeps) wellKnownHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		sendError(w, r, apperr.New(apperr.CodeMethodNotAllowed))
		return
	}

	entry := strings.TrimPrefix(r.URL.Path, "/.well-known/")
	if entry == "openpgpkey/policy" {
		if !wd.wkdEnabled(r) {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		return
	}
	if strings.HasPrefix(entry, "openpgpkey/hu/") {
		if !wd.wkdEnabled(r) || !wd.wkdAddressMatches(r, strings.TrimPrefix(entry, "openpgpkey/hu/")) {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		wd.wkdKeyHandler(w, r)
		return
	}
	// The bare directory must not list an index, and a nested path under
	// a flat entry is not a different resource — both are 404.
	if entry == "" || strings.Contains(entry, "/") {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	if !wellKnownEnabled(entry) {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}

	switch entry {
	case "security.txt":
		if body, ok := wd.operatorWellKnownBody(r, entry); ok {
			writeText(w, r, body)
			return
		}
		writeText(w, r, wd.securityTxt(r))
	case "llms.txt":
		wd.llmsHandler(w, r)
	case "pgp-key.asc":
		wd.pgpKeyHandler(w, r)
	default:
		sendError(w, r, apperr.New(apperr.CodeNotFound))
	}
}

// wkdEnabled reports whether the security key can be published through the
// direct Web Key Directory for the clearnet host that served this request.
func (wd *wellKnownDeps) wkdEnabled(r *http.Request) bool {
	if !wd.hasPGPKey() {
		return false
	}
	contact := wd.securityContact(r)
	address, err := mail.ParseAddress(contact)
	if err != nil || address.Address == "" {
		return false
	}
	_, host, _ := wd.resolver.GetURLVars(r)
	separator := strings.LastIndexByte(address.Address, '@')
	if separator <= 0 || separator == len(address.Address)-1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(address.Address[separator+1:]), host)
}

// wkdAddressMatches accepts only the hash of the configured security
// contact's local part, as required by the Web Key Directory protocol.
func (wd *wellKnownDeps) wkdAddressMatches(r *http.Request, supplied string) bool {
	if strings.Contains(supplied, "/") || len(supplied) != 32 {
		return false
	}
	address, err := mail.ParseAddress(wd.securityContact(r))
	if err != nil {
		return false
	}
	separator := strings.LastIndexByte(address.Address, '@')
	if separator <= 0 || separator == len(address.Address)-1 {
		return false
	}
	localBytes := []byte(address.Address[:separator])
	for i, b := range localBytes {
		if b >= 'A' && b <= 'Z' {
			localBytes[i] = b + ('a' - 'A')
		}
	}
	digest := sha1.Sum(localBytes)
	hash := base32.NewEncoding("ybndrfg8ejkmcpqxot1uwisza345h769").WithPadding(base32.NoPadding).EncodeToString(digest[:])
	return supplied == hash
}

// wkdKeyHandler serves the stored public key in binary OpenPGP form.
func (wd *wellKnownDeps) wkdKeyHandler(w http.ResponseWriter, r *http.Request) {
	armored, err := os.ReadFile(wd.pgpPublicKeyPath())
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	entities, err := pgp.ParsePublic(string(armored))
	if err != nil || len(entities) == 0 {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	var body strings.Builder
	if err := entities[0].Serialize(&body); err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body.String()))
	}
}

// wellKnownEnabled reports whether entry is both allowlisted and enabled
// for this deployment. Optional entries stay disabled until the matching
// product feature is explicitly configured, per AI.md PART 11's
// "Optional-entry rule".
func wellKnownEnabled(entry string) bool {
	allowlisted := false
	for _, e := range wellKnownAllowlist {
		if e == entry {
			allowlisted = true
			break
		}
	}
	if !allowlisted {
		return false
	}

	switch entry {
	case "security.txt", "llms.txt", "pgp-key.asc":
		return true
	}
	return false
}

// pgpKeyHandler serves the project's ASCII-armored public key, or 404
// when no keypair has been generated, per AI.md PART 11 "Public Pages".
func (wd *wellKnownDeps) pgpKeyHandler(w http.ResponseWriter, r *http.Request) {
	body, err := os.ReadFile(wd.pgpPublicKeyPath())
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// pgpPublicKeyPath is where `--maintenance pgp generate` stores the
// public key, per AI.md PART 11 "GPG Keypair Management".
func (wd *wellKnownDeps) pgpPublicKeyPath() string {
	return filepath.Join(wd.configDir, "security", "pgp.pub.asc")
}

// hasPGPKey reports whether a keypair exists, which decides whether
// security.txt carries an Encryption line.
func (wd *wellKnownDeps) hasPGPKey() bool {
	info, err := os.Stat(wd.pgpPublicKeyPath())
	return err == nil && !info.IsDir()
}

// writeText writes a generated plain-text well-known body.
func writeText(w http.ResponseWriter, r *http.Request, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// robotsHandler serves /robots.txt, generated from `web.robots`, per
// AI.md PART 11 "robots.txt".
func (wd *wellKnownDeps) robotsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		sendError(w, r, apperr.New(apperr.CodeMethodNotAllowed))
		return
	}

	var b strings.Builder
	b.WriteString("User-agent: *\n")
	for _, path := range wd.cfg.Web.Robots.Allow {
		fmt.Fprintf(&b, "Allow: %s\n", path)
	}
	for _, path := range wd.cfg.Web.Robots.Deny {
		fmt.Fprintf(&b, "Disallow: %s\n", path)
	}
	fmt.Fprintf(&b, "Sitemap: %s\n", wd.resolver.BuildURL(r, "/sitemap.xml"))
	writeText(w, r, b.String())
}

// securityTxt renders the RFC 9116 file. Contact lines are emitted in the
// spec's preference order: the repo's private vulnerability reporting
// URL, then this instance's security-report form carrying the rotating
// {security_id}, then the mailto: CC address.
func (wd *wellKnownDeps) securityTxt(r *http.Request) string {
	sec := wd.cfg.Web.Security
	var b strings.Builder

	if url := strings.TrimSpace(sec.ReportURL); url != "" {
		fmt.Fprintf(&b, "Contact: %s\n", url)
	}
	if wd.cfg.Server.Pages.Contact.Enabled {
		if id := security.SecurityID(wd.installSecret, time.Now()); id != "" {
			fmt.Fprintf(&b, "Contact: %s\n", wd.resolver.BuildURL(r, "/server/contact?security_id="+id))
		}
	}
	if contact := wd.securityContact(r); contact != "" {
		fmt.Fprintf(&b, "Contact: mailto:%s\n", contact)
	}

	if sec.Expires != "" {
		fmt.Fprintf(&b, "Expires: %s\n", sec.Expires)
	} else {
		// Auto-calculated one year from generation, per AI.md PART 11's
		// `expires: "{1year}"` default.
		fmt.Fprintf(&b, "Expires: %s\n", time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339))
	}

	if wd.hasPGPKey() {
		fmt.Fprintf(&b, "Encryption: %s\n", wd.resolver.BuildURL(r, "/.well-known/pgp-key.asc"))
		for _, ks := range sec.Keyservers {
			fmt.Fprintf(&b, "Encryption: %s\n", ks)
		}
	}
	if languages := preferredSecurityLanguages(wd.cfg.Server.I18N, wd.resolver.IsOverlay(r)); languages != "" {
		fmt.Fprintf(&b, "Preferred-Languages: %s\n", languages)
	}
	fmt.Fprintf(&b, "Policy: %s\n", wd.resolver.BuildURL(r, "/server/security"))
	fmt.Fprintf(&b, "Acknowledgments: %s\n", wd.resolver.BuildURL(r, "/server/security/thanks"))
	fmt.Fprintf(&b, "Canonical: %s\n", wd.resolver.BuildURL(r, "/.well-known/security.txt"))

	return b.String()
}

func preferredSecurityLanguages(cfg config.I18N, overlay bool) string {
	if overlay {
		return ""
	}
	languages := cfg.AvailableLanguages
	if len(languages) == 0 {
		languages = i18n.Codes()
	}
	defaultLanguage := cfg.Language()
	ordered := make([]string, 0, len(languages))
	seen := make(map[string]bool, len(languages))
	appendLanguage := func(language string) {
		language = i18n.Normalize(language)
		if language != "" && !seen[language] {
			seen[language] = true
			ordered = append(ordered, language)
		}
	}
	appendLanguage(defaultLanguage)
	for _, language := range languages {
		appendLanguage(language)
	}
	if len(ordered) <= 1 {
		return ""
	}
	return strings.Join(ordered, ", ")
}

// securityContact resolves the CC email address, defaulting to
// security@{fqdn} for the host this client actually used, per AI.md
// PART 12's `server.contact.security.email` setting and its per-request fallback.
func (wd *wellKnownDeps) securityContact(r *http.Request) string {
	if wd.resolver.OverlayOf(r) == OverlayI2P {
		return ""
	}
	_, fqdn, _ := wd.resolver.GetURLVars(r)
	if strings.HasSuffix(strings.ToLower(fqdn), ".onion") {
		return strings.TrimSpace(wd.cfg.Server.Tor.ContactEmail)
	}
	if c := strings.TrimSpace(wd.cfg.Server.Contact.Security.Email); c != "" {
		return c
	}
	if fqdn == "" {
		return ""
	}
	return "security@" + fqdn
}

// llmsHandler serves the AI-agent discovery file at both /llms.txt and
// /.well-known/llms.txt, per AI.md PART 11 "llms.txt (AI Discovery)".
func (wd *wellKnownDeps) llmsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		sendError(w, r, apperr.New(apperr.CodeMethodNotAllowed))
		return
	}
	if body, ok := wd.operatorWellKnownBody(r, "llms.txt"); ok {
		writeText(w, r, body)
		return
	}
	writeText(w, r, wd.llmsTxt(r))
}

// llmsTxt renders the discovery document from live config and the route
// shared route registry.
func (wd *wellKnownDeps) llmsTxt(r *http.Request) string {
	cfg := wd.cfg
	branding := wd.branding.load(cfg)
	apiBase := wd.resolver.BuildURL(r, "/api/"+cfg.Server.APIVersion)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n", firstNonEmpty(branding.Branding.Title, "qurvynex"))
	if desc := strings.TrimSpace(branding.Branding.Description); desc != "" {
		fmt.Fprintf(&b, "> %s\n", desc)
	}

	b.WriteString("\n## API\n")
	fmt.Fprintf(&b, "Base URL: %s\n", apiBase)
	b.WriteString("Authentication: Bearer token (operator token from secrets.yml, or resource owner token issued on resource creation)\n")
	fmt.Fprintf(&b, "Rate limit: %d read and %d write requests/minute per IP\n",
		cfg.Server.RateLimit.Read.Requests, cfg.Server.RateLimit.Write.Requests)

	if cfg.Web.LLMs.IncludeEndpoints {
		b.WriteString("\n## Endpoints\n")
		for _, route := range swagger.RouteAnnotationsForRegistry(wd.routes) {
			if !route.Listed || route.Internal || !strings.HasPrefix(route.Path, "/api/{api_version}/") {
				continue
			}
			path := strings.TrimPrefix(route.Path, "/api/{api_version}")
			fmt.Fprintf(&b, "- %s %s - %s\n", strings.ToUpper(route.Method), path, route.Summary)
		}
	}

	b.WriteString("\n## Capabilities\n")
	for _, c := range wd.capabilities() {
		fmt.Fprintf(&b, "- %s\n", c)
	}

	warned := false
	for i, section := range cfg.Web.LLMs.CustomSections {
		if i >= 10 || !validLLMCustomSection(section) {
			warned = true
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n%s\n", strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(section.Title), strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(section.Content))
	}
	if warned {
		llmCustomSectionWarning.Do(func() { log.Printf("well-known: skipped invalid llms.txt custom section") })
	}

	b.WriteString("\n## Contact\n")
	fmt.Fprintf(&b, "Website reports: %s\n", wd.resolver.BuildURL(r, "/server/security"))
	if contact := wd.securityContact(r); contact != "" {
		fmt.Fprintf(&b, "Security: %s\n", contact)
	}
	return b.String()
}

func (wd *wellKnownDeps) operatorWellKnownBody(r *http.Request, entry string) (string, bool) {
	if wd.dataDir == "" || wd.resolver.IsOverlay(r) || (entry != "security.txt" && entry != "llms.txt") {
		return "", false
	}
	body, err := os.ReadFile(filepath.Join(wd.dataDir, "web", ".well-known", entry))
	if err != nil {
		return "", false
	}
	return string(body), true
}

func validLLMCustomSection(section config.LLMCustomSection) bool {
	title, content := strings.TrimSpace(section.Title), section.Content
	if len([]rune(title)) < 1 || len([]rune(title)) > 80 || strings.ContainsAny(title, "\r\n") || len([]rune(content)) > 4096 {
		return false
	}
	for rest := content; ; {
		start := strings.Index(rest, "](")
		if start < 0 {
			break
		}
		rest = rest[start+2:]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return false
		}
		target := strings.TrimSpace(rest[:end])
		if !strings.HasPrefix(target, "https://") && (target == "" || strings.Contains(target, ":") || strings.HasPrefix(target, "//")) {
			return false
		}
		rest = rest[end+1:]
	}
	return true
}

// capabilities lists what this deployment can do, derived from enabled
// features, per AI.md PART 11's "Capabilities derived from enabled
// features".
func (wd *wellKnownDeps) capabilities() []string {
	cfg := wd.cfg
	caps := []string{
		"Create short links with an auto-generated or custom slug",
		"Resolve a slug to its destination (expired links return 410 Gone)",
		"Per-link click analytics with client IPs restricted to operator records",
	}
	caps = append(caps, "Approximate country/region on click analytics (GeoIP)")
	if cfg.Server.TLS.Enabled {
		caps = append(caps, "HTTPS with automatic certificate management")
	}
	if standards := cfg.Server.Compliance.EnabledStandards(); len(standards) > 0 {
		sort.Strings(standards)
		caps = append(caps, "Compliance mode: "+strings.Join(standards, ", "))
	}
	return caps
}
