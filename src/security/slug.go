package security

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// shortCodeAlphabet is the lowercase alphanumeric alphabet used for
// auto-generated short codes and canonical vanity URLs.
const shortCodeAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// ShortCodeLength is the fixed length of an auto-generated short code.
const ShortCodeLength = 6

// GenerateShortCode returns a random 6-character lowercase alphanumeric code
// drawn from the 36-character alphabet. Callers are responsible for
// retrying on a uniqueness collision (see src/db CreateLinkAutoCode).
func GenerateShortCode() (string, error) {
	return generateShortCode(RandomString)
}

func generateShortCode(randomString func(string, int) (string, error)) (string, error) {
	for attempt := 0; attempt < 100; attempt++ {
		code, err := randomString(shortCodeAlphabet, ShortCodeLength)
		if err != nil {
			return "", fmt.Errorf("security: generate short code: %w", err)
		}
		if !IsReservedSlug(code) {
			return code, nil
		}
	}
	return "", fmt.Errorf("security: could not generate a non-reserved short code")
}

// slugPattern matches a valid custom slug: 3-20 chars, alphanumeric plus
// hyphens, per IDEA.md "Business rules": "Custom slugs: 3-20 chars,
// alphanumeric + hyphens".
var slugPattern = regexp.MustCompile(`^[A-Za-z0-9-]{3,20}$`)

// ValidateSlugFormat reports whether slug matches the custom-slug format
// rule (length and character set only — reserved-name checking is
// separate, see IsReservedSlug).
func ValidateSlugFormat(slug string) bool {
	return slugPattern.MatchString(slug)
}

// reservedSlugs contains the PART 16 names and this project's additional
// routes. Matching is normalized separately by IsReservedSlug.
var reservedSlugs = map[string]struct{}{
	"api": {}, "server": {}, "static": {}, "assets": {}, "healthz": {}, "health": {},
	"status": {}, "metrics": {}, "version": {}, "webhook": {}, "webhooks": {}, "internal": {},
	"private": {}, "public": {}, "well-known": {}, "cgi-bin": {}, "tmp": {}, "temp": {},
	"backup": {}, "backups": {}, "debug": {}, "test": {}, "dev": {}, "staging": {}, "null": {},
	"undefined": {}, "nil": {}, "true": {}, "false": {}, "default": {}, "index": {}, "home": {},
	"main": {}, "admin": {}, "administrator": {}, "administration": {}, "root": {},
	"superuser": {}, "sysadmin": {}, "sysop": {}, "system": {}, "sys": {}, "operator": {},
	"owner": {}, "staff": {}, "moderator": {}, "mod": {}, "manager": {}, "management": {},
	"manage": {}, "console": {}, "panel": {}, "cpanel": {}, "backend": {}, "config": {},
	"configuration": {}, "wp-admin": {}, "wp-login": {}, "phpmyadmin": {}, "adminer": {},
	"webmaster": {}, "postmaster": {}, "hostmaster": {}, "abuse": {}, "noreply": {},
	"no-reply": {}, "bot": {}, "bots": {}, "anonymous": {}, "guest": {}, "everyone": {},
	"nobody": {}, "me": {}, "self": {}, "www": {}, "mail": {}, "ftp": {}, "smtp": {},
	"imap": {}, "pop": {}, "ns": {}, "ns1": {}, "ns2": {}, "localhost": {}, "login": {},
	"logout": {}, "register": {}, "signup": {}, "signin": {}, "signout": {}, "auth": {},
	"oauth": {}, "callback": {}, "account": {}, "accounts": {}, "profile": {}, "settings": {},
	"dashboard": {}, "user": {}, "users": {}, "org": {}, "orgs": {}, "organization": {},
	"organizations": {}, "team": {}, "teams": {}, "group": {}, "groups": {}, "password": {},
	"reset": {}, "verify": {}, "invite": {}, "invites": {}, "preferences": {}, "search": {},
	"explore": {}, "discover": {}, "trending": {}, "help": {}, "support": {}, "docs": {},
	"documentation": {}, "about": {}, "contact": {}, "terms": {}, "privacy": {}, "legal": {},
	"security": {}, "info": {}, "new": {}, "edit": {}, "delete": {}, "create": {}, "update": {},
	"all": {}, "download": {}, "downloads": {}, "upload": {}, "billing": {}, "sales": {},
	"hello": {}, "graphql": {}, "mcp": {}, "swagger": {}, "rest": {}, "rpc": {}, "ws": {},
	"websocket": {}, "cdn": {}, "media": {}, "uploads": {}, "files": {}, "images": {}, "css": {},
	"js": {}, "fonts": {}, "img": {}, ".well-known": {}, "robots.txt": {}, "sitemap.xml": {},
	"feed.xml": {}, "rss.xml": {}, "atom.xml": {}, "favicon.ico": {}, "manifest.json": {},
	"humans.txt": {}, "security.txt": {}, "llms.txt": {}, "ads.txt": {}, "feed": {}, "rss": {},
	"atom": {}, "sitemap": {}, "robots": {}, "favicon": {}, "manifest": {}, "browserconfig.xml": {},
	"sw.js": {}, "service-worker.js": {},
	"list": {},
}

var privilegedReservedSlugs = []string{
	"admin", "administrator", "administration", "root", "superuser", "sysadmin", "sysop", "system",
	"sys", "operator", "owner", "staff", "moderator", "mod", "manager", "management", "manage",
	"console", "panel", "cpanel", "backend", "config", "configuration", "wp-admin", "wp-login",
	"phpmyadmin", "adminer", "webmaster", "postmaster", "hostmaster", "abuse", "noreply", "no-reply",
	"bot", "bots", "anonymous", "guest", "everyone", "nobody", "me", "self", "www", "mail",
	"ftp", "smtp", "imap", "pop", "ns", "ns1", "ns2", "localhost",
}

var reservedSlugExtensions = []string{
	".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map",
	".webmanifest", ".png", ".jpg", ".svg", ".zip",
}

// IsReservedSlug reports whether slug matches a PART 16 reserved-name rule.
func IsReservedSlug(slug string) bool {
	candidate := strings.ToLower(strings.TrimSpace(slug))
	candidate = norm.NFKC.String(candidate)
	candidate = strings.TrimPrefix(candidate, "@")
	if _, reserved := reservedSlugs[candidate]; reserved {
		return true
	}
	if strings.HasPrefix(candidate, ".") || strings.HasPrefix(candidate, "_") {
		return true
	}
	for _, extension := range reservedSlugExtensions {
		if strings.HasSuffix(candidate, extension) {
			return true
		}
	}
	for _, name := range privilegedReservedSlugs {
		if strings.HasPrefix(candidate, name) && hasOnlyASCIIDigits(candidate[len(name):]) && len(candidate) > len(name) {
			return true
		}
	}
	return false
}

func hasOnlyASCIIDigits(value string) bool {
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return value != ""
}
