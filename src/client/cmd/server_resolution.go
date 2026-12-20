package cmd

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/client/api"
	clientconfig "github.com/apimgr/qurvynex/src/client/config"
	"github.com/apimgr/qurvynex/src/common/version"
)

type serverCandidate struct {
	source   string
	value    string
	explicit bool
}

func (r *runner) resolveServer(ctx context.Context, command string) int {
	candidates := make([]serverCandidate, 0, 5)
	if value := strings.TrimSpace(r.flags.Server); value != "" {
		candidates = append(candidates, serverCandidate{"--server", value, true})
	}
	primaryEnv := strings.TrimSpace(os.Getenv(clientconfig.EnvPrefix + "_SERVER_PRIMARY"))
	if primaryEnv != "" {
		candidates = append(candidates, serverCandidate{clientconfig.EnvPrefix + "_SERVER_PRIMARY", primaryEnv, true})
	} else if domain := strings.TrimSpace(os.Getenv("DOMAIN")); domain != "" {
		value := domainServerURL(domain, os.Getenv("PORT"))
		if value == "" {
			value = "://" + domain
		}
		candidates = append(candidates, serverCandidate{"DOMAIN", value, true})
	}
	if value := strings.TrimSpace(r.savedServer); value != "" {
		candidates = append(candidates, serverCandidate{"server.primary", value, false})
	}
	if value := strings.TrimSpace(version.OfficialSite); value != "" {
		candidates = append(candidates, serverCandidate{"OfficialSite", value, false})
	}

	r.triedServers = nil
	for _, candidate := range candidates {
		if !clientconfig.ValidateServerURL(candidate.value) {
			if candidate.explicit {
				return r.fail(fmt.Errorf("server URL %s from %s is invalid", redactServerURL(candidate.value), candidate.source))
			}
			continue
		}
		r.triedServers = append(r.triedServers, candidate.value)
		checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		client := api.New(api.Options{BaseURL: candidate.value, APIVersion: defaultAPIPrefix, UserAgent: UserAgent(), Language: r.lang, Timeout: 5 * time.Second})
		doc, err := client.Autodiscover(checkCtx)
		cancel()
		if err == nil && doc.Name == ProjectName {
			r.cfg.Server.Primary = candidate.value
			r.client = api.New(api.Options{
				BaseURL: candidate.value, APIVersion: r.cfg.Server.APIVersion,
				UserAgent: UserAgent(), Token: r.cfg.ResolveToken(), Language: r.lang,
				Timeout: parseDuration(r.cfg.Server.Timeout, 30*time.Second),
				Retry:   r.cfg.Server.Retry, RetryDelay: parseDuration(r.cfg.Server.RetryDelay, time.Second),
			})
			if candidate.source == "--server" && (!clientconfig.ValidateServerURL(r.persisted.Server.Primary)) {
				r.persisted.Server.Primary = candidate.value
				if err := r.persisted.Save(); err != nil {
					return r.fail(fmt.Errorf("save validated server URL: %w", err))
				}
			}
			return ExitOK
		}
		if candidate.explicit {
			return r.fail(fmt.Errorf("server URL %s from %s failed project autodiscovery", redactServerURL(candidate.value), candidate.source))
		}
	}

	r.cfg.Server.Primary = ""
	r.client = api.New(api.Options{APIVersion: r.cfg.Server.APIVersion, UserAgent: UserAgent(), Language: r.lang})
	if command == "" || command == "setup" {
		return ExitOK
	}
	if r.displayMode() != "plain" {
		return r.runSetup(ctx)
	}
	if len(r.triedServers) == 0 {
		return r.fail(errNoServerConfigured)
	}
	return r.fail(fmt.Errorf("no configured server passed project autodiscovery; tried: %s", strings.Join(redactServerURLs(r.triedServers), ", ")))
}

func (r *runner) persistSuppliedToken(ctx context.Context) int {
	if r.flags.Token == "" || !clientconfig.ValidateToken(r.flags.Token) {
		return ExitOK
	}
	current := strings.TrimSpace(r.persisted.Auth.Token)
	if current != "" {
		if clientconfig.ValidateToken(current) {
			status, err := r.authStatus(ctx, current)
			if err != nil || status != 401 {
				return ExitOK
			}
		}
	}
	status, err := r.authStatus(ctx, r.flags.Token)
	if err != nil || status != 200 {
		return ExitOK
	}
	if !r.paths.IsConfigPath(r.persisted.Path()) {
		return ExitOK
	}
	r.persisted.Auth.Token = r.flags.Token
	if err := r.persisted.Save(); err != nil {
		return r.fail(fmt.Errorf("save validated token: %w", err))
	}
	return ExitOK
}

func (r *runner) authStatus(ctx context.Context, token string) (int, error) {
	client := api.New(api.Options{
		BaseURL: r.cfg.Server.Primary, APIVersion: r.cfg.Server.APIVersion,
		UserAgent: UserAgent(), Token: token, Language: r.lang,
		Timeout: parseDuration(r.cfg.Server.Timeout, 30*time.Second),
	})
	checkCtx, cancel := context.WithTimeout(ctx, parseDuration(r.cfg.Server.Timeout, 30*time.Second))
	defer cancel()
	return client.CheckAuthStatus(checkCtx)
}

func domainServerURL(domain, port string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		return strings.TrimRight(domain, "/")
	}
	port = strings.TrimSpace(port)
	if port != "" {
		parsedPort, err := strconv.Atoi(port)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return ""
		}
	}
	scheme := "https"
	if port == "80" {
		scheme = "http"
	}
	host := domain
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	parsed, err := url.Parse(scheme + "://" + host)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	if parsed.Port() == "" && port != "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
	}
	return parsed.String()
}

func redactServerURL(value string) string {
	parsed, err := url.Parse(value)
	if err == nil && parsed.User != nil {
		parsed.User = url.User("xxxxx")
		return parsed.String()
	}
	return value
}

func redactServerURLs(values []string) []string {
	redacted := make([]string, len(values))
	for index, value := range values {
		redacted[index] = redactServerURL(value)
	}
	return redacted
}
