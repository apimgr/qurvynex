# Qurvynex

[![License](https://img.shields.io/github/license/apimgr/qurvynex)](LICENSE.md)
[![Release](https://img.shields.io/github/v/release/apimgr/qurvynex)](https://github.com/apimgr/qurvynex/releases)
[![CI](https://github.com/apimgr/qurvynex/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/qurvynex/actions/workflows/ci.yml)
[![Docs](https://readthedocs.org/projects/apimgr-qurvynex/badge/?version=latest)](https://apimgr-qurvynex.readthedocs.io)

## About

Qurvynex is a self-hosted URL shortener with an API and web UI. Anyone can
create a short link with no account required; links belong to an anonymous
owner with a persistent primary token that the CLI saves in its private
configuration after the first creation. Full clearnet client IPs are retained in
server-side click records for operator investigations, not public statistics.

## Official Site

[csj.lol](https://csj.lol)

## Features

- Anonymous link creation — no account required
- Owner tokens for managing links after creation
- First-start operator token shown once after the startup banner and stored in
  the private `secrets.yml`
- Linked tokens for integrations, with browser restore and management at
  `/server/preferences/tokens`
- Cookie-only guest preferences with cross-device export/import at
  `/server/preferences/sync`
- Lowercase canonical short codes, normalized custom slugs with reserved-name
  protection, and link expiration
  (expired links return `410 Gone`)
- Click analytics with server-side client IP retention and IP-free public stats
- Optional external site analytics, loaded only after consent and never on Tor or I2P
- Bot-exclusion for click analytics
- Server-side rendered web UI — works fully without JavaScript
- Security, abuse, DMCA, and privacy reports through a private report form
  with review and confirmation, origin checks, single-use tokens and CAPTCHA,
  rate limits, content filtering, strike bans, and silent honeypot drops
- OpenPGP Web Key Directory policy and lookup endpoints for the configured
  security contact key
- HTTPS service worker with cached static assets and a synthesized translated
  offline fallback; public pages cache separately by saved theme, language,
  and consent preferences
- Scheduled backups with optional encryption and exclusive yearly, monthly,
  weekly, and daily retention categories; see the
  [configuration guide](docs/configuration.md#backup)
- REST API for link creation, listing, management, analytics, and health,
  with OpenAPI, read-only GraphQL, and MCP tools using the same API tokens
- Local GeoIP enrichment for click analytics and country-based controls
- Built-in and configurable IP/domain threat feeds with scheduled refresh,
  atomic last-good updates, and per-feed health checks
- Optional asynchronous log delivery to Loki or RFC 5424 syslog collectors;
  local log files remain canonical
- Tor v3 hidden service enabled by default when a Tor binary is available;
  I2P is on by default
  in containers and opt-in on bare metal and virtual machines
- Single static server binary; overlay networking uses the bundled Tor and
  i2pd runtime packages in the container image
- Companion `qurvynex-cli` with command-line, terminal, and optional native GUI
  interfaces; retries transient failures on idempotent API requests

The server and client include eight complete translations: English, Spanish,
Chinese, French, Arabic, German, Italian, and Japanese. See the
[translation guide](docs/translating.md) to update or contribute a locale.

Server-rendered pages work without JavaScript. Browsers receive HTML,
interactive text browsers receive the same HTML, the companion CLI and API
clients receive JSON, and non-interactive HTTP tools receive readable text
unless they explicitly request another representation.

## Production

### Docker (Recommended)

The production container includes the server, embedded web assets, Tor, and
i2pd. The production compose setup also provides the Valkey cache used for
shared rate-limit counters.

### Docker Compose

From a repository checkout, copy the production compose file into a
deployment directory outside the source tree, then start it there:

```bash
DEPLOY_DIR="$HOME/.local/share/apimgr/qurvynex"
mkdir -p "$DEPLOY_DIR"
cp docker/docker-compose.yml "$DEPLOY_DIR/docker-compose.yml"
(cd "$DEPLOY_DIR" && docker compose up -d)
```

This starts `qurvynex` (port `172.17.0.1:64580`) plus a `qurvynex-cache`
(Valkey) sidecar. Config and data persist under the deployment directory in
`volumes/config` and `volumes/data`. `PORT` and `TZ` are configurable through
the compose environment. The server consumes `CACHE_URL` on first run, saves
it as the Valkey connection, and uses the cache for shared rate-limit
counters.

### Binary

Download the latest release from [GitHub Releases](https://github.com/apimgr/qurvynex/releases/latest).

#### Linux

| Arch | Binary |
|------|--------|
| amd64 | `qurvynex-linux-amd64` |
| arm64 | `qurvynex-linux-arm64` |

```bash
curl -q -LSsf https://github.com/apimgr/qurvynex/releases/latest/download/qurvynex-linux-amd64 \
  -o /usr/local/bin/qurvynex && chmod +x /usr/local/bin/qurvynex
```

#### macOS

| Arch | Binary |
|------|--------|
| Intel (x86_64) | `qurvynex-darwin-amd64` |
| Apple Silicon (arm64) | `qurvynex-darwin-arm64` |

```bash
# Detect arch automatically
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -q -LSsf "https://github.com/apimgr/qurvynex/releases/latest/download/qurvynex-darwin-${ARCH}" \
  -o /usr/local/bin/qurvynex && chmod +x /usr/local/bin/qurvynex
# Remove macOS quarantine flag
xattr -d com.apple.quarantine /usr/local/bin/qurvynex 2>/dev/null || true
```

#### Windows

| Arch | Binary |
|------|--------|
| amd64 | `qurvynex-windows-amd64.exe` |
| arm64 | `qurvynex-windows-arm64.exe` |

Download and add to `%PATH%`.

#### FreeBSD

| Arch | Binary |
|------|--------|
| amd64 | `qurvynex-freebsd-amd64` |
| arm64 | `qurvynex-freebsd-arm64` |

### systemd

Install the server as a system service and start it with:

```bash
sudo qurvynex --service --install
```

The command installs and enables the service using the stable internal
service name. Manage it with `qurvynex --service start|stop|restart|reload`.

## Client

`qurvynex-cli` is the companion CLI/TUI/GUI client for managing links and
server settings from the command line.

```bash
curl -q -LSsf https://github.com/apimgr/qurvynex/releases/latest/download/qurvynex-cli-linux-amd64 \
  -o /usr/local/bin/qurvynex-cli && chmod +x /usr/local/bin/qurvynex-cli
```

| Flag | Description |
|------|-------------|
| `--server` | server base URL |
| `--token` | owner/API token |
| `--output` | output format (`table`, `json`, etc.) |

When `--server` is omitted, the client checks `QURVYNEX_SERVER_PRIMARY`,
`DOMAIN` with optional `PORT`, the saved `server.primary`, and the embedded
official site in that order. Each URL must identify this Qurvynex server
through `/api/autodiscover`. If none works, an interactive client opens setup;
noninteractive commands report the sources they tried. A validated `--server`
value is saved only when the saved server is empty or invalid.

## Configuration

Qurvynex auto-creates `server.yml` with sane defaults on first run and keeps
generated credentials in the private `secrets.yml`. Only the initial first-run
banner prints the newly generated operator token; later starts print no token
line. Optional `server.d/` drop-ins split larger configurations. Key flags
(see `qurvynex --help`):

| Flag | Description |
|------|-------------|
| `--config` | path to `server.yml` |
| `--address` | bind address (default `[::]`, dual-stack; `0.0.0.0` is IPv4-only) |
| `--port` | bind port |
| `--baseurl` | URL path prefix for every server route (default `/`) |
| `--mode` | `production` (default), `development`, or `debug` |
| `--debug` | verbose debug output |

### Environment variables

Every variable below is read by the server binary. CLI flags win over
environment variables; environment variables win over merged config files;
config files win over built-in defaults.

| Variable | Description |
|----------|-------------|
| `CONFIG_DIR` | config directory (holds `server.yml`, `server.d/`, and `secrets.yml`) |
| `DATA_DIR` | data directory |
| `LOG_DIR` | log directory |
| `DATABASE_DIR` | database directory (defaults inside the data directory) |
| `BACKUP_DIR` | backup directory |
| `LISTEN` | bind address (default `[::]`, dual-stack; `0.0.0.0` is IPv4-only) |
| `PORT` | bind port (same as `--port`) |
| `DOMAIN` | public FQDN used for URL and certificate resolution |
| `MODE` | `production` (default), `development`, or `debug` (`debug` defaults diagnostics on) |
| `DEBUG` | any non-empty truthy or falsey value explicitly enables or disables diagnostics and wins over the `debug` mode default; empty is unset |
| `TZ` | timezone used for user-facing timestamps |
| `NO_COLOR` | any non-empty value disables ANSI color output |
| `TERM` | `dumb` disables ANSI output and animated spinners |
| `QURVYNEX_OUTPUT_COLOR` | per-process terminal color preference |
| `QURVYNEX_OUTPUT_EMOJI` | per-process emoji preference (`true`/`false`); `TERM=dumb` always disables emojis |

`web.cors` defaults to `*`, allowing every origin without credentials;
`DOMAIN` and trusted-proxy learned origins do not narrow it. An empty value
disables CORS. Any other value selects an additive list of comma-separated
origins or the `fqdn` and `remote` keywords, every `DOMAIN` host as an HTTPS
origin, and trusted-proxy learned origins. Credentials are allowed only for a
matching list origin. See the [full configuration reference](docs/configuration.md#cors-and-csrf).

If the kernel cannot create IPv6 sockets, the default `[::]` listener falls
back to `0.0.0.0` with one warning. Explicitly choosing `0.0.0.0` remains
IPv4-only.

## API

The server provides a REST API and server-rendered web interface. Successful
JSON responses use the `{"ok": true, "data": {…}}` envelope, errors use
`{"ok": false, "error": …, "message": …}`, and the health endpoints return
their health object directly.

| Endpoint | Description |
|----------|-------------|
| `POST /api/{api_version}/links` | create a short link |
| `GET /{slug}` | redirect to the target URL |
| `GET /{slug}/stats` | click analytics for a link |
| `GET /server/healthz` | health check |
| `GET /api/{api_version}/server/healthz.txt` | plain-text health check |
| `POST /api/{api_version}/server/mcp` | MCP tools using the same API Bearer token |
| `GET /server/help/mcp` | MCP client setup and live public tools |

## Other

Operator and developer guides are in [`docs/`](docs/index.md), including the
[API reference](docs/api.md), [configuration guide](docs/configuration.md),
[security model](docs/security.md), and [translation guide](docs/translating.md).
The server also provides interactive `/server/docs/swagger`,
`/server/docs/graphql`, and `/server/help/mcp` documentation pages. API
specifications are generated from the route contracts.

Issues and feature requests: [GitHub Issues](https://github.com/apimgr/qurvynex/issues).

### Troubleshooting

- Check container logs: `docker logs qurvynex-app`.
- Check service health: `curl -q -LSsf https://YOUR_SERVER/server/healthz`.

## Development

Prerequisites: Docker (all builds run in `casjaysdev/go:latest`, never on
the local machine).

| Target | Description |
|--------|-------------|
| `make build` | build debug binaries for all 8 target platforms |
| `make test` | run lint, vulnerability, coverage, and basic Docker binary checks |
| `make release` | build production binaries, source archive, and checksums without publishing |
| `make docker` | build the local-platform Docker image without pushing |
| `make clean` | remove build artifacts |
| `make help` | list the supported targets |

```bash
make test
```

### Docker build

```bash
docker buildx build -f docker/Dockerfile -t qurvynex:local .
```

## Disclaimer

This software is provided "as is" without warranty of any kind. Use at your own risk.

- **No Warranty**: The authors are not responsible for any damages, data loss, or issues arising from use of this software
- **Not Professional Advice**: This software does not constitute legal, financial, medical, or other professional advice
- **Third-Party Services**: If this software connects to external APIs or services, their terms of service apply separately
- **Security**: While we strive to follow security best practices, no software is guaranteed to be free of vulnerabilities
- **Production Use**: Evaluate thoroughly before deploying in production environments

By using this software, you acknowledge that you have read and understood this disclaimer.

## License

MIT — see [LICENSE.md](LICENSE.md)
