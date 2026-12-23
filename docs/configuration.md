# Configuration

## Files

`{config_dir}` is `/etc/apimgr/qurvynex` for a system installation,
`~/.config/apimgr/qurvynex` for a user installation, and `/config` in the
container. See [Installation](installation.md#filesystem-paths) for details.

| File | Purpose |
|------|---------|
| `{config_dir}/server.yml` | Base configuration, created on first run; any setting can be stored here |
| `{config_dir}/server.d/*.yml` | Optional drop-ins, merged in byte-wise filename order; only regular `.yml` and `.yaml` files count; hidden files, backups, other extensions and subdirectories are ignored |
| `{config_dir}/secrets.yml` | The single credentials file; credentials override values in other files |

The server does not create files in `server.d/`. It reads regular `.yml` and
`.yaml` drop-ins in byte-wise filename order; hidden files, backup copies,
other extensions, and subdirectories are ignored. Configuration files are
private (`0600`; `server.d/` is `0700`). Startup repairs incorrect modes. If a
read-only or unowned path is already private, it is used with one warning; a
path that remains accessible to group or others stops startup with exit 78.
At hot reload, an unfixable private-mode change rejects the edit, records
`config.reload_rejected`, and keeps the last good configuration active.

## Precedence

For any setting, precedence from lowest to highest is:

```
built-in default  <  server.yml  <  server.d/*.yml  <  secrets.yml
                 <  every-start environment variables  <  command-line flags
```

Maps merge recursively; a scalar or list replaces the lower value. For
example, if `server.port` is `8080` in `server.yml`, `8081` in
`server.d/20-network.yml`, and `8082` in `server.d/90-override.yml`, the
effective value is `8082`.

Missing, `null`, empty, and invalid values fall through to the next lower
layer. Invalid values produce one warning naming the source file, line and
key. Empty strings, lists, and maps are treated as missing unless a setting
defines an empty value explicitly. For this project, empty `server.token`,
`security.encryption_key`, generated metrics tokens, and configured
webhook secrets request first-start generation; empty `branding.logo`,
`branding.favicon`, and `seo.og_image` select embedded assets;
empty `web.ui.accent` selects the built-in color; an empty
`branding.content.footer.body` removes that custom branding block;
empty `log.audit.group` means no group; empty
`ssl.letsencrypt.domains` uses the resolved FQDN and `DOMAIN` values;
empty `update.cli_min_version` means no minimum; empty
`seo.opengraph.site_name` uses `branding.title`; empty
`web.security.policy` uses the built-in safe-harbor text. Empty GeoIP allow and
deny lists mean no country restriction, and empty GeoIP restriction maps add
none. Contact antispam rule values of `0` or empty disable that rule. Lists
and maps otherwise follow their setting-specific merge rules.
Environment or flag
overrides shadow file values, so shadowed invalid file values are not checked.

## Missing, Empty and Invalid Values

Invalid individual values are logged once and ignored at their source layer,
so the next lower layer supplies the value. A file that cannot be parsed
contributes nothing at startup; during hot reload, the edit is rejected and
its last valid configuration remains active. A key with the wrong YAML
container type also rejects the whole hot reload. Invalid scalar values still
fall through to lower layers. Warnings identify the setting, source file, and
line number. Invalid values do not prevent startup.

A second class of warning is informational: the value is kept, but you are
told it may not do what you expect. For example, an HSTS `max_age_seconds`
below one year is accepted but flagged as ineligible for the HSTS preload
list.

## Where Changes Are Saved

The server changes only the file that supplies a setting: a drop-in when it
defines the value, `server.yml` when it defines the value or only the built-in
default applies, and `secrets.yml` for credentials. It preserves other values
and comments, writes atomically with mode `0600`, and reports an error instead
of writing elsewhere when the supplying file is read-only. The server never
moves settings between files, except credentials, which are moved to
`secrets.yml`.

## Environment Variables

Every-start variables override files and are never saved. Directory variables
are also applied on every start; command-line flags take precedence.

| Variable | Effect |
|----------|--------|
| `NO_COLOR`, `TERM` | Terminal output policy |
| `QURVYNEX_OUTPUT_COLOR`, `QURVYNEX_OUTPUT_EMOJI` | Named terminal preference overrides; non-TTY, `NO_COLOR`, and `TERM=dumb` rules still apply |
| `HOSTNAME` | OS/container-provided hostname fallback after `os.Hostname()`; not an operator setting and never saved |
| `DOMAIN`, `PORT`, `LISTEN`, `MODE`, `DEBUG`, `PID_FILE`, `TZ` | Domain, listener, mode, debug, PID path and server display timezone |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, `CACHE_DIR` | Directory locations |

`DOMAIN` accepts comma-separated domain entries. Each entry is normalized once
before validation: an optional `http://` or `https://` prefix, path, query,
fragment, port, and trailing dot are removed, then the host is lowercased.
Entries using another scheme or user information are rejected, and duplicates
that normalize to the same host collapse to one entry. The scheme is not a
protocol hint; URL protocol follows the request and listener rules. Changed
entries are logged at INFO level and invalid entries at WARN level.

Init-only variables are read on the first run only. Later changes have no
effect; update the saved configuration instead.

| Variable | First-run setting |
|----------|-------------------|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `branding.title`, `branding.tagline` |
| `DATABASE_URL`, `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Initial database connection; password and token are saved in `secrets.yml` |
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Initial cache connection; the password is saved in `secrets.yml` |
| `I2P_ENABLED` | First-run seed for `i2p.enabled` when no explicit value is configured |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Initial mail configuration; password is stored in `secrets.yml` |

There are no generic project-prefixed overrides. Only the variables listed
in this guide are read. `DATABASE_URL` takes precedence over `DB_*`, and
`CACHE_URL` takes precedence over `CACHE_*`; ignored variable names are
reported without their values. After first run, connection variables are
ignored and a differing value produces one warning naming the variable.
Remote database settings support PostgreSQL, MySQL/MariaDB, and SQL Server
through `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, and
`DB_PASSWORD`. The password is stored in `secrets.yml`. SQLite and libSQL do
not use database port, name, user, or password fields. `DB_TOKEN` applies
only to libSQL. `DB_HOST` may be a remote host, a libSQL host, or an absolute
SQLite file path. A cache host defaults to Valkey, port `6379`,
and database `0`; without cache connection fields the built-in memory cache
remains active. Command-scoped backup password variables are documented
under Backup and Restore.

| Command-scoped variable | Used by | Effect |
|-------------------------|---------|--------|
| `QURVYNEX_OUTPUT_COLOR` | Every binary, for its own terminal output | Sets `output.color`; it cannot enable color on non-TTY output, override non-empty `NO_COLOR`, or enable ANSI under `TERM=dumb` |
| `QURVYNEX_OUTPUT_EMOJI` | Every binary, for its own terminal output | Sets `output.emoji`; it cannot override non-TTY output, non-empty `NO_COLOR`, or `TERM=dumb` |
| `QURVYNEX_BACKUP_PASSWORD` | Restore and backup test commands | Supplies the encrypted archive password; never logged |
| `QURVYNEX_BACKUP_PASSWORD_NEW` | Encrypted restore | Supplies the new password for future scheduled backups; stored encrypted in `secrets.yml`, never logged |

## Upgrading

At startup, the server renames `yaml.d/` to `server.d/` once when the new
directory does not exist. If both exist, it uses `server.d/` and warns that
the legacy directory is ignored. Legacy configuration keys are renamed in
their existing file after a byte-for-byte `.bak` copy. Credentials are the
exception: they move to `secrets.yml` with a backup of the source file. The
legacy `server.security.webhook_secret` key is removed after its source file
is backed up and the migration is recorded in `audit.log`; Qurvynex defines
no inbound webhook receivers, so no provider secrets are copied or created.

## Reference

### Hot Reload

Changes to `server.yml`, `server.d/`, `secrets.yml`, and
`{data_dir}/assets/` trigger a configuration reload. Invalid values use their
defaults; an unparseable file keeps the last valid configuration. Listener
address and port changes require a restart. `SIGHUP` is ignored.

### Modes and Debug

Mode and debug are two orthogonal settings.

| Setting | Values | Default |
|---------|--------|---------|
| Mode | `production`, `development`, `debug` | `production` |
| Debug | boolean | `false` |

Resolution order:

- **Mode**: `--mode` flag → `MODE` environment variable → `server.mode` →
  `production`.
- **Debug**: `--debug` flag → `DEBUG` environment variable → the
  `--mode debug` default → `false`.

`debug` is a distinct application mode, not an alias for development. It
defaults debug diagnostics on. An explicit `--debug` or non-empty `DEBUG`
still wins, so `MODE=debug DEBUG=false` keeps debug mode while disabling
debug endpoints.

The six mode/debug combinations are production, development, and debug, each
with debug diagnostics off or on.

Boolean values everywhere in the configuration — environment variables,
YAML, and flags — go through one shared parser, so `yes`, `on`, `1`,
`true`, `enabled`, and their negatives are all accepted consistently.

### Directory Overrides

Each directory can be overridden by flag or environment variable. Flags
win.

| Flag | Environment variable | Overrides |
|------|----------------------|-----------|
| `--config` | `CONFIG_DIR` | Configuration directory |
| `--data` | `DATA_DIR` | Data directory |
| `--cache` | `CACHE_DIR` | Cache directory |
| `--log` | `LOG_DIR` | Log directory |
| `--backup` | `BACKUP_DIR` | Backup directory |
| `--pid` | `PID_FILE` | PID file path |
| — | `DATABASE_DIR` | Database directory |

### Tor and I2P

```yaml
server:
  tor:
    enabled: true
    binary: ""
    expose: false
    use_network: false
  i2p:
    enabled: false
    binary: ""
    sam_address: 127.0.0.1:7656
    expose: false
```

Tor is enabled by default and starts only when its executable is available;
set `server.tor.enabled: false` to keep it stopped. I2P is disabled by
default on local machines and VMs, and enabled by computed default in application
containers. `I2P_ENABLED` only seeds the first-run value. Both overlays use
HTTP on their cryptographic addresses. See [Tor and I2P](integrations.md#tor-and-i2p)
for provider behavior, address publication, and CLI controls.

### Language

Internationalization is always enabled. Only `default_language` and
`available_languages` are configurable; fallback to English and the `lang`
cookie name and one-year lifetime are fixed.

```yaml
i18n:
  default_language: en
  available_languages: [en, es, fr, de, it, ar, ja, zh]
```

Language selection follows `?lang=`, the explicit `lang` cookie,
best supported `Accept-Language` match, then the configured default.
Unsupported selections fall back to `i18n.default_language` (English
unless configured otherwise). A supported `?lang=` choice
and an explicit selection in `/server/preferences` write the one-year
cookie; automatic detection does not. `/server/preferences/sync` can carry
theme, language, and application preference cookies to another device, but
never consent or credential cookies.

Human-readable dates use the selected locale's date/time layouts and the
server timezone from `TZ` (default `America/New_York`). Pages served over Tor
use UTC so the operator's local timezone is not exposed. Machine-readable API
timestamps remain RFC 3339.

### Core Server Settings

```yaml
server:
  address: "[::]"
  # Example explicit port; when unset, native starts select and save a random 64xxx port.
  port: "8090"
  daemonize: false
  pid: true
  baseurl: "/"
  api_version: "v1"
```

`server.port` accepts one port or an HTTP,HTTPS pair such as `"80,443"`.
`server.baseurl` prefixes every route, including the API, server pages, static
assets, and generated links. Use lowercase letters, digits, `_`, and `-` in
each path segment; repeated and trailing slashes are normalized. The default
`/` serves from the root. A trusted reverse proxy can supply
`X-Forwarded-Prefix`, `X-Forwarded-Path`, or `X-Script-Name`; these take
precedence over the configured prefix. Changing `server.baseurl` reloads the
route prefix while requests already in progress finish normally.
The operator token is generated into `secrets.yml`, not `server.yml`. A
nonempty malformed token is preserved, prevents operator authentication,
and degrades health with `server_token_invalid`; startup does not silently
replace it. If `secrets.yml` cannot be read or parsed, its secrets are
unavailable, health includes `secrets_unreadable`, and the file is left
untouched until repaired. Remove only an invalid `server.token` entry and
restart to generate a replacement.
`server.daemonize` is a startup-only setting for manual starts; `--daemon`
overrides it, and service-managed or container starts remain in the foreground.
`server.pid` defaults to `true` and controls the server's own PID-file
check and lifecycle outside containers. Containers and Windows skip PID files
regardless of this setting; `server.pid: false` also skips them on local machines.
For request-time URLs, forwarded host headers are used only from a trusted
proxy peer. Otherwise, a valid request `Host` is used only when it belongs to
the server's own-origin set: a configured `DOMAIN` entry or inferred wildcard,
a host learned through a trusted proxy, an exposed Tor or I2P address, or—when
`DOMAIN` is empty—`localhost`, a loopback address, the system hostname, or an
address assigned to one of the server's network interfaces. Any other host
uses the remaining FQDN resolution order (starting with the primary `DOMAIN`
value when it is set), preventing host-header injection into generated links.
In dual-port mode, the first listener redirects requests to the second with
`308 Permanent Redirect`, preserving the method, path, and query. ACME
HTTP-01 challenges and requests from loopback peers stay on HTTP for
validation and local health checks. The redirect preserves a request host
only when it belongs to the own-origin set described above; other `Host`
values fall back to the resolved FQDN. The startup banner prints both URLs.
A single port of `443` enables TLS automatically. With a single
non-443 port, set `ssl.enabled: true` to serve HTTPS on that port.
When `server.address` binds a specific non-loopback IP, the server also binds
the same HTTP port on `127.0.0.1` for `/server/healthz` and authenticated Tor
control routes. That listener returns 404 for every other path. Wildcard
and loopback binds already cover the internal control channel.
Manual certificate paths override automatic certificate selection and are
resolved relative to the configuration directory unless absolute:

```yaml
ssl:
  enabled: true
  cert: ssl/local/cert.pem
  key: ssl/local/key.pem
  min_version: "TLS1.2"
```

Configure both `cert` and `key` together. `min_version` accepts `TLS1.2` or
`TLS1.3` and defaults to `TLS1.2`.

The default address `[::]` listens on IPv4 and IPv6. If the kernel does not
support IPv6 sockets, Qurvynex falls back to `0.0.0.0` and logs one warning.
Setting `server.address` or `LISTEN` explicitly to `0.0.0.0` keeps the listener
IPv4-only; it is never widened to all interfaces or another address.

`api_version` must not contain `/`, `?`, or `#`; an invalid value falls
back to `v1`. It determines the API path prefix,
`/api/v1` by default.

### Owner tokens

```yaml
token:
  max_linked: 25
  cookie_max_age: 1y
  idle_purge_days: 0
```

The primary owner token is issued when a new anonymous owner is created.
`qurvynex-cli` saves a token returned by a creation to its private `cli.yml`
when no token was supplied for that run, then reuses it for later commands.
Linked tokens can be named and given an expiry from the owner-token page.
The primary-token cookie name is the fixed IDEA.md project variable
`qurvynex_owner_token_zgnygola`. It is HttpOnly, Secure, SameSite=Strict,
and its configured browser-cookie lifetime slides forward on valid owner-cookie
use. The primary token itself never expires. `idle_purge_days: 0` disables
idle purging; owners with links are never purged.

The server caches owner-token lookup results under keys derived from the
token's SHA-256 hash. Entries live for at most 30 seconds, are capped at the
token's expiry, and are removed immediately when a token is rotated, revoked,
or moved during an owner merge. Cache hits still reject expired tokens.

When `seo.og_image` is empty, Qurvynex uses its embedded default social
card. See [Artwork and Static Assets](assets.md) for the bundled asset
inventory.

### Database

```yaml
server:
  database:
    driver: "sqlite"
    url: "{data_dir}/db/server.db"
    cache:
      path: "{data_dir}/db/cache.db"
      sync_interval: "30s"
      max_age: "1h"
```

Supported drivers are `sqlite` (the default), `libsql`, `postgres`, `mysql`
(`mariadb` alias), and `mssql`. Remote schemas use the `srv_` prefix for
server tables and indexes. `url` takes precedence over the separate
`host`, `port`, `name`, `username`, `password`, `sslmode`, `ssl_ca`,
`ssl_cert`, and `ssl_key` fields. Keep
database passwords and libSQL tokens in `secrets.yml`. All drivers use pure
Go; there is no CGO or system SQLite dependency.

Remote database TLS is off unless the URL or `sslmode` requests it. `require`
encrypts traffic without verifying the server certificate; `verify-full`
verifies the certificate and hostname. A private CA (`ssl_ca`) enables
`verify-full` when no mode is specified. Client certificates (`ssl_cert` and
`ssl_key`) must be set together; with no mode they enable `require`. These
three file paths must resolve inside `{config_dir}/ssl/` and are backed up
automatically. Setting a CA or client certificate with TLS disabled makes the
database connection invalid and leaves the server in maintenance mode while
startup continues.

The schema is created and updated automatically at startup with idempotent
`CREATE TABLE IF NOT EXISTS`, additive column updates, and canonical scheduler
column renames. No migration command or version table is required. Existing
primary-key types are preserved; a migration that cannot proceed leaves the
server in degraded maintenance mode for operator review.

For SQLite, `url` can be an absolute path, a `file:` URL, or a relative path.
Relative paths resolve under `DATABASE_DIR` (default `{data_dir}/db`), and a
`file:` URL is decoded to the same filesystem path before it is opened. SQLite
URLs with query options such as `mode=ro` or `_pragma` are rejected; connection
pragmas and transaction mode are controlled by the server. `DATABASE_DIR` is
read at every start and changes the location of the default `server.db` file.

With a remote database, the server creates a local SQLite mirror at
`{data_dir}/db/cache.db` by default, with `0700` directory and `0600` file
permissions. `sync_interval` defaults to `30s`; `max_age` defaults to `1h`.
The mirror includes every standard application table except rate-limit
counters. During a remote outage, reads and writes use the local mirror;
writes are journaled durably and replayed in order after reconnection.
Conflicts keep the remote row and emit an audit event with table, row key, and
timestamps only. Full reconciliation replaces each local table in its own
transaction; writes receive `503` with `Retry-After: 5` during that maintenance.
SQLite as the primary driver has no mirror.
The same maintenance retry applies when the configured SQLite database cannot
be opened or initialized; the server serves its health endpoints while it
retries the configured database path.

### Database maintenance recovery

```yaml
maintenance:
  self_healing:
    retry_interval: "30s"
    max_attempts: 0
  cleanup:
    disk_threshold: 90
    log_retention_days: 7
  notify:
    on_enter: true
    on_exit: true
```

Self-healing always runs. `retry_interval` sets the reconnect cadence;
`max_attempts: 0` retries without a limit. A positive limit stops retries
after that many failed attempts and reports exhaustion in the health response.
Maintenance entry and recovery are written to the audit log. Notifications
follow the two `notify` switches and require configured email delivery.
When a checked filesystem reaches `disk_threshold`, the `disk_check` task
prunes rotated log archives older than `log_retention_days`, removes this
project's temporary directories older than 24 hours from the organization
temp root, and applies the configured backup retention policy. Active logs
and other projects' temporary directories are never removed by this cleanup.

### Limits and timeouts

```yaml
limit:
  max_body_size: "10MB"
  read_timeout: "30s"
  write_timeout: "30s"
  idle_timeout: "120s"
```

### Compression

```yaml
compression:
  enabled: true
  level: 5
  types:
    - "text/html"
    - "text/css"
    - "text/javascript"
    - "application/json"
    - "application/xml"
```

Level is clamped to 1–9.

### Trusted proxies

```yaml
proxy:
  trusted: []
```

Private ranges are always trusted. Add public proxy addresses or CIDRs
here so forwarded client IPs are honored.

### Rate limiting

```yaml
limit:
  read:
    requests: 120
    window: 60
  write:
    requests: 10
    window: 60
  health:
    requests: 120
    window: 60
  strict:
    requests: 10
    window: 900
  auth_failures:
    requests: 5
    window: 900
  global_burst: 240
```

Read, write, health, and global counters use weighted sliding windows.
Anonymous requests and failed authentication are keyed per client IP;
requests with a valid bearer token are keyed per token. `strict` limits
token issue, reveal, rotate, primary revoke, and restore actions to 10 per
owner per 15 minutes (or per IP without a valid owner). `auth_failures`
locks out an IP at five failed authentications in 15 minutes, including
requests that later present a valid token. Exceeding a limit returns
`429 Too Many Requests` with a `Retry-After` header. Counters are HMAC-keyed
and persisted in `server.db` in 30-second batches; Valkey/Redis can provide
shared counters. See
[API Reference](api.md#rate-limiting).

Each endpoint-class `requests` and `limit.global_burst` value must be from
1 through 1,000,000. Each `window` must be from 1 through 86,400 seconds.
Invalid values fall through to the next configuration layer, then to the
built-in default.

### Log configuration

Each named log inherits `custom`, `rotate`, and `keep` from `log.defaults`.
Per-kind values override those defaults. The audit filename defaults to
`audit.log`; `log.audit.file` may select a single safe filename
(1–64 ASCII letters, digits, dots, underscores, or hyphens, starting with a
letter or digit). It cannot contain a path. The access log supports `apache`, `nginx`, and
`json` formats.

```yaml
log:
  # Empty follows mode: production info, development/debug debug.
  level: ""
  defaults:
    custom: ""
    rotate: weekly,50MB
    keep: none
  access:
    type: apache
    rotate: monthly
  server:
    type: text
  error:
    type: text
  audit:
    enabled: true
    file: audit.log
    type: json
    rotate: daily
    compress: false
  security:
    type: fail2ban
  debug:
    enabled: false
    type: text
  syslog:
    enabled: false
    forward_debug: false
    address: ""
    transport: udp
    app_name: qurvynex
    facility: user
    tls:
      verify_peer: true
      ca_file: ""
      client_cert_file: ""
      client_key_file: ""

metrics:
  loki:
    enabled: false
    debug: false
    url: ""
    tenant: ""
    token:
      push: ""
      pull: ""
    username: ""
    password: ""
    environment: ""
```

Remote Loki and syslog delivery are disabled by default. Each enabled sink
uses a bounded asynchronous queue; local files remain canonical. Loki
credentials are stored in `secrets.yml`. Syslog TLS files are relative to
`{config_dir}/ssl/`, and the client key is secured as mode `0600`. Debug
events are forwarded to Loki only when `metrics.loki.debug` is enabled and
to syslog only when `log.syslog.forward_debug` is enabled; the sinks are
independent.
The read-only Loki delivery-status endpoint uses its own generated
`metrics.loki.token.pull` bearer token, also stored in `secrets.yml`.

### Cache

```yaml
cache:
  type: "memory"
  prefix: "qurvynex:"
  ttl: "1h"
```

Valid types are `memory`, `valkey`, `redis`, and `none`. Connection
settings (`url`, `host`, `port`, `username`, `password`, `db`, `tls`,
`pool_size`, `min_idle`, `timeout`) are also available.

Use `valkey://` or `redis://` for TCP connections, with `valkeys://` and
`rediss://` enabling TLS. A local Valkey socket uses `unix:///run/valkey/
valkey.sock?db=0`; it does not use TLS and can carry a password as
`unix://:{password}@/run/valkey/valkey.sock`.

!!! note
    Redis and Valkey provide an external atomic cache for this single server
    instance; they do not provide server clustering. Cache metrics report
    rate-limit hits and misses; item count and bytes are sampled for the
    in-process cache and for Redis/Valkey when a cache prefix is configured.
    Other application data paths do not currently
    use the cache.

### CORS and CSRF

```yaml
web:
  cors: "*"
  csrf:
    enabled: true
    secure: "auto"
    exempt_paths: []
```

CSRF uses a double-submit cookie on HTML form routes. It does not apply to
`GET`/`HEAD` or to token-authenticated API requests.

`web.cors: "*"` is the default and allows every origin without credentials;
neither `DOMAIN` entries nor learned proxy origins narrow it. An empty value
disables CORS. Any other value selects a list policy: comma-separated explicit
origins and the `fqdn` or `remote` keywords, plus every normalized `DOMAIN`
host as an HTTPS origin and all origins learned from trusted reverse proxies.
The list is additive, so explicit origins do not exclude those two sources.
Credentialed CORS responses are sent only when a request origin matches an
explicit or resolved list origin; they are never sent with `*`.

### TLS

```yaml
ssl:
  enabled: false
  cert: ""
  key: ""
  min_version: "TLS1.2"
  letsencrypt:
    enabled: false
    email: ""
    challenge: http-01
    staging: false
    domains: []
    dns_provider: ""
    dns_credentials: {}
```

HTTPS uses the first valid certificate found by the configured certificate
search order. If none is available, issuance occurs only when
`ssl.letsencrypt.enabled` is true. `domains` selects the names used for
certificate issuance; an empty list uses the resolved FQDN followed by every
`DOMAIN` value. `staging: true` uses the Let's Encrypt staging service and
stores its certificates separately from production certificates; staging
certificates are not publicly trusted and are never served in production mode.
`challenge` accepts `http-01`, `tls-alpn-01`, or `dns-01`; the DNS challenge
also requires `dns_provider` and its credentials.

HTTP-01 challenges use the HTTP listener and TLS-ALPN-01 uses the HTTPS
listener; the server does not open separate challenge sockets. For direct
validation, forward public ports 80 and 443 to the matching listeners, or use
DNS-01 when that routing is unavailable. App-managed certificates renew daily
at the configured `scheduler.ssl_renewal.schedule` time when 30 days or fewer
remain. Certificates under `/etc/letsencrypt/live/` are system-managed, and
certificates under `ssl/local/` are not renewed by the server.

Set `cert` and `key` together to use a manually managed certificate. Paths
inside `config_dir/ssl/` are preserved by backup; paths outside it are backed
up under `ssl-external/` and rewritten into `config_dir/ssl/` on restore.

For DNS-01, set `ssl.letsencrypt.dns_provider` to the lego provider
name and put a flat map of that provider's environment variable names under
`ssl.letsencrypt.dns_credentials`. Credential values are encrypted at
rest in `secrets.yml`. `DNSUPDATE_TSIG_FILE` may point to a BIND
`tsig-keygen` file or certbot `dns-rfc2136` credentials file. Relative paths
are resolved under `config_dir/ssl/`; absolute paths are used as given. The
file is read at startup and never modified. Its TSIG key, secret, and
algorithm are imported into encrypted credentials; its path stays in
`server.yml`. Certbot's server and optional port populate
`DNSUPDATE_NAMESERVER` only when that setting is empty. The file must be a
regular file, and group or other read permission produces a warning.
For example, Cloudflare accepts `CF_DNS_API_TOKEN`; credentials are stored in
`secrets.yml` and never exposed by an API or view.
The complete provider list and each provider's variable names are maintained
by [lego](https://go-acme.github.io/lego/dns/). A configured DNS provider is
validated at startup and before certificate issuance. Failed validation
reports the variable name and does not fall back to HTTP-01 or TLS-ALPN-01.
For the RFC 2136 provider (`dnsupdate` or `rfc2136`), `DNSUPDATE_TSIG_ALGORITHM`
defaults to `hmac-sha256.`; SHA-384 and SHA-512 are also supported. Use
`hmac-sha224.` only when a peer lacks SHA-256 support, and select
`hmac-sha1.` only for a legacy peer that supports nothing newer. The Go build
rejects `hmac-md5.sig-alg.reg.int.` because the RFC 2136 provider dependencies
do not support it. Legacy SHA-1 is never the default.

### Branding, Contact, and Pages

```yaml
contact:
  general:
    email: ""
    webhooks_telegram: ""
    webhooks_discord: ""
    webhooks_slack: ""
    webhooks_generic: ""
  admin:
    email: ""
    webhooks_telegram: ""
    webhooks_discord: ""
    webhooks_slack: ""
    webhooks_generic: ""
  abuse:
    email: ""
    webhooks_telegram: ""
    webhooks_discord: ""
    webhooks_slack: ""
    webhooks_generic: ""
  security:
    email: ""
    webhooks_telegram: ""
    webhooks_discord: ""
    webhooks_slack: ""
    webhooks_generic: ""
  dpo:
    name: ""
    email: ""
    address: ""
```

`contact.admin.email` is the required recipient for operator email
notifications. If it is empty, startup warns and no operator email recipient
is selected; the general contact address is not used for admin events.

Webhook endpoint URLs use each role's `webhooks_{transport}` key. Built-in
adapters support Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and
generic HTTPS JSON. The server generates a per-endpoint HMAC signing secret
and stores it with the webhook URL in `secrets.yml`. Configure the generated
secret on the receiving side. Security report webhooks receive metadata
summaries only, never the report body or reporter contact details.

Branding, SEO, and the default visitor theme use the same configuration
sources as every other setting. Put them in `server.yml` or an optional
`server.d/` drop-in:

```yaml
branding:
  title: "Qurvynex"
  tagline: ""
  description: ""
  favicon: ""
  logo: ""
  content:
    about:
      format: md
      body:
        default: "Run by the Example team."
    header:
      format: html
      body: ""
    privacy:
      format: md
      body: ""
    footer:
      format: html
      body: ""
    terms:
      format: md
      body: ""
seo:
  keywords: []
  author: ""
  og_image: ""
  twitter_handle: ""
  title_separator: " - "
  meta_tags: {}
  canonical: ""
  noindex: false
  opengraph:
    enabled: true
    type: website
    site_name: ""
  twitter:
    enabled: true
    card: summary_large_image
    creator: ""
  verification:
    google: ""
    bing: ""
    yandex: ""
    baidu: ""
    pinterest: ""
    facebook: ""
    custom: []
web:
  ui:
    theme: dark
    accent: ""
```

Image values may be HTTPS URLs, `data:` URIs (up to 256 KiB), or file names
in `{data_dir}/assets/`. Local files must use `.svg`, `.png`, `.ico`,
`.webp`, or `.jpg` and be no larger than 256 KiB. An empty value uses the
embedded default.

Page content supports `md`, `html`, or `txt`; header and footer content use
HTML only. Language maps select the request language, then `default`.
Configured content is sanitized before rendering. `web.ui.accent` accepts a
six-digit hex color; the server adjusts lightness separately for dark and
light themes to meet the contrast rule.

The sitemap is always generated dynamically at `/sitemap.xml`. It contains
the public homepage, list page, public API documentation pages, and unexpired
short-link redirect and stats URLs that `web.robots.allow` permits and
`web.robots.deny` does not. Other `/server/*` pages, API endpoints, and
management routes are excluded. When its URL count exceeds `max_urls`, the
root file becomes a sitemap index and refers to numbered sitemap pages. The
protocol maximum of 50,000 URLs per sitemap page is always enforced.
`include_images` currently has no effect because this product does not
associate image assets with links.

Public HTML pages emit route-specific robots directives, canonical URLs,
Open Graph and Twitter metadata, and JSON-LD. The embedded Qurvynex artwork is
the default Open Graph image when `seo.og_image` is empty. SEO
verification values are validated before rendering; invalid entries are
omitted with a startup warning. `canonical` overrides the request origin,
`noindex` adds the `X-Robots-Tag` header across responses, and disabled Open
Graph or Twitter settings omit their tag groups. Same-origin image paths are
expanded to request-specific absolute URLs. Remote branding images are fetched
over HTTPS with DNS, redirect, content-type, and size checks, then served from a
daily cache on the same origin. Logo, favicon, and OpenGraph variants are
resized locally, so Tor and I2P visitors do not contact third-party image
services.

Logo variants preserve their aspect ratio at 200px and 50px widths. Favicon
variants (16, 32, 48, 180, 192, and 512 square pixels) fit inside a transparent
square without cropping. The 1200×630 OpenGraph variant covers the full frame
and is center-cropped.

Atom 1.0 and RSS 2.0 feeds are always available at `/feed.xml` and
`/rss.xml`. Both contain the same newest public, unexpired links.
`feed.max_items` is clamped to 1–200 during validation; `feed.title`
defaults to the site name.

The `admin` address is internal only and is never rendered on a page. The
`security` address feeds `/.well-known/security.txt`; when empty it
resolves to `security@` at the detected FQDN. The `dpo` block drives the
`/server/dpo` page, which is only routed when compliance settings or a DPO
name require it.

The help page content is configured under `page:`. About, privacy, terms,
header, and footer extensions are configured as
`branding.content.*` and sanitized before
rendering. The terms entry replaces the built-in page; about and privacy
extend their built-in content.

Help `content` may be one Markdown string for every language or a map keyed by
language code. The request language is selected first, then the map's `default`
entry, then its first entry.

```yaml
page:
  help:
    content:
      default: ""
      es: ""
    mcp: |
      ## Qurvynex tools

      Use the MCP tools to create short links, find links owned by your token,
      and inspect click statistics. Authenticated owner tokens can create,
      update, and delete only links they own.

      Example requests: "List my links", "Show the click statistics for this link", and "Update my link's destination".

      The registry includes getLink, listLinks, createLink, updateLink, deleteLink, and getLinkStats where the caller's authorization permits them.

      The available operations come from the live OpenAPI registry. Link
      creation is hidden from anonymous MCP clients because it can issue an
      owner credential; use an existing linked token created in Qurvynex's
      token preferences.
  contact:
    enabled: true
    captcha: "simple"
    captcha_site_key: ""
    success_message: "Thank you for your message. We'll respond soon."
```

The CAPTCHA secret key belongs in `secrets.yml` at
`page.contact.captcha_secret_key`, not in a shared configuration file.

The `simple` CAPTCHA creates a localized arithmetic challenge that works
without JavaScript and over Tor or I2P. `recaptcha` and `hcaptcha` require both
keys; submissions fail closed if the selected provider cannot be verified.
Overlay requests always use the simple challenge. The antispam settings reload
when `server.yml` changes. Rate counters, strike counts and active bans stay
in memory. Tor and I2P submissions do not share a per-IP counter or strike
ban. Rejected submissions are logged with only the reason and client IP.

### Privacy and Consent

```yaml
privacy:
  data:
    sold: false
    stored_on_server: true
    sharing:
      - condition: analytics
        when: Tracking configured and user consents
        data: Anonymized page views, browser type, and country
      - condition: email
        when: SMTP configured for sending emails
        data: Email address and message content
      - condition: user_initiated
        when: User explicitly shares content
        data: Whatever the user chooses to share
  consent:
    message: "We use essential cookies..."
    message_if_sold: "We may share or sell data as described in our Privacy Policy."
    policy_text: "Privacy Policy"
    policy_url: /server/privacy
    policy_version: "1"
    buttons_decline: "Decline"
    buttons_accept: "I Agree"
    show_preferences: true
    preferences_text: "Manage Preferences"
  cookies:
    preferences_enabled: true
    analytics_enabled: true
  retention:
    period: ""
    export_available: true
    deletion_available: true
  third_party:
    services: []
```

Setting `data.sold: true` displays the CCPA controls on `/server/privacy`,
where the form posts to `/server/ccpa`, and swaps in the alternate consent
message.

### Analytics Tracking

Analytics is disabled when `tracking.type` is empty or `none`. Supported
providers are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`,
`umami`, `simple`, and `cloudflare`. `matomo`, `piwik`, `owa`, and `umami`
require a valid URL; `fathom` and `plausible` accept an optional valid URL for self-hosting.
The localized analytics description and configured provider appear on the privacy page.
Tracking scripts load only after analytics consent and never on Tor or I2P
requests. Provider hosts are added to CSP without relaxing its baseline.

```yaml
tracking:
  type: plausible
  id: example.com
  url: ""
```

`privacy.cookies.analytics_enabled` controls whether the analytics category is
offered; visitor consent controls whether tracking runs. The corresponding
`preferences_enabled` setting controls whether preference cookies are offered.
Cookie descriptions are translated locale-catalog strings and are not
configuration values.

### Compliance

```yaml
compliance:
  enabled: false
  gdpr: false
  ccpa: false
  hipaa: false
  soc2: false
  pci_dss: false
  iso27001: false
  fedramp: false
  lgpd: false
  pipeda: false
  appi: false
  pdpa: false
```

Enabling compliance forces backup encryption — an unencrypted backup is
refused while it is on.

### Scheduler

```yaml
scheduler:
  timezone: "America/New_York"
  catch_up_window: "1h"
  tasks:
    token_cleanup:
      schedule: "@every 15m"
      enabled: true
```

The scheduler is internal. External cron and systemd timers are never
used. Schedules accept cron expressions or `@every`/`@hourly` notation,
and the timezone is any IANA name. A task whose scheduled run was missed
while the process was down is executed on startup if the miss falls inside
`catch_up_window`.

All seventeen core built-in tasks required by AI.md are registered; Tor and
I2P health tasks are added when those networks are enabled:

| Task | Default schedule | Status |
|------|------------------|--------|
| `token_cleanup` | every 15 minutes | Active |
| `security_cleanup` | daily at 03:30 | Active — removes expired closed security reports |
| `keyserver_retry` | every 15 minutes | Active — retries pending PGP keyserver publications |
| `log_rotation` | daily at 00:00 UTC | Active; this task always uses UTC regardless of `scheduler.timezone` |
| `healthcheck_self` | every 5 minutes | Active |
| `health_probe` | every 30 seconds | Active — refreshes the cached health probes and registered dataset checks |
| `ip_block_cleanup` | every minute | Active — releases expired temporary IP blocks |
| `disk_check` | every 5 minutes | Active |
| `database_check` | every minute | Active — probes both database handles and triggers the database outage notification |
| `ssl_renewal` | daily at 03:00 | Active — checks the renewal window and sends alerts |
| `geoip_update` | weekly, Sunday at 03:00 | Active |
| `public_ip_refresh` | on startup and every 12 hours | Active — checks public IPv4 and IPv6 over their respective network families using `ifcfg.us`, `ifconfig.co`, `ifconfig.me`, `api.ipify.org`, `icanhazip.com`, and `checkip.amazonaws.com` in order; accepts only HTTP 200 bare addresses and falls through on failure. A local global-unicast IPv6 address is the fallback when external IPv6 lookup fails. |
| `backup_daily` | daily at 02:00 | Active |
| `backup_hourly` | hourly | Disabled by default |
| `update_check` | daily at 06:00 | Active |
| `blocklist_update` | daily at 04:00 | Active — refreshes the built-in and configured IP/domain feeds; retries failures after one hour |
| `cve_update` | daily at 05:00 | Active — downloads the NVD feed and optionally the Trivy OCI database |
| `tor_health` | every 10 minutes | Active when Tor is installed |
| `i2p_health` | every 10 minutes | Active when I2P is enabled |

The scheduler CLI reads task status and history without a scheduler API.
`--maintenance scheduler enable <id>` and `disable <id>` write the task's
`enabled` value back to the configuration file or drop-in that supplied it;
the running server applies schedule and enabled changes on configuration
reload. Required tasks cannot be disabled.
Each attempted run is stored in `scheduler_history` and emits a
`scheduler.task_run` audit event, including manual runs and interrupted runs.

If the process exits while a task is running, its stored state becomes
`interrupted`; the next start retries it immediately without counting a
failure or changing the previous error. Tasks that cannot do real work skip with a logged reason rather than
pretending to succeed. NVD data is stored under `{data_dir}/security/cve/`;
`data.cve.api_key` is kept in `secrets.yml`, and Trivy updates are opt-in via
`data.trivy.enabled`. See [CLI Reference](cli.md#scheduler) for management
commands.

Each NVD page request, including reading its response body, has a five-minute
timeout. The configured scheduler task deadline bounds the complete update.
Health reports `cve_nvd` and, when Trivy is enabled, `trivy_db`; a dataset with
no valid copy reports `error`, while a failed or stale update with a usable
last-known-good copy reports `degraded` without stopping the server.

### GeoIP

```yaml
geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow
  presets: {}
  content_restrictions: {}
```

GeoIP is always active. The ASN, Country, and City databases are stored under
`{data_dir}/security/geoip` and downloaded from the `latest` sapics/ip-location-db GitHub release
assets on first run in the background. The server validates each MMDB's type,
metadata, and a known public-address lookup before atomic replacement; it does
not use the upstream `.sha256` files. Failed updates keep the last good file
and mark the affected dataset degraded. If no valid file exists, GeoIP remains
unavailable and does not prevent server startup. The MMDB `build_epoch`
identifies each database build. Each database has its own
`{database}.last_updated` freshness marker; City IPv4 (`city_ipv4`) and City
IPv6 (`city_ipv6`) are checked and updated independently. The health endpoint
reports `geoip_city_ipv4` and `geoip_city_ipv6` separately. The built-in
`geoip_update` task refreshes them weekly.
`deny_countries` and `allow_countries` take ISO 3166-1 alpha-2 codes.
`unknown_behavior` and `tor_behavior` default to `allow`; `presets` contains
operator-authored reusable country lists and never applies them automatically.
`content_restrictions` maps country codes or `UNKNOWN`/`TOR` to immutable IDs
such as `link:123`; it filters matching public link data, including redirects,
analytics, and API/GraphQL reads. GeoIP also populates country and region in
click analytics. See
[Integrations](integrations.md#geoip).

### Metrics

```yaml
metrics:
  enabled: true
  root:
    enabled: true
  allow_unauthenticated: false
  prometheus:
    token: ""
  grafana:
    token: ""
  include_system: true
  include_runtime: true
```

Each metrics service is gated by its own `mtr_` bearer token. Missing
tokens are generated and written to `secrets.yml` on first run.
`allow_unauthenticated` is an escape
hatch for a firewalled deployment and should stay off otherwise. See
[Integrations](integrations.md#metrics).

### Backup

```yaml
backup:
  encryption:
    enabled: false
  retention:
    max_backups: 1
    keep_weekly: 0
    keep_monthly: 0
    keep_yearly: 0
    max_total_size: "10%"
restore:
  max_archive_size: "20GB"
  max_expanded_size: "50GB"
  max_files: 1000000
  max_path_length: 4096
```

`encryption.enabled` is set automatically when a password is configured —
do not toggle it by hand. The scheduled-backup password is stored encrypted
under `backup.encryption.password` in `secrets.yml`; the archive copy
does not contain it. Encrypted restores need
the archive password and a separate new scheduled-backup password. The CLI
prompts for both; `QURVYNEX_BACKUP_PASSWORD` and
`QURVYNEX_BACKUP_PASSWORD_NEW` support non-interactive use. An empty new
password stops restore before any live files change.

Retention categories are exclusive: January 1 backups are yearly, other
first-of-month backups are monthly, Sundays are weekly, and all others are
daily. The newest backups within each category fill that category's retention
limit; an older backup that exceeds its category limit is deleted rather than
reclassified into another category. A backup is skipped when disk usage exceeds
`maintenance.cleanup.disk_threshold` percent. See [CLI Reference](cli.md#backup-and-restore).

The daily and hourly incremental archives each occupy one rolling slot and
protect the full archive named by their own `base_backup` manifest entry. The
two incrementals may therefore protect different full archives. Both rolling
files and both bases count toward `max_total_size`; pruning removes the oldest
unprotected full archives first. If the protected restore sets alone exceed
the target, they remain intact and the server logs
`backup.cap_exceeded_protected_restore_set`.

The restore limits apply before extraction and while streaming archive content.
The compressed archive and combined expanded contents (including an
incremental's base) are bounded, along with the total entry count and maximum
entry-path length. Restore has no single-file-size or expansion-ratio guard;
those import-only limits do not apply to operator-supplied restore archives.
Backups always contain `server.yml`, `app_secrets.json`, and `server.db` only
when SQLite is the active database. A remote database is never copied; its
`app_secrets` rows are exported separately. Existing `secrets.yml` is included
with `server.token` and `backup.encryption.password` blanked. Existing
drop-ins, templates, themes, HTML, assets, and security PGP key files are
included as specified in the [CLI backup guide](cli.md#backup-and-restore).
Referenced database, cache, and remote syslog TLS files plus manual server
certificates outside `ssl/` are included automatically; the `--include-ssl`
flag includes the full `ssl/` directory. Restoring into an existing remote
database leaves its live rows and
key material in place; a SQLite archive seeds an empty remote database.

### Updates

```yaml
update:
  branch: "stable"
  auto_install: false
  defer_days: 0
  cli_min_version: ""
```

Valid branches are `stable`, `beta`, and `devel`. With `auto_install`
off — the default — the `update_check` task only notifies. `defer_days`
(0–365) makes the scheduled check ignore releases younger than that many
days; an explicit `qurvynex --update` bypasses the defer window.
The `devel` channel ignores `defer_days`; its nightly release is newer only
when its `published_at` is more than one hour after the running release's
publication time, or the binary's embedded build epoch when release metadata
is unavailable.
With automatic installation enabled, only a Unix server started as root
stages an update as its service user and exits with status 75 so a supported
supervisor restarts it. Root then fetches the release checksum again before
replacing the binary. User-mode servers and Windows services notify operators
with a manual update command instead. OpenRC and SysV installations apply a
staged update on the next start or explicit service restart.
`cli_min_version` is returned by
`/api/autodiscover` and is empty by default, so no minimum CLI
version is enforced.

Successful manual and scheduled release checks upsert the `id = 'server'`
row in `update_check_state` with the active channel, current and latest
versions, availability, and UTC check time. Failed checks preserve the last
successful row. `--status` reads this row locally and treats results older
than 48 hours or for another running version as unknown; it does not call the
release service.

Client binary publishing options live in `server.yml` or a `server.d/` drop-in:

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

The default directory is `{data_dir}/cli`. The files in it are operator
provisioned; the server verifies their SHA-256 values before advertising
them. Downloads are public unless `require_auth` is enabled.

### Security

```yaml
security:
  encryption_key: ""
  reports:
    retention_days: 365
  allowlist: []
  blocked_ips: []
  blocklists:
    enabled: true
    reject_message: ""
    extra_sources: []
```

Abuse detection is always on and has no configuration keys. It blocks an IP
for one hour after requests exceed ten times an endpoint-class limit or the
global burst threshold. Valid-token abuse is tracked separately and does not
block a shared IP.

`encryption_key` is generated on first run and is used to seal sensitive
records at rest. Closed security reports are removed after `retention_days`
by the daily `security_cleanup` task; open reports and researcher thanks
entries are retained. `allowlist` entries bypass blocking; `blocked_ips` are
permanent, config-file-only blocks. Entries with an invalid or dangerously
broad CIDR (an IPv4 prefix shorter than `/8`, or an IPv6 prefix shorter
than `/16`) are dropped with a warning. See [Security](security.md).

Allowlist and permanent block entries accept `cidr` and an optional
`description`; an omitted or empty description is stored as `(no description)`.

`blocklists` always includes the built-in `firehol_level1` IP feed. Add
operator feeds under `extra_sources`; each requires a unique lowercase
`id`, a `type` of `ip` or `domain`, an HTTPS `url`, an optional `format`
(`auto`, `plain`, `cidr`, or `hosts`; default `auto`), and an optional
`enabled` flag (default true). `hosts` is valid only for IP sources and reads
the first field as an address, ignoring hostnames. Files are stored under
`{data_dir}/security/blocklists/`, validated before atomic replacement, and
kept at their last good copy when an update fails, and the check reports
degraded while serving that copy. Feeds older than 72 hours are also degraded
in health output. IP feeds exclude private, trusted,
loopback, link-local, and CGNAT ranges. Domain feeds match submitted URL and
email servers plus the request Origin (or Referer when Origin is absent).
`reject_message` optionally replaces the translated forbidden message for a
blocklist match; a non-empty value is shown exactly as configured in every
language.

### Notifications

```yaml
notify:
  webui:
    position: "top-right"
    duration: 3
    warning_duration: 5
  email:
    enabled: false
    smtp_host: ""
    smtp_port: 587
    smtp_username: ""
    smtp_password: ""
    smtp_tls: "auto"
    from_name: ""
    from_email: ""
    reply_to: ""
    events_startup: false
    events_shutdown: false
    events_backup_complete: false
    events_backup_failed: true
    events_ssl_expiring: true
    events_ssl_renewed: false
    events_ssl_renewal_failed: true
    events_security_alert: true
    events_scheduler_error: true
    events_update_available: false
    events_update_installed: true
    events_update_failed: true
    events_update_staged: true
  disk_low:
    enabled: true
    threshold_percent: 85
    check_interval: 5m
    repeat: 24h
  database_error:
    enabled: true
    failures: 3
    check_interval: 1m
    repeat: 24h
```

`disk_low` checks the filesystems containing the data, log, and backup
directories every five minutes. It logs and emails when a volume first
crosses the threshold, repeats at most once per configured interval, and
logs recovery after usage falls five percentage points below the threshold.

`database_error` probes both read and write handles every minute. Three
consecutive failures produce a warning and an email when SMTP is available;
the alert repeats at most once per 24 hours while the outage continues.
Recovery is logged and resets the failure and repeat state. Probe errors are
redacted before logging or emailing.

There is no global email enabled setting. Runtime availability becomes true
only after the configured or detected SMTP endpoint passes its handshake;
autodetected values remain in memory and are not written to configuration.
A send can still fail after the check, and the caller receives that error.
If SMTP is unavailable, messages are not queued, persisted, retried, or
logged as "would have sent". See
[Integrations](integrations.md#email-and-smtp).

The Web UI renders form feedback in server-generated pages and uses toast
feedback for clipboard actions. Core forms submit without JavaScript;
JavaScript enhances validation and presentation.

### Web Headers and Content Security Policy

```yaml
web:
  hsts:
    enabled: true
    max_age_seconds: 63072000
    include_subdomains: true
    preload: true
  headers:
    coop: "unsafe-none"
    coep: "unsafe-none"
    corp: "cross-origin"
    origin_agent_cluster: true
    cross_domain_policies: "none"
    dns_prefetch_control: ""
    honor_sec_gpc: true
    honor_dnt: false
    sec_fetch_validation: true
    server_timing_in_debug_only: true
    clear_site_data:
      on_token_revocation: true
      on_consent_withdrawal: true
      execution_contexts: false
    nel:
      enabled: true
      max_age_seconds: 2592000
      include_subdomains: true
      sample_rate: 1.0
  csp:
    enabled: true
    mode: "enforce"
    reports_enabled: true
    reports_sample_rate: 1.0
  reports:
    rate_limit_per_minute: 60
    rate_limit_per_ip_burst: 10
```

Browser report intake applies both per-IP weighted limits at once: 60
reports per minute and 10 per 10 seconds. Every attempt counts toward both;
accepted reports receive `204` and rate-limited requests receive `429` with
`Retry-After`.

The CSP is assembled from a secure baseline. Each of the fourteen
directives has both an `_extra` key, which appends sources to the
baseline, and an `_override` key, which replaces the directive outright —
for example `script_src_extra` and `script_src_override`. Prefer `_extra`.

In development mode the CSP downgrades to report-only unless `mode` was
set explicitly.

The `Permissions-Policy` header is always emitted from the project's fixed
feature policy; it has no `server.yml` setting. `web.robots` controls the generated `robots.txt`.
`web.announcements.enabled` and `web.announcements.messages` control
server-rendered site banners. Messages with an active RFC 3339 `start` and
`end` window appear in configuration order; visitors can dismiss entries
marked `dismissible: true` without JavaScript. A whitespace-only
`branding.content.footer.body` removes the custom branding block;
the built-in application footer remains visible.

```yaml
web:
  announcements:
    enabled: true
    messages:
      - id: maintenance-2026-11
        type: warning
        title: Scheduled maintenance
        message: Service will be unavailable during the maintenance window.
        start: "2026-11-20T02:00:00Z"
        end: "2026-11-20T04:00:00Z"
        dismissible: true
```

Supported types are `info`, `warning`, `error`, and `success`. Dismissal is
stored in the `dismissed_announcements` browser cookie keyed by the message
ID; changing an ID shows the notice again.

### Well-Known and Discovery

```yaml
web:
  llms:
    include_endpoints: true
    include_schemas: false
    custom_sections: []
  security:
    report_url: "https://github.com/apimgr/qurvynex/security/advisories/new"
    expires: ""
    keyservers:
      - keys.openpgp.org
    policy: ""
```

Each `custom_sections` item has `title` and `content` fields. Titles are
1–80 characters, content is Markdown up to 4096 characters, and links may
use HTTPS or relative paths. HTML is escaped; invalid entries are skipped.

Public key publishing uses the keyserver-specific upload protocol. Failed
submissions retain per-server retry state in the data directory; the built-in
`keyserver_retry` task retries temporary failures every 15 minutes with
exponential backoff. Permanent client errors are kept for operator review
instead of being retried indefinitely.

The `/.well-known/` namespace serves only implemented entries. Unsupported
paths return `404`; entries have no enable/disable settings. The direct Web
Key Directory paths are served only when a security PGP key exists and its
security contact address matches the request host. See
[Security](security.md#the-well-known-namespace).

### Invalid-value fallback examples

A representative selection of the validation rules. An invalid value is
ignored at its source; the value below is used only when no lower layer
provides a valid value. For invalid collection entries, only the bad entry is
removed.

| Setting | Built-in default when no lower layer provides a value |
|---------|--------------------------------------------------------|
| `server.port` | TCP port on which the HTTP server listens. |
| `limit.*` | The documented default duration or size |
| `compression.level` outside 1–9 | `5` |
| `limit.*` request count outside 1–1,000,000 | The corresponding class default |
| `limit.*` window outside 1–86,400 seconds | The corresponding class default |
| `cache.type` not in the valid set | `memory` |
| `server.api_version` containing `/`, `?`, `#` | `v1` |
| `security.allowlist[*]` invalid or too broad | Entry removed |
| `security.reports.retention_days` at or below zero | `365` |
| `backup.retention.max_backups` below 1 | `1` |
| `maintenance.cleanup.disk_threshold` outside 1–100 | `90` |
| `update.branch` not `stable`/`beta`/`devel` | `stable` |
| `update.defer_days` outside 0–365 | `0` |
| `web.headers.coop` / `coep` / `corp` invalid | The documented default |
| `web.csp.mode` not `enforce`/`report-only` | `enforce` |
| Any sample rate outside 0.0–1.0 | `1.0` |
| `notify.email.smtp_port` outside 1–65535 | `587` |
| `notify.email.smtp_tls` invalid | `auto` |
| A malformed From or Reply-To address | Empty, and the header is omitted |

### Complete configuration key catalogue

The server configuration model exposes the following static YAML leaf keys. Dynamic map entries (including scheduler task IDs, locale codes, and custom metadata names) are described by their containing map setting. `Subsystem` means the owning Tor or I2P process restarts after reload; `Yes` means a server restart is required.

#### Cli Binary Download

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `cli.binary_download.dir` | string | empty | No | Directory in which the server stores downloadable CLI release files. |
| `cli.binary_download.require_auth` | boolean | false | No | Requires operator authorization before a CLI binary download is served. |

#### Data Cve

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `data.cve.api_key` | string | empty | No | API credential used for vulnerability database requests. |
| `data.cve.filter_by_cpe` | boolean | false | No | Restricts vulnerability results to the configured product CPE. |
| `data.cve.source` | string | `https://services.nvd.nist.gov/rest/json/cves/2.0` | No | CVE service endpoint queried by vulnerability maintenance tasks. |

#### Data Trivy

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `data.trivy.enabled` | boolean | false | No | Enables fetching and use of the Trivy vulnerability database. |
| `data.trivy.source` | string | `ghcr.io/aquasecurity/trivy-db:2` | No | OCI source from which the Trivy vulnerability database is fetched. |

#### Output Color

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `output.color` | string | `auto` | No | Selects automatic output, or accepts any truthy/falsy value to force ANSI color on/off for the process. |

#### Output Emoji

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `output.emoji` | boolean or truthy/falsy string, optional | unset (automatic) | No | Sets the process emoji preference; unset enables emoji on a capable TTY when `NO_COLOR` is empty and `TERM` is not dumb. |

#### Server Address

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.address` | string | `[::]` | Yes | Network interface address on which the HTTP server listens. |

#### Server Api Version

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.api_version` | string | `v1` | No | APIVersion is the version segment of /api/{api_version}/ routes |

#### Server Backup

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `backup.encryption.enabled` | boolean | false | No | Enables encryption for backup archives when a password is configured. |
| `backup.encryption.password` | string | empty | No | Password used to encrypt newly created backup archives; it is stored in secrets.yml. |
| `backup.retention.keep_monthly` | integer | 0 | No | Number of monthly full backups to preserve in addition to daily retention. |
| `backup.retention.keep_weekly` | integer | 0 | No | Number of weekly full backups to preserve in addition to daily retention. |
| `backup.retention.keep_yearly` | integer | 0 | No | Number of yearly full backups to preserve in addition to daily retention. |
| `backup.retention.max_backups` | integer | 1 | No | Maximum number of daily full backups retained; this value cannot be disabled. |
| `backup.retention.max_total_size` | string | `10%` | No | MaxTotalSize is a percent of the backup volume ("10%") or an absolute size ("50G"); any falsey value disables the cap. |

#### Server Baseurl

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.baseurl` | string | `/` | No | URL path prefix used when generating links for the application. |

#### Server Branding

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `branding.content.about.format` | string | empty | No | Content format used to render the operator-provided About page body. |
| `branding.content.footer.format` | string | empty | No | Content format used to render the shared page footer. |
| `branding.content.header.format` | string | empty | No | Content format used to render the shared page header. |
| `branding.content.privacy.format` | string | empty | No | Content format used to render the operator-provided privacy page body. |
| `branding.content.terms.format` | string | empty | No | Content format used to render the operator-provided terms page body. |
| `branding.description` | string | empty | No | Short site description used in page metadata and branding. |
| `branding.favicon` | string | embedded default | No | Favicon asset path or embedded default used by rendered pages. |
| `branding.logo` | string | embedded default | No | Logo asset path or embedded default used by rendered pages. |
| `branding.tagline` | string | empty | No | Short tagline displayed with the site title. |
| `branding.title` | string | `Qurvynex` (`app_name`) | No | Application display name used in branding, page titles, About, and email; an explicit value overrides it. |

#### Server Cache

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `cache.db` | integer | 0 | No | Redis database number used by the cache client. |
| `cache.host` | string | `localhost` | No | Hostname or IP address of the Redis or Valkey cache server. |
| `cache.min_idle` | integer | 2 | No | Minimum number of idle cache connections kept in the pool. |
| `cache.password` | string | empty | No | Password used to authenticate to the Redis or Valkey cache. |
| `cache.pool_size` | integer | 10 | No | Maximum number of open cache connections. |
| `cache.port` | integer | 6379 | No | TCP port of the Redis or Valkey cache server. |
| `cache.prefix` | string | `qurvynex:` | No | Prefix applied to keys stored in the cache. |
| `cache.timeout` | string | `5s` | No | Timeout applied to cache operations. |
| `cache.tls` | boolean | false | No | Enables TLS for the cache connection. |
| `cache.tls_ca` | string | empty | No | CA certificate file used to verify the cache server certificate. |
| `cache.tls_cert` | string | empty | No | Client certificate presented to the cache server. |
| `cache.tls_key` | string | empty | No | Private key matching the cache client certificate. |
| `cache.tls_skip_verify` | boolean | true when TLS is enabled; otherwise false | No | Accepts any cache certificate when true. Setting `cache.tls_ca` without an explicit TLS mode verifies the server certificate instead. |
| `cache.ttl` | string | `1h` | No | Default expiration time for cached entries. |
| `cache.type` | string | `memory` | No | Cache backend selected for the application. |
| `cache.url` | string | empty | No | Connection URL for the selected cache backend. |
| `cache.username` | string | empty | No | Username used to authenticate to the cache backend. |

#### Server Compliance

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `compliance.appi` | boolean | false | No | Declares applicability of Japan’s APPI privacy requirements. |
| `compliance.ccpa` | boolean | false | No | Declares applicability of California CCPA/CPRA privacy requirements. |
| `compliance.fedramp` | boolean | false | No | Declares applicability of FedRAMP controls. |
| `compliance.gdpr` | boolean | false | No | Declares applicability of GDPR privacy requirements. |
| `compliance.hipaa` | boolean | false | No | Declares applicability of HIPAA privacy requirements. |
| `compliance.iso27001` | boolean | false | No | Declares applicability of ISO 27001 controls. |
| `compliance.lgpd` | boolean | false | No | Declares applicability of Brazil’s LGPD privacy requirements. |
| `compliance.pci_dss` | boolean | false | No | Declares applicability of PCI DSS controls. |
| `compliance.pdpa` | boolean | false | No | Declares applicability of PDPA privacy requirements. |
| `compliance.pipeda` | boolean | false | No | Declares applicability of Canada’s PIPEDA privacy requirements. |
| `compliance.soc2` | boolean | false | No | Declares applicability of SOC 2 controls. |

#### Server Compression

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `compression.enabled` | boolean | true | No | Enables response compression for supported content types. |
| `compression.level` | integer | 5 | No | Compression level used when compressing responses. |
| `compression.types` | list of string | [] | No | Content types eligible for response compression. |

#### Server Contact

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `contact.abuse.email` | string | empty | No | Email contact published for abuse reports. |
| `contact.abuse.webhooks_telegram` | string | empty | No | Telegram webhook URL for abuse reports. |
| `contact.abuse.webhooks_discord` | string | empty | No | Discord webhook URL for abuse reports. |
| `contact.abuse.webhooks_slack` | string | empty | No | Slack webhook URL for abuse reports. |
| `contact.abuse.webhooks_generic` | string | empty | No | Generic webhook URL for abuse reports. |
| `contact.admin.email` | string | empty | No | Administrator contact email published by the service. |
| `contact.admin.webhooks_telegram` | string | empty | No | Telegram webhook URL for administrator events. |
| `contact.admin.webhooks_discord` | string | empty | No | Discord webhook URL for administrator events. |
| `contact.admin.webhooks_slack` | string | empty | No | Slack webhook URL for administrator events. |
| `contact.admin.webhooks_generic` | string | empty | No | Generic webhook URL for administrator events. |

#### Server Pages

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `page.contact.antispam.ban_hours` | integer | 24 | No | Duration in hours that a source is banned after exceeding contact-form abuse thresholds. |
| `page.contact.antispam.blocked_email_domains` | list of string | [] | No | Email domains rejected by the public contact form. |
| `page.contact.antispam.blocked_words` | list of string | [] | No | Words that cause public contact submissions to be rejected. |
| `page.contact.antispam.duplicate_window_hours` | integer | 24 | No | Time window in which repeated duplicate contact submissions are rejected. |
| `page.contact.antispam.global` | integer | 60 | No | Maximum contact submissions accepted globally during the configured window. |
| `page.contact.antispam.honeypot` | boolean | true | No | Enables the hidden honeypot field used to reject automated contact submissions. |
| `page.contact.antispam.max_age_seconds` | integer | 43200 | No | Maximum age of a contact form before its submission is rejected. |
| `page.contact.antispam.max_links` | integer | 10 | No | Maximum number of links allowed in a contact message. |
| `page.contact.antispam.min_fill_seconds` | integer | 3 | No | Minimum time a contact form must be open before submission is accepted. |
| `page.contact.antispam.per_email` | integer | 3 | No | Maximum contact submissions accepted per email address during the window. |
| `page.contact.antispam.per_ip` | integer | 5 | No | Maximum contact submissions accepted per IP address during the window. |
| `page.contact.antispam.reject_markup` | boolean | true | No | Rejects contact messages containing markup. |
| `page.contact.antispam.review_max_seconds` | integer | 900 | No | Maximum plausible completion time used by contact-form timing checks. |
| `page.contact.antispam.review_min_seconds` | integer | 2 | No | Minimum plausible completion time used by contact-form timing checks. |
| `page.contact.antispam.strikes` | integer | 3 | No | Number of abuse strikes allowed before the contact source is banned. |
| `page.contact.antispam.window` | string | `1h` | No | Rolling interval used to count contact-form submissions. |

#### Server Contact

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `contact.dpo.address` | string | empty | No | Postal contact address for the data protection officer. |
| `contact.dpo.email` | string | empty | No | Email contact published for the data protection officer. |
| `contact.dpo.name` | string | empty | No | Name published for the data protection officer. |
| `contact.general.email` | string | empty | No | General contact email published by the service. |
| `contact.general.webhooks_telegram` | string | empty | No | Telegram webhook URL for general contact events. |
| `contact.general.webhooks_discord` | string | empty | No | Discord webhook URL for general contact events. |
| `contact.general.webhooks_slack` | string | empty | No | Slack webhook URL for general contact events. |
| `contact.general.webhooks_generic` | string | empty | No | Generic webhook URL for general contact events. |
| `contact.security.email` | string | empty | No | Email address used for security disclosure contact. |
| `contact.security.webhooks_telegram` | string | empty | No | Telegram webhook URL for security events. |
| `contact.security.webhooks_discord` | string | empty | No | Discord webhook URL for security events. |
| `contact.security.webhooks_slack` | string | empty | No | Slack webhook URL for security events. |
| `contact.security.webhooks_generic` | string | empty | No | Generic webhook URL for security events. |

#### Web Cors

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.cors` | string | `"*"` | No | `*` allows all origins without credentials and ignores other sources; list policies are additive across explicit origins, `fqdn`/`remote`, `DOMAIN` hosts, and learned proxy origins; empty disables CORS. Credentials are allowed only for matching list origins. Preflight responses are cached for 86400 seconds. |

#### Web Csrf

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.csrf.enabled` | boolean | true | No | Enables CSRF token validation for state-changing frontend requests. |
| `web.csrf.exempt_paths` | list of string | [] | No | Frontend paths excluded from CSRF validation; `/api/**` is never checked. |
| `web.csrf.secure` | string | `auto` | No | Secure is "auto" (Secure when the request is HTTPS), "true", or "false". |

#### Server Daemonize

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.daemonize` | boolean | false | Yes | Runs the server as a background daemon where supported. |

#### Server Database

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `db.cache.max_age` | string | `1h` | No | Maximum age of a table snapshot before reads use the reachable remote database. |
| `db.cache.path` | string | `{data_dir}/db/cache.db` | Yes | Filesystem path for the local SQLite mirror of a remote primary database. |
| `db.cache.sync_interval` | string | `30s` | No | Time between background reconciliations of the local mirror with the remote primary. |
| `db.driver` | string | `sqlite` | Yes | `sqlite`, `libsql`, `postgres`, `mysql`/`mariadb`, or `mssql`. |
| `db.host`, `db.port`, `db.name`, `db.username` | string | Driver-specific | Yes | Separate remote database connection fields; ignored when `db.url` is set. |
| `db.password` | string | empty | Yes | Remote database password, stored in `secrets.yml`. |
| `db.sslmode` | string | empty | Yes | Remote database TLS mode: `disable`, `prefer`, `require`, `verify-ca`, or `verify-full`. |
| `db.ssl_ca` | string | empty | Yes | CA certificate path inside `{config_dir}/ssl/`; enables `verify-full` when `sslmode` is empty. |
| `db.ssl_cert`, `db.ssl_key` | string | empty | Yes | Paired client certificate and private key paths inside `{config_dir}/ssl/`; enable TLS `require` when `sslmode` is empty. |
| `db.token` | string | empty | Yes | Authentication token used to connect to a remote libSQL database. |
| `db.url` | string | `{data_dir}/db/server.db` (local SQLite) | Yes | Primary database URL or SQLite path. SQLite `file:` URLs resolve to a file path; query options are rejected. |

#### Server Geoip

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `geoip.allow_countries` | list of string | [] | No | Country codes explicitly permitted by GeoIP access policy. |
| `geoip.content_restrictions` | map | {} | No | Per-country content restrictions applied to requests. |
| `geoip.deny_countries` | list of string | [] | No | Country codes denied by GeoIP access policy. |
| `geoip.presets` | map | {} | No | Named reusable GeoIP policy presets. |
| `geoip.tor_behavior` | string | `allow` | No | GeoIP policy applied when the request uses Tor. |
| `geoip.unknown_behavior` | string | `allow` | No | GeoIP policy applied when a request country cannot be determined. |

#### Server Healthz

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `healthz.root.enabled` | boolean | false | No | Enables the root `/healthz` alias for `/server/healthz`. |

#### Server I18N

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `i18n.available_languages` | list of string | configured | No | AvailableLanguages is the subset of embedded locales the language selector offers |
| `i18n.default_language` | string | `en` | No | DefaultLanguage is used when a request expresses no preference, and is also the config-file source of the CLI's own output language. |

#### Server I2P

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `i2p.binary` | string | `` | Subsystem | Binary is an explicit path to `i2pd` |
| `i2p.bootstrap_timeout` | integer | 300 | Subsystem | BootstrapTimeout is how long to wait for the eepsite destination to become ready, in seconds (30-600). |
| `i2p.enabled` | boolean | Computed: false on local machines and VMs; true in application containers | Subsystem | Enables the eepsite; `I2P_ENABLED` seeds this setting on first run only. |
| `i2p.expose` | boolean | false | Subsystem | Publishes the I2P service address when the I2P router is available. |
| `i2p.inbound_length` | integer | 3 | Subsystem | InboundLength is the inbound tunnel hop count (0-7). |
| `i2p.inbound_quantity` | integer | 5 | Subsystem | InboundQuantity is the number of parallel inbound tunnels (1-16). |
| `i2p.outbound_length` | integer | 3 | Subsystem | OutboundLength is the outbound tunnel hop count (0-7). |
| `i2p.outbound_quantity` | integer | 5 | Subsystem | OutboundQuantity is the number of parallel outbound tunnels (1-16). |
| `i2p.sam_address` | string | `127.0.0.1:7656` | Subsystem | SAMAddress is the SAMv3 bridge endpoint used by the external-router provider (Model B). |
| `i2p.signature_type` | integer | 7 | Subsystem | SignatureType is the destination key signature type (7 = EdDSA-SHA512-Ed25519). |
| `i2p.virtual_port` | integer | 80 | Subsystem | VirtualPort is the port the .b32.i2p address is published on. |

#### Server Limits

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `limit.idle_timeout` | string | `120s` | No | Maximum time an idle keep-alive connection remains open. |
| `limit.max_active_requests` | integer | CPU-scaled | No | Maximum concurrent active HTTP requests (1–65,536); when omitted, `max(32, min(4096, logical CPUs × 64))`. |
| `limit.max_body_size` | string | `10MB` | No | Maximum accepted HTTP request body size. |
| `limit.read_timeout` | string | `30s` | No | Maximum duration for reading an HTTP request. |
| `limit.write_timeout` | string | `30s` | No | Maximum duration for writing an HTTP response. |

#### Server Logs

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `log.access.compress` | boolean | false | No | Compresses rotated access log stream files. |
| `log.access.custom` | string | empty | No | Custom rotation configuration for the access log stream. |
| `log.access.enabled` | boolean | false | No | Enables writing the access log stream. |
| `log.access.file` | string | empty | No | File path used for the access log stream. |
| `log.access.type` | string | `apache` | No | Output format used for the access log stream. |
| `log.access.group` | string | empty | No | Group ownership applied to the access log stream file. |
| `log.access.keep` | string | empty | No | Rotation retention policy for the access log stream. |
| `log.access.rotate` | string | `monthly` | No | Rotation schedule and size policy for the access log stream. |
| `log.audit.compress` | boolean | false | No | Compresses rotated audit log stream files. |
| `log.audit.custom` | string | empty | No | Custom rotation configuration for the audit log stream. |
| `log.audit.enabled` | boolean | configured | No | Enables writing the audit log stream. |
| `log.audit.file` | string | empty | No | File path used for the audit log stream. |
| `log.audit.type` | string | `json` | No | Output format used for the audit log stream. |
| `log.audit.group` | string | empty | No | Group ownership applied to the audit log stream file. |
| `log.audit.keep` | string | empty | No | Rotation retention policy for the audit log stream. |
| `log.audit.rotate` | string | `daily` | No | Rotation schedule and size policy for the audit log stream. |
| `log.debug.compress` | boolean | false | No | Compresses rotated debug log stream files. |
| `log.debug.custom` | string | empty | No | Custom rotation configuration for the debug log stream. |
| `log.debug.enabled` | boolean | configured | No | Enables writing the debug log stream. |
| `log.debug.file` | string | empty | No | File path used for the debug log stream. |
| `log.debug.type` | string | `text` | No | Output format used for the debug log stream. |
| `log.debug.group` | string | empty | No | Group ownership applied to the debug log stream file. |
| `log.debug.keep` | string | empty | No | Rotation retention policy for the debug log stream. |
| `log.debug.rotate` | string | empty | No | Rotation schedule and size policy for the debug log stream. |
| `log.defaults.custom` | string | empty | No | Custom rotation settings inherited by log streams without an override. |
| `log.defaults.keep` | string | `none` | No | Default retention policy inherited by log streams without an override. |
| `log.defaults.rotate` | string | `weekly,50MB` | No | Default rotation schedule and size policy inherited by log streams without an override. |
| `log.error.compress` | boolean | false | No | Compresses rotated error log stream files. |
| `log.error.custom` | string | empty | No | Custom rotation configuration for the error log stream. |
| `log.error.enabled` | boolean | false | No | Enables writing the error log stream. |
| `log.error.file` | string | empty | No | File path used for the error log stream. |
| `log.error.type` | string | `text` | No | Output format used for the error log stream. |
| `log.error.group` | string | empty | No | Group ownership applied to the error log stream file. |
| `log.error.keep` | string | empty | No | Rotation retention policy for the error log stream. |
| `log.error.rotate` | string | empty | No | Rotation schedule and size policy for the error log stream. |
| `log.level` | string | `` | No | Minimum severity written by the application logger. |
| `metrics.loki.token.push` | string | empty | No | Bearer credential sent to the configured Loki push endpoint. |
| `metrics.loki.password` | string | empty | No | Password used by the configured Loki authentication method. |
| `metrics.loki.username` | string | empty | No | Username used by the configured Loki authentication method. |
| `metrics.loki.enabled` | boolean | false | No | Enables forwarding logs to the configured Loki endpoint. |
| `metrics.loki.debug` | boolean | false | No | Includes debug-level entries in Loki forwarding. |
| `metrics.loki.environment` | string | empty | No | Environment label attached to forwarded Loki entries. |
| `metrics.loki.url` | string | empty | No | Loki push API URL receiving forwarded log batches. |
| `metrics.loki.tenant` | string | empty | No | Tenant identifier sent with Loki log batches. |
| `log.syslog.address` | string | empty | No | Network address of the remote syslog receiver. |
| `log.syslog.app_name` | string | configured | No | Application name included in remote syslog records. |
| `log.syslog.enabled` | boolean | false | No | Enables forwarding logs to the configured syslog receiver. |
| `log.syslog.facility` | string | `user` | No | Syslog facility assigned to forwarded records. |
| `log.syslog.forward_debug` | boolean | false | No | Includes debug-level entries in remote syslog forwarding. |
| `log.syslog.tls.ca_file` | string | empty | No | CA certificate file used to verify a TLS syslog receiver. |
| `log.syslog.tls.client_cert_file` | string | empty | No | Client certificate presented to a TLS syslog receiver. |
| `log.syslog.tls.client_key_file` | string | empty | No | Private key matching the TLS syslog client certificate. |
| `log.syslog.tls.verify_peer` | boolean | configured | No | Verifies the TLS certificate presented by the syslog receiver. |
| `log.syslog.transport` | string | `udp` | No | Network transport used to send records to the syslog receiver. |
| `log.security.compress` | boolean | false | No | Compresses rotated security log stream files. |
| `log.security.custom` | string | empty | No | Custom rotation configuration for the security log stream. |
| `log.security.file` | string | empty | No | File path used for the security log stream. |
| `log.security.type` | string | `fail2ban` | No | Output format used for the security log stream. |
| `log.security.group` | string | empty | No | Group ownership applied to the security log stream file. |
| `log.security.keep` | string | empty | No | Rotation retention policy for the security log stream. |
| `log.security.rotate` | string | empty | No | Rotation schedule and size policy for the security log stream. |
| `log.server.compress` | boolean | false | No | Compresses rotated server log stream files. |
| `log.server.custom` | string | empty | No | Custom rotation configuration for the server log stream. |
| `log.server.enabled` | boolean | false | No | Enables writing the server log stream. |
| `log.server.file` | string | empty | No | File path used for the server log stream. |
| `log.server.type` | string | `text` | No | Output format used for the server log stream. |
| `log.server.group` | string | empty | No | Group ownership applied to the server log stream file. |
| `log.server.keep` | string | empty | No | Rotation retention policy for the server log stream. |
| `log.server.rotate` | string | empty | No | Rotation schedule and size policy for the server log stream. |

#### Server Maintenance

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `maintenance.cleanup.disk_threshold` | integer | 90 | No | Disk usage percentage that triggers maintenance cleanup. |
| `maintenance.cleanup.log_retention_days` | integer | 7 | No | Age after which rotated log files are removed. |
| `maintenance.notify.on_enter` | boolean | true | No | Sends an alert when the server enters maintenance mode. |
| `maintenance.notify.on_exit` | boolean | true | No | Sends an alert when the server recovers from maintenance mode. |
| `maintenance.self_healing.max_attempts` | integer | 0 | No | Maximum reconnect attempts before maintenance recovery stops; zero means unlimited. |
| `maintenance.self_healing.retry_interval` | string | `30s` | No | Delay between automatic reconnect attempts in maintenance mode. |

#### Server Metrics

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `metrics.allow_unauthenticated` | boolean | false | No | Allows metrics requests without an authorization token on a fully firewalled internal network. |
| `metrics.grafana.token` | string | generated at first start | No | Bearer token accepted for Grafana metrics requests. |
| `metrics.loki.token.pull` | string | generated at first start | No | Bearer token accepted for Loki metrics requests. |
| `metrics.prometheus.token` | string | generated at first start | No | Bearer token accepted for Prometheus metrics requests. |
| `metrics.duration_buckets` | list of number | [] | No | Histogram boundaries for request-duration metrics. |
| `metrics.enabled` | boolean | true | No | Enables metrics collection and the metrics handler. |
| `metrics.include_runtime` | boolean | true | No | IncludeRuntime toggles the go_* Go-runtime metrics. |
| `metrics.include_system` | boolean | true | No | IncludeSystem toggles the gopsutil-backed system_* metrics (CPU, memory, disk). |
| `metrics.root.enabled` | boolean | true | No | Exposes the metrics handler at the root metrics route. |
| `metrics.size_buckets` | list of number | [] | No | Histogram boundaries for response-size metrics. |

#### Server Mode

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.mode` | string | `production` | No | Mode is the persisted operational mode, overridden by MODE and --mode. |

#### Server Notifications

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `notify.database_error.check_interval` | string | `1m` | No | Interval between database availability checks that can trigger an alert. |
| `notify.database_error.enabled` | boolean | true | No | Enables database outage notifications. |
| `notify.database_error.failures` | integer | 3 | No | Consecutive failed checks required before the database outage alert triggers. |
| `notify.database_error.repeat` | string | `24h` | No | Minimum interval before repeating an unresolved database outage notification. |
| `notify.disk_low.check_interval` | string | `5m` | No | Interval between checks of available disk space. |
| `notify.disk_low.enabled` | boolean | true | No | Enables low-disk-space notifications. |
| `notify.disk_low.repeat` | string | `24h` | No | Minimum interval before repeating an unresolved low-disk notification. |
| `notify.disk_low.threshold_percent` | number | 85 | No | Available-space threshold below which a low-disk notification triggers. |
| `notify.email.events_backup_complete` | boolean | false | No | Sends notification email when the backup complete event occurs. |
| `notify.email.events_backup_failed` | boolean | true | No | Sends notification email when the backup failed event occurs. |
| `notify.email.events_scheduler_error` | boolean | true | No | Sends notification email when the scheduler error event occurs. |
| `notify.email.events_security_alert` | boolean | true | No | Sends notification email when the security alert event occurs. |
| `notify.email.events_shutdown` | boolean | false | No | Sends notification email when the shutdown event occurs. |
| `notify.email.events_ssl_expiring` | boolean | true | No | Sends notification email when the ssl expiring event occurs. |
| `notify.email.events_ssl_renewal_failed` | boolean | true | No | Sends notification email when the ssl renewal failed event occurs. |
| `notify.email.events_ssl_renewed` | boolean | false | No | Sends notification email when the ssl renewed event occurs. |
| `notify.email.events_startup` | boolean | false | No | Sends notification email when the startup event occurs. |
| `notify.email.events_update_available` | boolean | false | No | Sends notification email when the update available event occurs. |
| `notify.email.events_update_failed` | boolean | true | No | Sends notification email when the update failed event occurs. |
| `notify.email.events_update_installed` | boolean | true | No | Sends notification email when the update installed event occurs. |
| `notify.email.events_update_staged` | boolean | true | No | Sends notification email when the update staged event occurs. |
| `notify.email.from_email` | string | empty | No | Address used in the From header of notification emails. |
| `notify.email.from_name` | string | empty | No | Display name used in the From header of notification emails. |
| `notify.email.reply_to` | string | empty | No | ReplyTo backs the `{notification_reply_to}` template variable and the Reply-To header, per AI.md PART 17 "Default Sender" |
| `notify.email.smtp_host` | string | `` | No | SMTP server hostname used to send notification email. |
| `notify.email.smtp_password` | string | empty | No | SMTP authentication password, stored as a secret. |
| `notify.email.smtp_port` | integer | 587 | No | TCP port used to connect to the SMTP server. |
| `notify.email.smtp_tls` | string | configured | No | TLS is one of auto, starttls, tls, none. |
| `notify.email.smtp_username` | string | empty | No | SMTP authentication username. |
| `notify.webui.duration` | integer | 3 | No | Duration is the auto-dismiss time in seconds (0 = manual dismiss). |
| `notify.webui.position` | string | `top-right` | No | Position is one of top-right, top-left, bottom-right, bottom-left. |
| `notify.webui.warning_duration` | integer | 5 | No | Auto-dismiss duration in seconds for warning notifications. |

#### Server Pages

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `page.contact.captcha` | string | `simple` | No | Captcha provider used to protect the public contact form. |
| `page.contact.captcha_secret_key` | string | `` | No | Secret credential used by the configured contact-form captcha provider. |
| `page.contact.captcha_site_key` | string | `` | No | Public site key rendered by the configured contact-form captcha provider. |
| `page.contact.enabled` | boolean | true | No | Enables the public contact page and its submission handler. |
| `page.contact.success_message` | string | `Thank you for your message. We'll respond soon.` | No | Confirmation text shown after a contact submission succeeds. |
| `page.help.mcp` | string | embedded Qurvynex-specific Markdown | No | Project-specific MCP tool guidance appended to the base connection instructions. |

#### Server Pidfile

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.pid` | boolean | true | Yes | Creates a process ID file for the running server. |

#### Server Port

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.port` | string | Random `64xxx` on local machines; `80` in containers | Yes | TCP port on which the HTTP server listens. |

#### Server Privacy

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `privacy.consent.buttons_accept` | string | `I Agree` | No | Text displayed on the consent banner accept button; an empty value uses the visitor's translated label. |
| `privacy.consent.buttons_decline` | string | `Decline` | No | Text displayed on the consent banner decline button; an empty value uses the visitor's translated label. |
| `privacy.consent.message` | string | `In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.` | No | Consent banner text shown when data is not sold or shared; an empty value uses the visitor's translated message. |
| `privacy.consent.message_if_sold` | string | `In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.` | No | Consent banner text shown when data may be sold or shared; an empty value uses the visitor's translated message. |
| `privacy.consent.policy_text` | string | `Privacy Policy` | No | Link text for the privacy policy on the consent banner; an empty value uses the visitor's translated label. |
| `privacy.consent.policy_url` | string | `/server/privacy` | No | Destination URL for the consent banner privacy policy link. |
| `privacy.consent.policy_version` | string | `1` | No | Policy version recorded with a visitor consent decision. |
| `privacy.consent.preferences_text` | string | `Manage Preferences` | No | Text shown for the consent preferences control. |
| `privacy.consent.show_preferences` | boolean | true | No | Shows a control for changing consent preferences. |
| `privacy.consent.show_until_acknowledged` | boolean | true | No | Keeps the consent banner visible until the visitor responds. |
| `privacy.cookies.analytics_enabled` | boolean | true | No | Makes the analytics cookie category available for visitor consent. |
| `privacy.cookies.preferences_enabled` | boolean | true | No | Makes the preferences cookie category available for visitor consent. |
| `privacy.data.sharing` | list of PrivacyDataShare | [] | No | Describes categories and recipients of data sharing shown in privacy disclosures. |
| `privacy.data.sold` | boolean | false | No | Declares whether visitor data may be sold or shared for value. |
| `privacy.data.stored_on_server` | boolean | true | No | Declares whether application data is stored on this server. |
| `privacy.retention.deletion_available` | boolean | true | No | Declares whether users can request deletion of their stored data. |
| `privacy.retention.export_available` | boolean | true | No | Declares whether users can request an export of their stored data. |
| `privacy.retention.period` | string or language map | empty | No | Operator-defined retention text. An empty value uses the visitor's translated built-in retention statement. |
| `privacy.third_party.services` | list of PrivacyThirdPartyService | [] | No | Lists third-party services and their disclosed data processing purposes. |

#### Server Rate Limit

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `limit.auth_failures.requests` | integer | 5 | No | Maximum number of failed authentication attempts allowed before rate limiting applies. |
| `limit.auth_failures.window` | integer | 900 | No | Window duration in seconds of failed authentication attempts allowed before rate limiting applies. |
| `limit.global_burst` | integer | 240 | No | Maximum additional requests admitted by the global rate limiter as a short burst. |
| `limit.health.requests` | integer | 120 | No | Maximum number of health endpoint requests allowed before rate limiting applies. |
| `limit.health.window` | integer | 60 | No | Window duration in seconds of health endpoint requests allowed before rate limiting applies. |
| `limit.read.requests` | integer | 120 | No | Maximum number of read requests allowed before rate limiting applies. |
| `limit.read.window` | integer | 60 | No | Window duration in seconds of read requests allowed before rate limiting applies. |
| `limit.strict.requests` | integer | 10 | No | Maximum number of sensitive requests allowed before rate limiting applies. |
| `limit.strict.window` | integer | 900 | No | Window duration in seconds of sensitive requests allowed before rate limiting applies. |
| `limit.write.requests` | integer | 10 | No | Maximum number of write requests allowed before rate limiting applies. |
| `limit.write.window` | integer | 60 | No | Window duration in seconds of write requests allowed before rate limiting applies. |

#### Server Restore

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `restore.max_archive_size` | string | `20GB` | No | Maximum size of one operator-supplied restore archive. |
| `restore.max_expanded_size` | string | `50GB` | No | Maximum total expanded base and incremental archive size. |
| `restore.max_files` | integer | 1000000 | No | Maximum entries in the restore expansion. |
| `restore.max_path_length` | integer | 4096 | No | Maximum archive entry path length in bytes. |

#### Server Scheduler

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `scheduler.catch_up_window` | string | `1h` | No | Maximum lateness for a scheduled task to run after its planned time. |
| `scheduler.tasks` | map | {} | No | Per-task scheduler configuration keyed by task identifier. |
| `scheduler.timezone` | string | `America/New_York` | No | Time zone used to evaluate scheduled task times. |

#### Server Security

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `security.allowlist` | list of AllowlistEntry | [] | No | Allowlist entries bypass blocklists, rate limiting, GeoIP country blocking, and auto-blocking — never CSRF, path security, or TLS. |
| `security.blocked_ips` | list of BlockedIPEntry | [] | No | BlockedIPs are permanent, config-file-only blocks |
| `security.blocklists.enabled` | boolean | true | No | Enables configured and built-in IP blocklist checks. |
| `security.blocklists.extra_sources` | list of BlocklistSource | [] | No | Additional blocklist sources fetched and checked by the server. |
| `security.encryption_key` | string | generated at first start | No | EncryptionKey is the canonical at-rest AES-256-GCM key, base64 (standard encoding) of 32 random bytes |
| `security.encryption_key_version` | integer | 0 | No | Version number associated with the active at-rest encryption key. |
| `security.reports.retention_days` | integer | 365 | No | Number of days security reports are retained before scheduled cleanup. |

#### Server Seo

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `seo.author` | string | empty | No | Author value used in page metadata. |
| `seo.canonical` | string | empty | No | Canonical base URL advertised in page metadata. |
| `seo.feed.max_items` | integer | 50 | No | Maximum number of entries included in generated feeds. |
| `seo.feed.title` | string | empty | No | Title advertised by generated feeds. |
| `seo.keywords` | list of string | [] | No | Keywords included in page metadata. |
| `seo.meta_tags` | map | {} | No | Additional named metadata entries rendered in page heads. |
| `seo.noindex` | boolean | false | No | Adds directives asking search engines not to index the site. |
| `seo.og_image` | string | embedded default | No | Default image used in Open Graph page metadata. |
| `seo.opengraph.enabled` | boolean | true | No | Enables Open Graph metadata on rendered pages. |
| `seo.opengraph.site_name` | string | empty | No | Site name included in Open Graph metadata. |
| `seo.opengraph.type` | string | `website` | No | Default Open Graph object type for rendered pages. |
| `seo.sitemap.include_images` | boolean | false | No | Includes image references in generated sitemap entries. |
| `seo.sitemap.max_urls` | integer | 50000 | No | Maximum number of URLs emitted in the generated sitemap. |
| `seo.title_separator` | string | ` - ` | No | Separator placed between page and site titles. |
| `seo.twitter.card` | string | `summary_large_image` | No | Default Twitter card type in page metadata. |
| `seo.twitter.creator` | string | empty | No | Twitter account credited as the content creator. |
| `seo.twitter.enabled` | boolean | true | No | Enables Twitter card metadata on rendered pages. |
| `seo.twitter_handle` | string | empty | No | Site Twitter account included in social metadata. |
| `seo.verification.baidu` | string | empty | No | Baidu site-verification token rendered in page metadata. |
| `seo.verification.bing` | string | empty | No | Bing site-verification token rendered in page metadata. |
| `seo.verification.custom` | list of SEOCustomMetaTag | [] | No | Additional custom site-verification metadata entries. |
| `seo.verification.facebook` | string | empty | No | Facebook domain-verification token rendered in page metadata. |
| `seo.verification.google` | string | empty | No | Google site-verification token rendered in page metadata. |
| `seo.verification.pinterest` | string | empty | No | Pinterest site-verification token rendered in page metadata. |
| `seo.verification.yandex` | string | empty | No | Yandex site-verification token rendered in page metadata. |

#### Server Ssl

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `ssl.cert` | string | empty | Yes | TLS certificate file served by the HTTPS listener. |
| `ssl.enabled` | boolean | false | Yes | Enabled turns on HTTPS/ACME certificate handling for the resolved FQDN |
| `ssl.key` | string | empty | Yes | Private key corresponding to the HTTPS listener certificate. |
| `ssl.letsencrypt.challenge` | string | `http-01` | No | ACME challenge method used to prove control of configured domains. |
| `ssl.letsencrypt.dns_credentials` | map | {} | No | DNSCredentials maps lego environment variable names to encrypted values. |
| `ssl.letsencrypt.dns_provider` | string | empty | No | DNSProvider is a lego provider name, such as cloudflare or route53. |
| `ssl.letsencrypt.domains` | list of string | resolved FQDN + DOMAIN values | No | Hostnames included in the ACME certificate request. |
| `ssl.letsencrypt.email` | string | empty | No | Contact address registered with the ACME certificate authority. |
| `ssl.letsencrypt.enabled` | boolean | false | No | Enables automatic ACME certificate issuance and renewal. |
| `ssl.letsencrypt.staging` | boolean | false | No | Uses the ACME staging service for certificate testing. |
| `ssl.min_version` | string | `TLS1.2` | Yes | Minimum TLS protocol version accepted by the HTTPS listener. |

#### Server Token

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.token` | string | generated at first start | No | Token is the global operator token (adm_ prefix) |

#### Server Tokens

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `token.cookie_max_age` | string | `1y` | No | Maximum lifetime of the owner authentication cookie. |
| `token.idle_purge_days` | integer | 0 | No | Days of inactivity after which an eligible linked token is purged. |
| `token.max_linked` | integer | 25 | No | Maximum number of active linked API tokens per owner. |

#### Server Tor

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `tor.bandwidth_burst` | string | `2 MB` | Subsystem | BandwidthBurst is the burst allowance ("2 MB") passed to torrc. |
| `tor.bandwidth_rate` | string | `1 MB` | Subsystem | BandwidthRate is the sustained rate ("1 MB") passed to torrc. |
| `tor.binary` | string | `` | Subsystem | Binary is an explicit path to the `tor` executable |
| `tor.bootstrap_timeout` | integer | 180 | Subsystem | BootstrapTimeout is how long to wait for Tor to reach the network, in seconds (30-600), before giving up on this start attempt. |
| `tor.circuit_timeout` | integer | 60 | Subsystem | CircuitTimeout is the per-circuit build timeout in seconds (10-300). |
| `tor.close_circuit_on_stream_limit` | boolean | true | Subsystem | CloseCircuitOnStreamLimit closes a circuit that exceeds the stream cap rather than silently queueing. |
| `tor.contact_email` | string | `` | Subsystem | ContactEmail is the operator address published in the Tor variant of security.txt (AI.md PART 12 "Tor Privacy Rules") |
| `tor.expose` | boolean | false | Subsystem | Publishes the Tor onion service address when Tor is available. |
| `tor.max_circuits` | integer | 32 | Subsystem | MaxCircuits caps concurrent circuits (1-128). |
| `tor.max_monthly_bandwidth` | string | `100 GB` | Subsystem | MaxMonthlyBandwidth is the accounting cap ("100 GB") |
| `tor.max_streams_per_circuit` | integer | 100 | Subsystem | MaxStreamsPerCircuit caps streams multiplexed onto one circuit (10-500). |
| `tor.num_intro_points` | integer | 3 | Subsystem | NumIntroPoints is the number of introduction points for the v3 hidden service descriptor (3-10). |
| `tor.safe_logging` | boolean | true | Subsystem | SafeLogging keeps sensitive strings out of Tor's own log |
| `tor.startup_timeout` | integer | 60 | Subsystem | StartupTimeout bounds Tor's control-port startup wait, in seconds (10-300). |
| `tor.use_network` | boolean | false | Subsystem | UseNetwork makes the server build an outbound SOCKS dialer through its own Tor instance |
| `tor.virtual_port` | integer | 80 | Subsystem | VirtualPort is the port the .onion address is published on |

#### Server Tracking

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `tracking.id` | string | empty | No | Identifier sent to the configured analytics or tracking provider. |
| `tracking.type` | string | empty | No | Analytics or tracking integration selected for page instrumentation. |
| `tracking.url` | string | empty | No | Endpoint URL used by the configured tracking integration. |

#### Server Trusted Proxies

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `proxy.trusted` | list of string | [] | No | Additional trusted proxy addresses or networks used to resolve client IPs. |

#### Server URL Detection

```yaml
url_detection:
  learning: true
  min_samples: 3
  sample_window: 5m
  log_changes: true
  live_reload: true
```

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `url_detection.learning` | boolean | true | No | Learns request hosts only from configured or built-in trusted proxies. |
| `url_detection.min_samples` | integer | 3 | No | Minimum trusted-proxy requests before learned hosts count toward wildcard inference. |
| `url_detection.sample_window` | duration | 5m | No | Window used to expire URL-detection samples. |
| `url_detection.log_changes` | boolean | true | No | Logs detected host, protocol, and wildcard changes. |
| `url_detection.live_reload` | boolean | true | No | Applies learned URL and CORS state without restarting the server. |

Explicit `DOMAIN` entries are not samples. Two or more entries skip request
learning and infer a wildcard immediately when they share a base domain. A
single entry remains the primary host and can learn its subdomains from
trusted-proxy requests.

#### Server Update

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `update.auto_install` | boolean | false | No | AutoInstall lets the update_check task run the full `--update yes` flow |
| `update.branch` | string | empty | No | Branch is the release channel: stable / beta / devel. |
| `update.cli_min_version` | string | unset (no minimum) | No | CLIMinVersion is the minimum accepted CLI version returned by autodiscover. |
| `update.defer_days` | integer | 0 | No | DeferDays (0-365) is the age a release must reach before the update_check task considers it |

#### Web Announcements

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.announcements.enabled` | boolean | false | No | Enables display of configured announcements on public pages. |
| `web.announcements.messages` | list of Announcement | [] | No | Announcement entries rendered by the public site. |

#### Web Csp

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.csp.base_uri_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy base-uri directive. |
| `web.csp.base_uri_override` | string | empty | No | Replaces the generated Content-Security-Policy base-uri directive source list. |
| `web.csp.connect_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy connect-src directive. |
| `web.csp.connect_src_override` | string | empty | No | Replaces the generated Content-Security-Policy connect-src directive source list. |
| `web.csp.default_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy default-src directive. |
| `web.csp.default_src_override` | string | empty | No | Replaces the generated Content-Security-Policy default-src directive source list. |
| `web.csp.enabled` | boolean | true | No | Enables the Content-Security-Policy response header. |
| `web.csp.font_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy font-src directive. |
| `web.csp.font_src_override` | string | empty | No | Replaces the generated Content-Security-Policy font-src directive source list. |
| `web.csp.form_action_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy form-action directive. |
| `web.csp.form_action_override` | string | empty | No | Replaces the generated Content-Security-Policy form-action directive source list. |
| `web.csp.frame_ancestors_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy frame-ancestors directive. |
| `web.csp.frame_ancestors_override` | string | empty | No | Replaces the generated Content-Security-Policy frame-ancestors directive source list. |
| `web.csp.frame_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy frame-src directive. |
| `web.csp.frame_src_override` | string | empty | No | Replaces the generated Content-Security-Policy frame-src directive source list. |
| `web.csp.img_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy img-src directive. |
| `web.csp.img_src_override` | string | empty | No | Replaces the generated Content-Security-Policy img-src directive source list. |
| `web.csp.manifest_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy manifest-src directive. |
| `web.csp.manifest_src_override` | string | empty | No | Replaces the generated Content-Security-Policy manifest-src directive source list. |
| `web.csp.media_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy media-src directive. |
| `web.csp.media_src_override` | string | empty | No | Replaces the generated Content-Security-Policy media-src directive source list. |
| `web.csp.mode` | string | `enforce` | No | Selects whether CSP violations are enforced or reported without blocking.Mode is enforce / report-only. |
| `web.csp.object_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy object-src directive. |
| `web.csp.object_src_override` | string | empty | No | Replaces the generated Content-Security-Policy object-src directive source list. |
| `web.csp.reports_enabled` | boolean | true | No | Enables collection of browser Content-Security-Policy violation reports. |
| `web.csp.reports_sample_rate` | number | 1.0 | No | Fraction of CSP violation reports sampled, from 0.0 to 1.0. |
| `web.csp.script_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy script-src directive. |
| `web.csp.script_src_override` | string | empty | No | Replaces the generated Content-Security-Policy script-src directive source list. |
| `web.csp.style_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy style-src directive. |
| `web.csp.style_src_override` | string | empty | No | Replaces the generated Content-Security-Policy style-src directive source list. |
| `web.csp.worker_src_extra` | string | empty | No | Additional sources appended to the Content-Security-Policy worker-src directive. |
| `web.csp.worker_src_override` | string | empty | No | Replaces the generated Content-Security-Policy worker-src directive source list. |

#### Web Headers

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.headers.clear_site_data.execution_contexts` | boolean | false | No | Opt-in Clear-Site-Data execution-context directive; disabled by default because it breaks SPA back-navigation.ExecutionContexts is opt-in only — it breaks SPA back-navigation. |
| `web.headers.clear_site_data.on_consent_withdrawal` | boolean | true | No | Sends Clear-Site-Data when a visitor withdraws consent. |
| `web.headers.clear_site_data.on_token_revocation` | boolean | true | No | Sends Clear-Site-Data when an operator revokes a token. |
| `web.headers.coep` | string | `unsafe-none` | No | Cross-Origin-Embedder-Policy response header value. |
| `web.headers.coop` | string | `unsafe-none` | No | Cross-Origin-Opener-Policy response header value. |
| `web.headers.corp` | string | `cross-origin` | No | Cross-Origin-Resource-Policy response header value. |
| `web.headers.cross_domain_policies` | string | `none` | No | X-Permitted-Cross-Domain-Policies response header value. |
| `web.headers.dns_prefetch_control` | string | `` | No | X-DNS-Prefetch-Control response header value. |
| `web.headers.honor_dnt` | boolean | false | No | Treats the Do Not Track request header as a privacy opt-out when enabled. |
| `web.headers.honor_sec_gpc` | boolean | true | No | Treats the Global Privacy Control request signal as a privacy opt-out when enabled. |
| `web.headers.nel.enabled` | boolean | true | No | Enables the Network Error Logging response header. |
| `web.headers.nel.include_subdomains` | boolean | true | No | Includes subdomains in Network Error Logging policy. |
| `web.headers.nel.max_age_seconds` | integer | 2592000 | No | Lifetime in seconds of the Network Error Logging policy. |
| `web.headers.nel.sample_rate` | number | 1.0 | No | Fraction of network failures sampled for reporting, from 0.0 to 1.0. |
| `web.headers.origin_agent_cluster` | boolean | true | No | Enables the Origin-Agent-Cluster response header. |
| `web.headers.sec_fetch_validation` | boolean | true | No | Validates Sec-Fetch metadata on requests when enabled. |
| `web.headers.server_timing_in_debug_only` | boolean | true | No | Limits Server-Timing diagnostics to debug mode. |

#### Web Hsts

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.hsts.enabled` | boolean | true | No | Enables the Strict-Transport-Security header on eligible HTTPS responses. |
| `web.hsts.include_subdomains` | boolean | true | No | Adds the includeSubDomains directive to Strict-Transport-Security. |
| `web.hsts.max_age_seconds` | integer | 63072000 | No | Strict-Transport-Security policy lifetime in seconds. |
| `web.hsts.preload` | boolean | true | No | Adds the preload directive to Strict-Transport-Security. |

#### Web Llms

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.llms.custom_sections` | LLMCustomSections | configured | No | Additional operator-authored sections included in the generated llms.txt document. |
| `web.llms.include_endpoints` | boolean | true | No | Includes documented API endpoints in generated LLM-facing documentation. |
| `web.llms.include_schemas` | boolean | false | No | Includes API schemas in generated LLM-facing documentation. |

#### Web Reports

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.reports.rate_limit_per_ip_burst` | integer | 10 | No | Maximum short burst of security report submissions accepted from one IP. |
| `web.reports.rate_limit_per_minute` | integer | 60 | No | Per-IP security report submission limit over one minute. |

#### Web Robots

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.robots.allow` | list of string | [] | No | Additional paths permitted by the generated robots.txt file. |
| `web.robots.deny` | list of string | [] | No | Paths disallowed by the generated robots.txt file. |

#### Web Security

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.security.expires` | string | `` | No | Expires is the RFC 9116 Expires value |
| `web.security.keyservers` | list of string | [] | No | Keyservers receive the project's PGP public key on generate/rotate. |
| `web.security.policy` | string | `` | No | Policy is the disclosure-policy body rendered at /server/security/policy |
| `web.security.report_url` | string | `https://github.com/apimgr/qurvynex/security/advisories/new` | No | ReportURL is the primary reporting channel: the repository's private vulnerability reporting form |

#### Web Ui

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.ui.accent` | string | empty | No | Accent color used by the web interface theme. |
| `web.ui.theme` | string | empty | No | Default visual theme selected for the web interface. |
