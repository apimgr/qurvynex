# Configuration

## Files

`{config_dir}` is `/etc/apimgr/shortner` for a system installation,
`~/.config/apimgr/shortner` for a user installation, and `/config` in the
container. See [Installation](installation.md#filesystem-paths) for details.

| File | Purpose |
|------|---------|
| `{config_dir}/server.yml` | Base configuration, created on first run; any setting can be stored here |
| `{config_dir}/server.d/*.yml` | Optional drop-ins, merged in byte-wise filename order; only regular `.yml` and `.yaml` files count; hidden files, backups, other extensions and subdirectories are ignored |
| `{config_dir}/secrets.yml` | The single credentials file; credentials override values in other files |

The server does not create files in `server.d/`. It reads regular `.yml` and
`.yaml` drop-ins in byte-wise filename order; hidden files, backup copies,
other extensions, and subdirectories are ignored. Configuration files are
private (`0600`; directories `0700`).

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
`server.security.encryption_key`, generated metrics tokens, and configured
webhook secrets request first-start generation; empty `server.branding.logo`,
`server.branding.favicon`, and `server.seo.og_image` select embedded assets;
empty `web.ui.accent` selects the built-in color; an empty
`server.branding.content.footer.body` removes that custom branding block;
empty `server.logs.audit.group` means no group; empty
`server.ssl.letsencrypt.domains` uses the resolved FQDN and `DOMAIN` values;
empty `server.update.cli_min_version` means no minimum; empty
`server.seo.opengraph.site_name` uses `server.branding.title`; empty
`web.security.policy` uses the built-in safe-harbor text. Empty GeoIP allow and
deny lists mean no country restriction, and empty GeoIP restriction maps add
none. Contact antispam rule values of `0` or empty disable that rule. Lists
and maps otherwise follow their setting-specific merge rules.
Environment or flag
overrides shadow file values, so shadowed invalid file values are not checked.

## Missing, Empty and Invalid Values

Invalid individual values are logged once and ignored at their source layer,
so the next lower layer supplies the value. A file that cannot be parsed
contributes nothing; during hot reload, its last valid configuration remains
active. Warnings identify the setting, source file, and line number. Invalid
values do not prevent startup.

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
| `SHORTNER_OUTPUT_COLOR`, `SHORTNER_OUTPUT_EMOJI` | Named terminal preference overrides; non-TTY, `NO_COLOR`, and `TERM=dumb` rules still apply |
| `HOSTNAME` | OS/container-provided hostname fallback after `os.Hostname()`; not an operator setting and never saved |
| `DOMAIN`, `PORT`, `LISTEN`, `MODE`, `DEBUG`, `PID_FILE`, `TZ` | Host, listener, mode, debug, PID path and server display timezone |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, `CACHE_DIR` | Directory locations |

`DOMAIN` accepts comma-separated host entries. Each entry is normalized once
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
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title`, `server.branding.tagline` |
| `DATABASE_URL`, `DB_TYPE`, `DB_HOST`, `DB_TOKEN` | Initial database connection; the token is saved in `secrets.yml` |
| `DATABASE_DRIVER` | Deprecated alias for `DB_TYPE` |
| `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Initial cache connection; the password is saved in `secrets.yml` |
| `I2P_ENABLED` | First-run seed for `server.i2p.enabled` when no explicit value is configured |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Initial mail configuration; password is stored in `secrets.yml` |

There are no generic project-prefixed overrides. Only the variables listed
in this guide are read. `DATABASE_URL` takes precedence over `DB_*`, and
`CACHE_URL` takes precedence over `CACHE_*`; ignored variable names are
reported without their values. After first run, connection variables are
ignored and a differing value produces one warning naming the variable.
SQLite and libSQL do not use database port, name, user, or password fields;
`DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` are ignored with one
warning. `DB_TOKEN` applies only to libSQL. `DB_HOST` may be a libSQL host or
an absolute SQLite file path. A cache host defaults to Valkey, port `6379`,
and database `0`; without cache connection fields the built-in memory cache
remains active. Command-scoped backup password variables are documented
under Backup and Restore.

| Command-scoped variable | Used by | Effect |
|-------------------------|---------|--------|
| `SHORTNER_OUTPUT_COLOR` | Every binary, for its own terminal output | Sets `output.color`; it cannot enable color on non-TTY output, override non-empty `NO_COLOR`, or enable ANSI under `TERM=dumb` |
| `SHORTNER_OUTPUT_EMOJI` | Every binary, for its own terminal output | Sets `output.emoji`; it cannot override non-TTY output, non-empty `NO_COLOR`, or `TERM=dumb` |
| `SHORTNER_BACKUP_PASSWORD` | Restore and backup test commands | Supplies the encrypted archive password; never logged |
| `SHORTNER_BACKUP_PASSWORD_NEW` | Encrypted restore | Supplies the new password for future scheduled backups; stored encrypted in `secrets.yml`, never logged |

## Upgrading

At startup, the server renames `yaml.d/` to `server.d/` once when the new
directory does not exist. If both exist, it uses `server.d/` and warns that
the legacy directory is ignored. Legacy configuration keys are renamed in
their existing file after a byte-for-byte `.bak` copy. Credentials are the
exception: they move to `secrets.yml` with a backup of the source file.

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

### Language

Internationalization is always enabled. Only `default_language` and
`available_languages` are configurable; fallback to English and the `lang`
cookie name and one-year lifetime are fixed.

```yaml
server:
  i18n:
    default_language: en
    available_languages: [en, es, fr, de, it, ar, ja, zh]
```

Language selection follows `?lang=`, the explicit `lang` cookie,
best supported `Accept-Language` match, then the configured default.
Unsupported selections fall back to `server.i18n.default_language` (English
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
  pidfile: true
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
`server.pidfile` defaults to `true` and controls the server's own PID-file
check and lifecycle outside containers. Containers and Windows skip PID files
regardless of this setting; `server.pidfile: false` also skips them on hosts.
In dual-port mode, the first listener redirects requests to the second with
`308 Permanent Redirect`, preserving the method, path, and query. ACME
HTTP-01 challenges and requests from loopback peers stay on HTTP for
validation and local health checks. Redirect hosts are limited to the
resolved FQDN and configured `DOMAIN` values; other `Host` values fall back
to the resolved FQDN. The startup banner prints both URLs. A single port of
`443` enables TLS automatically. With a single
non-443 port, set `server.ssl.enabled: true` to serve HTTPS on that port.
When `server.listen` binds a specific non-loopback IP, the server also binds
the same HTTP port on `127.0.0.1` for `/server/healthz` and authenticated Tor
control routes. That listener returns 404 for every other path. Wildcard
and loopback binds already cover the internal control channel.
Manual certificate paths override automatic certificate selection and are
resolved relative to the configuration directory unless absolute:

```yaml
server:
  ssl:
    enabled: true
    cert: ssl/local/cert.pem
    key: ssl/local/key.pem
    min_version: "TLS1.2"
```

Configure both `cert` and `key` together. `min_version` accepts `TLS1.2` or
`TLS1.3` and defaults to `TLS1.2`.

The default address `[::]` listens on IPv4 and IPv6. If the kernel does not
support IPv6 sockets, Shortner falls back to `0.0.0.0` and logs one warning.
Setting `server.address` or `LISTEN` explicitly to `0.0.0.0` keeps the listener
IPv4-only; it is never widened to all interfaces or another address.

`api_version` must not contain `/`, `?`, or `#`; an invalid value falls
back to `v1`. It determines the API path prefix,
`/api/v1` by default.

### Owner tokens

```yaml
server:
  tokens:
    max_linked: 25
    cookie_max_age: 1y
    idle_purge_days: 0
```

The primary owner token is issued when a new anonymous owner is created.
`shortner-cli` saves a token returned by a creation to its private `cli.yml`
when no token was supplied for that run, then reuses it for later commands.
Linked tokens can be named and given an expiry from the owner-token page.
The primary-token cookie name is the fixed IDEA.md project variable
`shortner_owner_token_zgnygola`. It is HttpOnly, Secure, SameSite=Strict,
and its configured browser-cookie lifetime slides forward on valid owner-cookie
use. The primary token itself never expires. `idle_purge_days: 0` disables
idle purging; owners with links are never purged.

When `server.seo.og_image` is empty, Shortner uses its embedded default social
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

Supported drivers are `sqlite` (the default, stored at the configured local
path) and `libsql` (a remote SQLite-compatible database). For libSQL, set
`url` to a `libsql://`, `https://`, or private/loopback `http://` connection;
keep its authentication token in `secrets.yml` as
`server.database.token` or in the URL's `authToken` option. The remote schema
uses the `srv_` prefix for server tables and indexes. Both drivers use pure Go;
there is no CGO or system SQLite dependency.

For SQLite, `url` can be an absolute path, a `file:` URL, or a relative path.
Relative paths resolve under `DATABASE_DIR` (default `{data_dir}/db`), and a
`file:` URL is decoded to the same filesystem path before it is opened. SQLite
URLs with query options such as `mode=ro` or `_pragma` are rejected; connection
pragmas and transaction mode are controlled by the server. `DATABASE_DIR` is
read at every start and changes the location of the default `server.db` file.

With remote libSQL, the server creates a local SQLite mirror at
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
server:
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
server:
  limits:
    max_body_size: "10MB"
    read_timeout: "30s"
    write_timeout: "30s"
    idle_timeout: "120s"
```

### Compression

```yaml
server:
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
server:
  trusted_proxies:
    additional: []
```

Private ranges are always trusted. Add public proxy addresses or CIDRs
here so forwarded client IPs are honored.

### Rate limiting

```yaml
server:
  rate_limit:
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

### Log configuration

Each named log inherits `custom`, `rotate`, and `keep` from `server.logs.defaults`.
Per-kind values override those defaults. The audit filename defaults to
`audit.log`; `server.logs.audit.filename` may select a single safe filename
(1–64 ASCII letters, digits, dots, underscores, or hyphens, starting with a
letter or digit). It cannot contain a path. The access log supports `apache`, `nginx`, and
`json` formats.

```yaml
server:
  logs:
    level: "" # empty follows mode: production info, development/debug debug
    defaults:
      custom: ""
      rotate: weekly,50MB
      keep: none
    access:
      format: apache
      rotate: monthly
    server:
      format: text
    error:
      format: text
    audit:
      enabled: true
      filename: audit.log
      format: json
      rotate: daily
      compress: false
    security:
      format: fail2ban
    debug:
      enabled: false
      format: text
    remote:
      loki:
        enabled: false
        forward_debug: false
        push_url: ""
        tenant_id: ""
        auth:
          type: none
          bearer_token: ""
          username: ""
          password: ""
        labels:
          service: shortner
          environment: ""
        batch_size: 1000
        flush_interval: 1s
        queue_capacity: 10000
      syslog:
        enabled: false
        forward_debug: false
        address: ""
        transport: udp
        app_name: shortner
        facility: user
        tls:
          verify_peer: true
          ca_file: ""
          client_cert_file: ""
          client_key_file: ""
```

Remote Loki and syslog delivery are disabled by default. Each enabled sink
uses a bounded asynchronous queue; local files remain canonical. Loki
credentials are stored in `secrets.yml`. Syslog TLS files are relative to
`{config_dir}/ssl/`, and the client key is secured as mode `0600`. Debug
events are forwarded only when that sink's `forward_debug` is explicitly
enabled; Loki and syslog are independent.
The read-only Loki delivery-status endpoint uses its own generated
`server.metrics.auth.tokens.loki` bearer token, also stored in `secrets.yml`.

### Cache

```yaml
server:
  cache:
    type: "memory"
    prefix: "shortner:"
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
    Redis and Valkey share atomic rate-limit counters across server
    instances. Cache metrics report rate-limit hits and misses; item count and
    bytes are sampled for the in-process cache and for Redis/Valkey when a
    cache prefix is configured. Other application data paths do not currently
    use the cache.

### CORS and CSRF

```yaml
server:
  cors:
    allowed_origins:
      - "*"
    allow_credentials: false
    max_age: 600
  csrf:
    enabled: true
    token_length: 32
    cookie_name: "csrf_token"
    header_name: "X-CSRF-Token"
    secure: "auto"
    exempt_paths: []
```

CSRF uses a double-submit cookie on HTML form routes. It does not apply to
`GET`/`HEAD` or to token-authenticated API requests.

### TLS

```yaml
server:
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
`server.ssl.letsencrypt.enabled` is true. `domains` selects the names used for
certificate issuance; an empty list uses the resolved FQDN followed by every
`DOMAIN` value. `staging: true` uses the Let's Encrypt staging service and
stores its certificates separately from production certificates; staging
certificates are not publicly trusted and are never served in production mode.
`challenge` accepts `http-01`, `tls-alpn-01`, or `dns-01`; the DNS challenge
also requires `dns_provider` and its credentials.

Set `cert` and `key` together to use a manually managed certificate. Paths
inside `config_dir/ssl/` are preserved by backup; paths outside it are backed
up under `ssl-external/` and rewritten into `config_dir/ssl/` on restore.

For DNS-01, set `server.ssl.letsencrypt.dns_provider` to the lego provider
name and put a flat map of that provider's environment variable names under
`server.ssl.letsencrypt.dns_credentials`. Credential values are encrypted at
rest in `secrets.yml`. For example, Cloudflare accepts
`CF_DNS_API_TOKEN`; credentials are stored in `secrets.yml` and never
exposed by an API or view.
The complete provider list and each provider's variable names are maintained
by [lego](https://go-acme.github.io/lego/dns/). A configured DNS provider is
validated at startup and before certificate issuance. Failed validation
reports the variable name and does not fall back to HTTP-01 or TLS-ALPN-01.

### Branding, Contact, and Pages

```yaml
server:
  contact:
    general:
      email: ""
      webhooks:
        telegram: ""
        discord: ""
        slack: ""
        mattermost: ""
        pushover: ""
        gotify: ""
        generic: ""
    admin:
      email: ""
      webhooks: {}
    abuse:
      email: ""
      webhooks: {}
    antispam:
      honeypot: true
      min_fill_seconds: 3
      max_age_seconds: 43200
      review_min_seconds: 2
      review_max_seconds: 900
      per_ip: 5
      per_email: 3
      global: 60
      window: 1h
      max_links: 10
      reject_markup: true
      blocked_words: []
      blocked_email_domains: []
      strikes: 3
      ban_hours: 24
      duplicate_window_hours: 24
    security:
      email: ""
      webhooks: {}
    dpo:
      name: ""
      email: ""
      address: ""
```

`server.contact.admin.email` is the required recipient for operator email
notifications. If it is empty, startup warns and no operator email recipient
is selected; the general contact address is not used for admin events.

Webhook endpoint URLs can be set under each role's `webhooks` map. Built-in
adapters support Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and
generic HTTPS JSON. The server generates a per-endpoint HMAC signing secret
and stores it with the webhook URL in `secrets.yml`. Configure the generated
secret on the receiving side. Security report webhooks receive metadata
summaries only, never the report body or reporter contact details.

Branding, SEO, and the default visitor theme use the same configuration
sources as every other setting. Put them in `server.yml` or an optional
`server.d/` drop-in:

```yaml
server:
  branding:
    title: "Shortner"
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
Open Graph and Twitter metadata, and JSON-LD. The embedded Shortner artwork is
the default Open Graph image when `server.seo.og_image` is empty. SEO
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

The help page content is configured under `server.pages:`. About, privacy, terms,
header, and footer extensions are configured as
`server.branding.content.*` and sanitized before
rendering. The terms entry replaces the built-in page; about and privacy
extend their built-in content.

Help `content` may be one Markdown string for every language or a map keyed by
language code. The request language is selected first, then the map's `default`
entry, then its first entry.

```yaml
server:
  pages:
    help:
      content:
        default: ""
        es: ""
      mcp: ""
    contact:
      enabled: true
      captcha: "simple"
      captcha_site_key: ""
      success_message: "Thank you for your message. We'll respond soon."
```

The CAPTCHA secret key belongs in `secrets.yml` at
`server.pages.contact.captcha_secret_key`, not in a shared configuration file.

The `simple` CAPTCHA creates a localized arithmetic challenge that works
without JavaScript and over Tor or I2P. `recaptcha` and `hcaptcha` require both
keys; submissions fail closed if the selected provider cannot be verified.
Overlay requests always use the simple challenge. The antispam settings reload
when `server.yml` changes. Rate counters, strike counts and active bans stay
in memory. Tor and I2P submissions do not share a per-IP counter or strike
ban. Rejected submissions are logged with only the reason and client IP.

### Privacy and Consent

```yaml
server:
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
      buttons:
        decline: "Decline"
        accept: "Accept"
    cookies:
      essential:
        enabled: true
      preferences:
        enabled: true
      analytics:
        enabled: false
    retention:
      export_available: true
      deletion_available: true
    third_party:
      services: []
```

Setting `data.sold: true` routes the `/server/ccpa` page and swaps in the
alternate consent message.

### Analytics Tracking

Analytics is disabled when `server.tracking.type` is empty or `none`. Supported
providers are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`,
`umami`, `simple`, and `cloudflare`. `matomo`, `piwik`, `owa`, and `umami`
require a valid URL; `fathom` and `plausible` accept an optional valid URL for self-hosting.
The configured analytics description and provider appear on the privacy page.
Tracking scripts load only after analytics consent and never on Tor or I2P
requests. Provider hosts are added to CSP without relaxing its baseline.

```yaml
server:
  tracking:
    type: plausible
    id: example.com
    url: ""
```

The `server.privacy.cookies.analytics.enabled` setting controls whether the
analytics category is offered; visitor consent controls whether tracking runs.

### Compliance

```yaml
server:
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
server:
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

All sixteen core built-in tasks required by AI.md are registered; Tor and
I2P health tasks are added when those networks are enabled:

| Task | Default schedule | Status |
|------|------------------|--------|
| `token_cleanup` | every 15 minutes | Active |
| `security_cleanup` | daily at 03:30 | Active — removes expired closed security reports |
| `keyserver_retry` | every 15 minutes | Active — retries pending PGP keyserver publications |
| `log_rotation` | daily at 00:00 UTC | Active; this task always uses UTC regardless of `server.scheduler.timezone` |
| `healthcheck_self` | every 5 minutes | Active |
| `health_refresh` | every 30 seconds | Active — refreshes the cached health probes and registered dataset checks |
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
server:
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
server:
  metrics:
    enabled: true
    root:
      enabled: true
    auth:
      allow_unauthenticated: false
      tokens:
        prometheus: ""
        grafana: ""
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
server:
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
under `server.backup.encryption_password` in `secrets.yml`; the archive copy
does not contain it. Encrypted restores need
the archive password and a separate new scheduled-backup password. The CLI
prompts for both; `SHORTNER_BACKUP_PASSWORD` and
`SHORTNER_BACKUP_PASSWORD_NEW` support non-interactive use. An empty new
password stops restore before any live files change.

Retention categories are exclusive: January 1 backups are yearly, other
first-of-month backups are monthly, Sundays are weekly, and all others are
daily. The newest backups within each category fill that category's retention
limit; an older backup that exceeds its category limit is deleted rather than
reclassified into another category. A backup is skipped when disk usage exceeds
`server.maintenance.cleanup.disk_threshold` percent. See [CLI Reference](cli.md#backup-and-restore).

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
with `server.token` and `server.backup.encryption_password` blanked. Existing
drop-ins, templates, themes, HTML, assets, and security PGP key files are
included as specified in the [CLI backup guide](cli.md#backup-and-restore).
Referenced cache TLS files and manual server certificates outside `ssl/` are
included automatically; the `--include-ssl` flag includes the full `ssl/`
directory. Restoring into an existing remote database leaves its live rows and
key material in place; a SQLite archive seeds an empty remote database.

### Updates

```yaml
server:
  update:
    branch: "stable"
    auto_install: false
    defer_days: 0
    cli_min_version: ""
```

Valid branches are `stable`, `beta`, and `devel`. With `auto_install`
off — the default — the `update_check` task only notifies. `defer_days`
(0–365) makes the scheduled check ignore releases younger than that many
days; an explicit `shortner --update` bypasses the defer window.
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
server:
  security:
    encryption_key: ""
    reports:
      retention_days: 365
    allowlist: []
    blocked_ips: []
    blocklists:
      enabled: true
      extra_sources: []
    abuse_detection:
      enabled: true
      request_flood:
        multiplier: 10
        block_duration: "1h"
      auto_block_ip: true
      auto_alert: true
```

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

### Notifications

```yaml
server:
  notifications:
    webui:
      position: "top-right"
      duration: 3
      warning_duration: 5
    email:
      enabled: false
      smtp:
        host: ""
        port: 587
        username: ""
        password: ""
        tls: "auto"
      from:
        name: ""
        email: ""
      reply_to: ""
      events:
        startup: false
        shutdown: false
        backup_complete: false
        backup_failed: true
        ssl_expiring: true
        ssl_renewed: false
        ssl_renewal_failed: true
        security_alert: true
        scheduler_error: true
        update_available: false
        update_installed: true
        update_failed: true
        update_staged: true
        maintenance_recovered: false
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
`server.branding.content.footer.body` removes the custom branding block;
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
    enabled: true
    include_endpoints: true
    include_schemas: false
    custom_sections: []
  security:
    report_url: "https://github.com/apimgr/shortner/security/advisories/new"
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
paths return `404`; entries have no enable/disable settings. See
[Security](security.md#the-well-known-namespace).

### Invalid-value fallback examples

A representative selection of the validation rules. An invalid value is
ignored at its source; the value below is used only when no lower layer
provides a valid value. For invalid collection entries, only the bad entry is
removed.

| Setting | Built-in default when no lower layer provides a value |
|---------|--------------------------------------------------------|
| `server.port` | TCP port on which the HTTP server listens. |
| `server.limits.*` | The documented default duration or size |
| `server.compression.level` outside 1–9 | `5` |
| `server.rate_limit.*` at or below zero | The class default |
| `server.cache.type` not in the valid set | `memory` |
| `server.api_version` containing `/`, `?`, `#` | `v1` |
| `server.security.allowlist[*]` invalid or too broad | Entry removed |
| `server.security.reports.retention_days` at or below zero | `365` |
| `server.backup.retention.max_backups` below 1 | `1` |
| `server.maintenance.cleanup.disk_threshold` outside 1–100 | `90` |
| `server.update.branch` not `stable`/`beta`/`devel` | `stable` |
| `server.update.defer_days` outside 0–365 | `0` |
| `web.headers.coop` / `coep` / `corp` invalid | The documented default |
| `web.csp.mode` not `enforce`/`report-only` | `enforce` |
| Any sample rate outside 0.0–1.0 | `1.0` |
| `server.notifications.email.smtp.port` outside 1–65535 | `587` |
| `server.notifications.email.smtp.tls` invalid | `auto` |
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
| `output.color` | string | `auto` | No | Selects automatic, forced-on, or disabled ANSI color output for the process. |

#### Output Emoji

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `output.emoji` | boolean, optional | unset (automatic) | No | Sets the process emoji preference; unset enables emoji on a capable TTY when `NO_COLOR` is empty and `TERM` is not dumb. |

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
| `server.backup.encryption.enabled` | boolean | false | No | Enables encryption for backup archives when a password is configured. |
| `server.backup.encryption_password` | string | empty | No | Password used to encrypt newly created backup archives; it is stored in secrets.yml. |
| `server.backup.retention.keep_monthly` | integer | 0 | No | Number of monthly full backups to preserve in addition to daily retention. |
| `server.backup.retention.keep_weekly` | integer | 0 | No | Number of weekly full backups to preserve in addition to daily retention. |
| `server.backup.retention.keep_yearly` | integer | 0 | No | Number of yearly full backups to preserve in addition to daily retention. |
| `server.backup.retention.max_backups` | integer | 1 | No | Maximum number of daily full backups retained; this value cannot be disabled. |
| `server.backup.retention.max_total_size` | string | `10%` | No | MaxTotalSize is a percent of the backup volume ("10%") or an absolute size ("50G"); any falsey value disables the cap. |

#### Server Baseurl

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.baseurl` | string | `/` | No | URL path prefix used when generating links for the application. |

#### Server Branding

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.branding.content.about.format` | string | empty | No | Content format used to render the operator-provided About page body. |
| `server.branding.content.footer.format` | string | empty | No | Content format used to render the shared page footer. |
| `server.branding.content.header.format` | string | empty | No | Content format used to render the shared page header. |
| `server.branding.content.privacy.format` | string | empty | No | Content format used to render the operator-provided privacy page body. |
| `server.branding.content.terms.format` | string | empty | No | Content format used to render the operator-provided terms page body. |
| `server.branding.description` | string | empty | No | Short site description used in page metadata and branding. |
| `server.branding.favicon` | string | embedded default | No | Favicon asset path or embedded default used by rendered pages. |
| `server.branding.logo` | string | embedded default | No | Logo asset path or embedded default used by rendered pages. |
| `server.branding.tagline` | string | empty | No | Short tagline displayed with the site title. |
| `server.branding.title` | string | empty | No | Human-readable application title displayed in page chrome and metadata. |

#### Server Cache

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.cache.db` | integer | 0 | No | Redis database number used by the cache client. |
| `server.cache.host` | string | `localhost` | No | Hostname or IP address of the Redis or Valkey cache server. |
| `server.cache.min_idle` | integer | 2 | No | Minimum number of idle cache connections kept in the pool. |
| `server.cache.password` | string | empty | No | Password used to authenticate to the Redis or Valkey cache. |
| `server.cache.pool_size` | integer | 10 | No | Maximum number of open cache connections. |
| `server.cache.port` | integer | 6379 | No | TCP port of the Redis or Valkey cache server. |
| `server.cache.prefix` | string | `shortner:` | No | Prefix applied to keys stored in the cache. |
| `server.cache.timeout` | string | `5s` | No | Timeout applied to cache operations. |
| `server.cache.tls` | boolean | false | No | Enables TLS for the cache connection. |
| `server.cache.tls_ca` | string | empty | No | CA certificate file used to verify the cache server certificate. |
| `server.cache.tls_cert` | string | empty | No | Client certificate presented to the cache server. |
| `server.cache.tls_key` | string | empty | No | Private key matching the cache client certificate. |
| `server.cache.tls_skip_verify` | boolean | false | No | Disables cache server certificate verification when enabled. |
| `server.cache.ttl` | string | `1h` | No | Default expiration time for cached entries. |
| `server.cache.type` | string | `memory` | No | Cache backend selected for the application. |
| `server.cache.url` | string | empty | No | Connection URL for the selected cache backend. |
| `server.cache.username` | string | empty | No | Username used to authenticate to the cache backend. |

#### Server Compliance

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.compliance.appi` | boolean | false | No | Declares applicability of Japan’s APPI privacy requirements. |
| `server.compliance.ccpa` | boolean | false | No | Declares applicability of California CCPA/CPRA privacy requirements. |
| `server.compliance.fedramp` | boolean | false | No | Declares applicability of FedRAMP controls. |
| `server.compliance.gdpr` | boolean | false | No | Declares applicability of GDPR privacy requirements. |
| `server.compliance.hipaa` | boolean | false | No | Declares applicability of HIPAA privacy requirements. |
| `server.compliance.iso27001` | boolean | false | No | Declares applicability of ISO 27001 controls. |
| `server.compliance.lgpd` | boolean | false | No | Declares applicability of Brazil’s LGPD privacy requirements. |
| `server.compliance.pci_dss` | boolean | false | No | Declares applicability of PCI DSS controls. |
| `server.compliance.pdpa` | boolean | false | No | Declares applicability of PDPA privacy requirements. |
| `server.compliance.pipeda` | boolean | false | No | Declares applicability of Canada’s PIPEDA privacy requirements. |
| `server.compliance.soc2` | boolean | false | No | Declares applicability of SOC 2 controls. |

#### Server Compression

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.compression.enabled` | boolean | true | No | Enables response compression for supported content types. |
| `server.compression.level` | integer | 5 | No | Compression level used when compressing responses. |
| `server.compression.types` | list of string | [] | No | Content types eligible for response compression. |

#### Server Contact

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.contact.abuse.email` | string | empty | No | Email contact published for abuse reports. |
| `server.contact.abuse.webhooks` | map | {} | No | Webhook destinations notified about abuse reports. |
| `server.contact.admin.email` | string | empty | No | Administrator contact email published by the service. |
| `server.contact.admin.webhooks` | map | {} | No | Webhook destinations notified about administrator events. |

#### Server Pages

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.pages.contact.antispam.ban_hours` | integer | 24 | No | Duration in hours that a source is banned after exceeding contact-form abuse thresholds. |
| `server.pages.contact.antispam.blocked_email_domains` | list of string | [] | No | Email domains rejected by the public contact form. |
| `server.pages.contact.antispam.blocked_words` | list of string | [] | No | Words that cause public contact submissions to be rejected. |
| `server.pages.contact.antispam.duplicate_window_hours` | integer | 24 | No | Time window in which repeated duplicate contact submissions are rejected. |
| `server.pages.contact.antispam.global` | integer | 60 | No | Maximum contact submissions accepted globally during the configured window. |
| `server.pages.contact.antispam.honeypot` | boolean | true | No | Enables the hidden honeypot field used to reject automated contact submissions. |
| `server.pages.contact.antispam.max_age_seconds` | integer | 43200 | No | Maximum age of a contact form before its submission is rejected. |
| `server.pages.contact.antispam.max_links` | integer | 10 | No | Maximum number of links allowed in a contact message. |
| `server.pages.contact.antispam.min_fill_seconds` | integer | 3 | No | Minimum time a contact form must be open before submission is accepted. |
| `server.pages.contact.antispam.per_email` | integer | 3 | No | Maximum contact submissions accepted per email address during the window. |
| `server.pages.contact.antispam.per_ip` | integer | 5 | No | Maximum contact submissions accepted per IP address during the window. |
| `server.pages.contact.antispam.reject_markup` | boolean | true | No | Rejects contact messages containing markup. |
| `server.pages.contact.antispam.review_max_seconds` | integer | 900 | No | Maximum plausible completion time used by contact-form timing checks. |
| `server.pages.contact.antispam.review_min_seconds` | integer | 2 | No | Minimum plausible completion time used by contact-form timing checks. |
| `server.pages.contact.antispam.strikes` | integer | 3 | No | Number of abuse strikes allowed before the contact source is banned. |
| `server.pages.contact.antispam.window` | string | `1h` | No | Rolling interval used to count contact-form submissions. |

#### Server Contact

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.contact.dpo.address` | string | empty | No | Postal contact address for the data protection officer. |
| `server.contact.dpo.email` | string | empty | No | Email contact published for the data protection officer. |
| `server.contact.dpo.name` | string | empty | No | Name published for the data protection officer. |
| `server.contact.general.email` | string | empty | No | General contact email published by the service. |
| `server.contact.general.webhooks` | map | {} | No | Webhook destinations notified about general contact events. |
| `server.contact.security.email` | string | empty | No | Email address used for security disclosure contact. |
| `server.contact.security.webhooks` | map | {} | No | Webhook destinations notified about security events. |

#### Server Cors

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.cors.allow_credentials` | boolean | false | No | Allows credentialed cross-origin requests when the origin is permitted. |
| `server.cors.allowed_origins` | list of string | [] | No | Origins permitted to make cross-origin requests. |
| `server.cors.max_age` | integer | 600 | No | Seconds that browsers may cache the CORS preflight response. |

#### Server Csrf

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.csrf.enabled` | boolean | true | No | Enables CSRF token validation for state-changing browser requests. |
| `server.csrf.exempt_paths` | list of string | [] | No | Request paths excluded from CSRF validation. |
| `server.csrf.secure` | string | `auto` | No | Secure is "auto" (Secure when the request is HTTPS), "true", or "false". |

#### Server Daemonize

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.daemonize` | boolean | false | Yes | Runs the server as a background daemon where supported. |

#### Server Database

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.database.cache.max_age` | string | `1h` | No | Maximum age of a table snapshot before reads use the reachable remote database. |
| `server.database.cache.path` | string | `{data_dir}/db/cache.db` | Yes | Filesystem path for the local SQLite mirror of a remote primary database. |
| `server.database.cache.sync_interval` | string | `30s` | No | Time between background reconciliations of the local mirror with the remote primary. |
| `server.database.driver` | string | `sqlite` | Yes | Driver is "sqlite" (default, pure Go modernc.org/sqlite) or "libsql". |
| `server.database.token` | string | empty | Yes | Authentication token used to connect to a remote libsql database. |
| `server.database.url` | string | `{data_dir}/db/server.db` (local SQLite) | Yes | Primary database URL or SQLite path. SQLite `file:` URLs resolve to a file path; query options are rejected. |

#### Server Geoip

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.geoip.allow_countries` | list of string | [] | No | Country codes explicitly permitted by GeoIP access policy. |
| `server.geoip.content_restrictions` | map | {} | No | Per-country content restrictions applied to requests. |
| `server.geoip.deny_countries` | list of string | [] | No | Country codes denied by GeoIP access policy. |
| `server.geoip.presets` | map | {} | No | Named reusable GeoIP policy presets. |
| `server.geoip.tor_behavior` | string | `allow` | No | GeoIP policy applied when the request uses Tor. |
| `server.geoip.unknown_behavior` | string | `allow` | No | GeoIP policy applied when a request country cannot be determined. |

#### Server Healthz

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.healthz.root.enabled` | boolean | false | No | Enables the root `/healthz` alias for `/server/healthz`. |

#### Server I18N

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.i18n.available_languages` | list of string | configured | No | AvailableLanguages is the subset of embedded locales the language selector offers |
| `server.i18n.default_language` | string | `en` | No | DefaultLanguage is used when a request expresses no preference, and is also the config-file source of the CLI's own output language. |

#### Server I2P

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.i2p.binary` | string | `` | Subsystem | Binary is an explicit path to `i2pd` |
| `server.i2p.bootstrap_timeout` | integer | 300 | Subsystem | BootstrapTimeout is how long to wait for the eepsite destination to become ready, in seconds (30-600). |
| `server.i2p.enabled` | boolean | false | Subsystem | Enabled is the opt-in switch |
| `server.i2p.expose` | boolean | false | Subsystem | Publishes the I2P service address when the I2P router is available. |
| `server.i2p.inbound_length` | integer | 3 | Subsystem | InboundLength is the inbound tunnel hop count (0-7). |
| `server.i2p.inbound_quantity` | integer | 5 | Subsystem | InboundQuantity is the number of parallel inbound tunnels (1-16). |
| `server.i2p.outbound_length` | integer | 3 | Subsystem | OutboundLength is the outbound tunnel hop count (0-7). |
| `server.i2p.outbound_quantity` | integer | 5 | Subsystem | OutboundQuantity is the number of parallel outbound tunnels (1-16). |
| `server.i2p.sam_address` | string | `127.0.0.1:7656` | Subsystem | SAMAddress is the SAMv3 bridge endpoint used by the external-router provider (Model B). |
| `server.i2p.signature_type` | integer | 7 | Subsystem | SignatureType is the destination key signature type (7 = EdDSA-SHA512-Ed25519). |
| `server.i2p.virtual_port` | integer | 80 | Subsystem | VirtualPort is the port the .b32.i2p address is published on. |

#### Server Limits

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.limits.idle_timeout` | string | `120s` | No | Maximum time an idle keep-alive connection remains open. |
| `server.limits.max_active_requests` | integer | configured | No | Maximum number of concurrent active HTTP requests. |
| `server.limits.max_body_size` | string | `10MB` | No | Maximum accepted HTTP request body size. |
| `server.limits.read_timeout` | string | `30s` | No | Maximum duration for reading an HTTP request. |
| `server.limits.write_timeout` | string | `30s` | No | Maximum duration for writing an HTTP response. |

#### Server Logs

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.logs.access.compress` | boolean | false | No | Compresses rotated access log stream files. |
| `server.logs.access.custom` | string | empty | No | Custom rotation configuration for the access log stream. |
| `server.logs.access.enabled` | boolean | false | No | Enables writing the access log stream. |
| `server.logs.access.filename` | string | empty | No | File path used for the access log stream. |
| `server.logs.access.format` | string | `apache` | No | Output format used for the access log stream. |
| `server.logs.access.group` | string | empty | No | Group ownership applied to the access log stream file. |
| `server.logs.access.keep` | string | empty | No | Rotation retention policy for the access log stream. |
| `server.logs.access.rotate` | string | `monthly` | No | Rotation schedule and size policy for the access log stream. |
| `server.logs.audit.compress` | boolean | false | No | Compresses rotated audit log stream files. |
| `server.logs.audit.custom` | string | empty | No | Custom rotation configuration for the audit log stream. |
| `server.logs.audit.enabled` | boolean | configured | No | Enables writing the audit log stream. |
| `server.logs.audit.filename` | string | empty | No | File path used for the audit log stream. |
| `server.logs.audit.format` | string | `json` | No | Output format used for the audit log stream. |
| `server.logs.audit.group` | string | empty | No | Group ownership applied to the audit log stream file. |
| `server.logs.audit.keep` | string | empty | No | Rotation retention policy for the audit log stream. |
| `server.logs.audit.rotate` | string | `daily` | No | Rotation schedule and size policy for the audit log stream. |
| `server.logs.debug.compress` | boolean | false | No | Compresses rotated debug log stream files. |
| `server.logs.debug.custom` | string | empty | No | Custom rotation configuration for the debug log stream. |
| `server.logs.debug.enabled` | boolean | configured | No | Enables writing the debug log stream. |
| `server.logs.debug.filename` | string | empty | No | File path used for the debug log stream. |
| `server.logs.debug.format` | string | `text` | No | Output format used for the debug log stream. |
| `server.logs.debug.group` | string | empty | No | Group ownership applied to the debug log stream file. |
| `server.logs.debug.keep` | string | empty | No | Rotation retention policy for the debug log stream. |
| `server.logs.debug.rotate` | string | empty | No | Rotation schedule and size policy for the debug log stream. |
| `server.logs.defaults.custom` | string | empty | No | Custom rotation settings inherited by log streams without an override. |
| `server.logs.defaults.keep` | string | `none` | No | Default retention policy inherited by log streams without an override. |
| `server.logs.defaults.rotate` | string | `weekly,50MB` | No | Default rotation schedule and size policy inherited by log streams without an override. |
| `server.logs.error.compress` | boolean | false | No | Compresses rotated error log stream files. |
| `server.logs.error.custom` | string | empty | No | Custom rotation configuration for the error log stream. |
| `server.logs.error.enabled` | boolean | false | No | Enables writing the error log stream. |
| `server.logs.error.filename` | string | empty | No | File path used for the error log stream. |
| `server.logs.error.format` | string | `text` | No | Output format used for the error log stream. |
| `server.logs.error.group` | string | empty | No | Group ownership applied to the error log stream file. |
| `server.logs.error.keep` | string | empty | No | Rotation retention policy for the error log stream. |
| `server.logs.error.rotate` | string | empty | No | Rotation schedule and size policy for the error log stream. |
| `server.logs.level` | string | `` | No | Minimum severity written by the application logger. |
| `server.logs.remote.loki.auth.bearer_token` | string | empty | No | Bearer credential sent to the configured Loki push endpoint. |
| `server.logs.remote.loki.auth.password` | string | empty | No | Password used by the configured Loki authentication method. |
| `server.logs.remote.loki.auth.type` | string | `none` | No | Authentication method used for Loki log delivery. |
| `server.logs.remote.loki.auth.username` | string | empty | No | Username used by the configured Loki authentication method. |
| `server.logs.remote.loki.batch_size` | integer | 1000 | No | Maximum number of log entries sent in one Loki batch. |
| `server.logs.remote.loki.enabled` | boolean | false | No | Enables forwarding logs to the configured Loki endpoint. |
| `server.logs.remote.loki.flush_interval` | string | `1s` | No | Maximum interval before queued Loki entries are sent. |
| `server.logs.remote.loki.forward_debug` | boolean | false | No | Includes debug-level entries in Loki forwarding. |
| `server.logs.remote.loki.labels.environment` | string | empty | No | Environment label attached to forwarded Loki entries. |
| `server.logs.remote.loki.labels.service` | string | configured | No | Service label attached to forwarded Loki entries. |
| `server.logs.remote.loki.push_url` | string | empty | No | Loki push API URL receiving forwarded log batches. |
| `server.logs.remote.loki.queue_capacity` | integer | 10000 | No | Maximum number of log entries buffered for Loki delivery. |
| `server.logs.remote.loki.tenant_id` | string | empty | No | Tenant identifier sent with Loki log batches. |
| `server.logs.remote.syslog.address` | string | empty | No | Network address of the remote syslog receiver. |
| `server.logs.remote.syslog.app_name` | string | configured | No | Application name included in remote syslog records. |
| `server.logs.remote.syslog.enabled` | boolean | false | No | Enables forwarding logs to the configured syslog receiver. |
| `server.logs.remote.syslog.facility` | string | `user` | No | Syslog facility assigned to forwarded records. |
| `server.logs.remote.syslog.forward_debug` | boolean | false | No | Includes debug-level entries in remote syslog forwarding. |
| `server.logs.remote.syslog.tls.ca_file` | string | empty | No | CA certificate file used to verify a TLS syslog receiver. |
| `server.logs.remote.syslog.tls.client_cert_file` | string | empty | No | Client certificate presented to a TLS syslog receiver. |
| `server.logs.remote.syslog.tls.client_key_file` | string | empty | No | Private key matching the TLS syslog client certificate. |
| `server.logs.remote.syslog.tls.verify_peer` | boolean | configured | No | Verifies the TLS certificate presented by the syslog receiver. |
| `server.logs.remote.syslog.transport` | string | `udp` | No | Network transport used to send records to the syslog receiver. |
| `server.logs.security.compress` | boolean | false | No | Compresses rotated security log stream files. |
| `server.logs.security.custom` | string | empty | No | Custom rotation configuration for the security log stream. |
| `server.logs.security.enabled` | boolean | false | No | Enables writing the security log stream. |
| `server.logs.security.filename` | string | empty | No | File path used for the security log stream. |
| `server.logs.security.format` | string | `fail2ban` | No | Output format used for the security log stream. |
| `server.logs.security.group` | string | empty | No | Group ownership applied to the security log stream file. |
| `server.logs.security.keep` | string | empty | No | Rotation retention policy for the security log stream. |
| `server.logs.security.rotate` | string | empty | No | Rotation schedule and size policy for the security log stream. |
| `server.logs.server.compress` | boolean | false | No | Compresses rotated server log stream files. |
| `server.logs.server.custom` | string | empty | No | Custom rotation configuration for the server log stream. |
| `server.logs.server.enabled` | boolean | false | No | Enables writing the server log stream. |
| `server.logs.server.filename` | string | empty | No | File path used for the server log stream. |
| `server.logs.server.format` | string | `text` | No | Output format used for the server log stream. |
| `server.logs.server.group` | string | empty | No | Group ownership applied to the server log stream file. |
| `server.logs.server.keep` | string | empty | No | Rotation retention policy for the server log stream. |
| `server.logs.server.rotate` | string | empty | No | Rotation schedule and size policy for the server log stream. |

#### Server Maintenance

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.maintenance.cleanup.disk_threshold` | integer | 90 | No | Disk usage percentage that triggers maintenance cleanup. |
| `server.maintenance.cleanup.log_retention_days` | integer | 7 | No | Age after which rotated log files are removed. |
| `server.maintenance.notify.on_enter` | boolean | true | No | Sends an alert when the server enters maintenance mode. |
| `server.maintenance.notify.on_exit` | boolean | true | No | Sends an alert when the server recovers from maintenance mode. |
| `server.maintenance.self_healing.max_attempts` | integer | 0 | No | Maximum reconnect attempts before maintenance recovery stops; zero means unlimited. |
| `server.maintenance.self_healing.retry_interval` | string | `30s` | No | Delay between automatic reconnect attempts in maintenance mode. |

#### Server Metrics

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.metrics.auth.allow_unauthenticated` | boolean | false | No | Allows metrics requests without an authorization token. |
| `server.metrics.auth.tokens.grafana` | string | generated at first start | No | Bearer token accepted for Grafana metrics requests. |
| `server.metrics.auth.tokens.loki` | string | generated at first start | No | Bearer token accepted for Loki metrics requests. |
| `server.metrics.auth.tokens.prometheus` | string | generated at first start | No | Bearer token accepted for Prometheus metrics requests. |
| `server.metrics.duration_buckets` | list of number | [] | No | Histogram boundaries for request-duration metrics. |
| `server.metrics.enabled` | boolean | true | No | Enables metrics collection and the metrics handler. |
| `server.metrics.include_runtime` | boolean | true | No | IncludeRuntime toggles the go_* Go-runtime metrics. |
| `server.metrics.include_system` | boolean | true | No | IncludeSystem toggles the gopsutil-backed system_* metrics (CPU, memory, disk). |
| `server.metrics.root.enabled` | boolean | true | No | Exposes the metrics handler at the root metrics route. |
| `server.metrics.size_buckets` | list of number | [] | No | Histogram boundaries for response-size metrics. |

#### Server Mode

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.mode` | string | `production` | No | Mode is the persisted operational mode, overridden by MODE and --mode. |

#### Server Notifications

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.notifications.database_error.check_interval` | string | `1m` | No | Interval between database availability checks that can trigger an alert. |
| `server.notifications.database_error.enabled` | boolean | true | No | Enables database outage notifications. |
| `server.notifications.database_error.failures` | integer | 3 | No | Consecutive failed checks required before the database outage alert triggers. |
| `server.notifications.database_error.repeat` | string | `24h` | No | Minimum interval before repeating an unresolved database outage notification. |
| `server.notifications.disk_low.check_interval` | string | `5m` | No | Interval between checks of available disk space. |
| `server.notifications.disk_low.enabled` | boolean | true | No | Enables low-disk-space notifications. |
| `server.notifications.disk_low.repeat` | string | `24h` | No | Minimum interval before repeating an unresolved low-disk notification. |
| `server.notifications.disk_low.threshold_percent` | number | 85 | No | Available-space threshold below which a low-disk notification triggers. |
| `server.notifications.email.events.backup_complete` | boolean | false | No | Sends notification email when the backup complete event occurs. |
| `server.notifications.email.events.backup_failed` | boolean | true | No | Sends notification email when the backup failed event occurs. |
| `server.notifications.email.events.disk_low` | boolean | false | No | Sends notification email when the disk low event occurs. |
| `server.notifications.email.events.maintenance_recovered` | boolean | false | No | Sends notification email when the maintenance recovered event occurs. |
| `server.notifications.email.events.scheduler_error` | boolean | true | No | Sends notification email when the scheduler error event occurs. |
| `server.notifications.email.events.security_alert` | boolean | true | No | Sends notification email when the security alert event occurs. |
| `server.notifications.email.events.shutdown` | boolean | false | No | Sends notification email when the shutdown event occurs. |
| `server.notifications.email.events.ssl_expiring` | boolean | true | No | Sends notification email when the ssl expiring event occurs. |
| `server.notifications.email.events.ssl_renewal_failed` | boolean | true | No | Sends notification email when the ssl renewal failed event occurs. |
| `server.notifications.email.events.ssl_renewed` | boolean | false | No | Sends notification email when the ssl renewed event occurs. |
| `server.notifications.email.events.startup` | boolean | false | No | Sends notification email when the startup event occurs. |
| `server.notifications.email.events.update_available` | boolean | false | No | Sends notification email when the update available event occurs. |
| `server.notifications.email.events.update_failed` | boolean | true | No | Sends notification email when the update failed event occurs. |
| `server.notifications.email.events.update_installed` | boolean | true | No | Sends notification email when the update installed event occurs. |
| `server.notifications.email.events.update_staged` | boolean | true | No | Sends notification email when the update staged event occurs. |
| `server.notifications.email.from.email` | string | empty | No | Address used in the From header of notification emails. |
| `server.notifications.email.from.name` | string | empty | No | Display name used in the From header of notification emails. |
| `server.notifications.email.reply_to` | string | empty | No | ReplyTo backs the `{notification_reply_to}` template variable and the Reply-To header, per AI.md PART 17 "Default Sender" |
| `server.notifications.email.smtp.host` | string | `` | No | SMTP server hostname used to send notification email. |
| `server.notifications.email.smtp.password` | string | empty | No | SMTP authentication password, stored as a secret. |
| `server.notifications.email.smtp.port` | integer | 587 | No | TCP port used to connect to the SMTP server. |
| `server.notifications.email.smtp.tls` | string | configured | No | TLS is one of auto, starttls, tls, none. |
| `server.notifications.email.smtp.username` | string | empty | No | SMTP authentication username. |
| `server.notifications.webui.duration` | integer | 3 | No | Duration is the auto-dismiss time in seconds (0 = manual dismiss). |
| `server.notifications.webui.position` | string | `top-right` | No | Position is one of top-right, top-left, bottom-right, bottom-left. |
| `server.notifications.webui.warning_duration` | integer | 5 | No | Auto-dismiss duration in seconds for warning notifications. |

#### Server Pages

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.pages.contact.captcha` | string | `simple` | No | Captcha provider used to protect the public contact form. |
| `server.pages.contact.captcha_secret_key` | string | `` | No | Secret credential used by the configured contact-form captcha provider. |
| `server.pages.contact.captcha_site_key` | string | `` | No | Public site key rendered by the configured contact-form captcha provider. |
| `server.pages.contact.enabled` | boolean | true | No | Enables the public contact page and its submission handler. |
| `server.pages.contact.success_message` | string | `Thank you for your message. We'll respond soon.` | No | Confirmation text shown after a contact submission succeeds. |
| `server.pages.help.mcp` | string | configured | No | Help content describing the always-on MCP endpoint. |

#### Server Pidfile

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.pidfile` | boolean | true | Yes | Creates a process ID file for the running server. |

#### Server Port

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.port` | string | Random `64xxx` on hosts; `80` in containers | Yes | TCP port on which the HTTP server listens. |

#### Server Privacy

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.privacy.consent.buttons.accept` | string | `Accept` | No | Text displayed on the consent banner accept button. |
| `server.privacy.consent.buttons.decline` | string | `Decline` | No | Text displayed on the consent banner decline button. |
| `server.privacy.consent.message` | string | `In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.` | No | Consent banner text shown when data is not sold or shared. |
| `server.privacy.consent.message_if_sold` | string | `In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.` | No | Consent banner text shown when data may be sold or shared. |
| `server.privacy.consent.policy.text` | string | `Privacy Policy` | No | Link text for the privacy policy on the consent banner. |
| `server.privacy.consent.policy.url` | string | `/server/privacy` | No | Destination URL for the consent banner privacy policy link. |
| `server.privacy.consent.policy.version` | string | `1` | No | Policy version recorded with a visitor consent decision. |
| `server.privacy.consent.preferences_text` | string | `Manage Preferences` | No | Text shown for the consent preferences control. |
| `server.privacy.consent.show_preferences` | boolean | true | No | Shows a control for changing consent preferences. |
| `server.privacy.consent.show_until_acknowledged` | boolean | true | No | Keeps the consent banner visible until the visitor responds. |
| `server.privacy.cookies.analytics.description` | string | `Help us understand how visitors use our site to improve the experience.` | No | Description of the analytics cookie category in the consent interface. |
| `server.privacy.cookies.analytics.description_suffix_not_sold` | string | `Analytics data is anonymized and never sold.` | No | Additional analytics-cookie text shown when data is not sold or shared. |
| `server.privacy.cookies.analytics.description_suffix_sold` | string | `Analytics data may be shared with third parties.` | No | Additional analytics-cookie text shown when data may be sold or shared. |
| `server.privacy.cookies.analytics.enabled` | boolean | true | No | Makes the analytics cookie category available for visitor consent. |
| `server.privacy.cookies.essential.description` | string | `Required for the site to function. Includes the owner cookie, security tokens (CSRF) and the consent cookie itself. The theme and language preferences are NOT essential: they are the separate consent-controlled category below. These cookies are strictly necessary and cannot be disabled.` | No | Description of the required cookie category in the consent interface. |
| `server.privacy.cookies.essential.description_suffix_not_sold` | string | empty | No | Additional required-cookie text shown when data is not sold or shared. |
| `server.privacy.cookies.essential.description_suffix_sold` | string | empty | No | Additional required-cookie text shown when data may be sold or shared. |
| `server.privacy.cookies.essential.enabled` | boolean | true | No | Declares required cookies in the consent interface; required cookies cannot be disabled. |
| `server.privacy.cookies.preferences.description` | string | `Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit.` | No | Description of the preferences cookie category in the consent interface. |
| `server.privacy.cookies.preferences.description_suffix_not_sold` | string | empty | No | Additional preferences-cookie text shown when data is not sold or shared. |
| `server.privacy.cookies.preferences.description_suffix_sold` | string | empty | No | Additional preferences-cookie text shown when data may be sold or shared. |
| `server.privacy.cookies.preferences.enabled` | boolean | true | No | Makes the preferences cookie category available for visitor consent. |
| `server.privacy.data.sharing` | list of PrivacyDataShare | [] | No | Describes categories and recipients of data sharing shown in privacy disclosures. |
| `server.privacy.data.sold` | boolean | false | No | Declares whether visitor data may be sold or shared for value. |
| `server.privacy.data.stored_on_server` | boolean | true | No | Declares whether application data is stored on this server. |
| `server.privacy.retention.deletion_available` | boolean | true | No | Declares whether users can request deletion of their stored data. |
| `server.privacy.retention.export_available` | boolean | true | No | Declares whether users can request an export of their stored data. |
| `server.privacy.third_party.services` | list of PrivacyThirdPartyService | [] | No | Lists third-party services and their disclosed data processing purposes. |

#### Server Rate Limit

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.rate_limit.auth_failures.requests` | integer | 5 | No | Maximum number of failed authentication attempts allowed before rate limiting applies. |
| `server.rate_limit.auth_failures.window` | integer | 900 | No | Window duration in seconds of failed authentication attempts allowed before rate limiting applies. |
| `server.rate_limit.global_burst` | integer | 240 | No | Maximum additional requests admitted by the global rate limiter as a short burst. |
| `server.rate_limit.health.requests` | integer | 120 | No | Maximum number of health endpoint requests allowed before rate limiting applies. |
| `server.rate_limit.health.window` | integer | 60 | No | Window duration in seconds of health endpoint requests allowed before rate limiting applies. |
| `server.rate_limit.read.requests` | integer | 120 | No | Maximum number of read requests allowed before rate limiting applies. |
| `server.rate_limit.read.window` | integer | 60 | No | Window duration in seconds of read requests allowed before rate limiting applies. |
| `server.rate_limit.strict.requests` | integer | 10 | No | Maximum number of sensitive requests allowed before rate limiting applies. |
| `server.rate_limit.strict.window` | integer | 900 | No | Window duration in seconds of sensitive requests allowed before rate limiting applies. |
| `server.rate_limit.write.requests` | integer | 10 | No | Maximum number of write requests allowed before rate limiting applies. |
| `server.rate_limit.write.window` | integer | 60 | No | Window duration in seconds of write requests allowed before rate limiting applies. |

#### Server Restore

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.restore.max_archive_size` | string | `20GB` | No | Maximum size of one operator-supplied restore archive. |
| `server.restore.max_expanded_size` | string | `50GB` | No | Maximum total expanded base and incremental archive size. |
| `server.restore.max_files` | integer | 1000000 | No | Maximum entries in the restore expansion. |
| `server.restore.max_path_length` | integer | 4096 | No | Maximum archive entry path length in bytes. |

#### Server Scheduler

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.scheduler.catch_up_window` | string | `1h` | No | Maximum lateness for a scheduled task to run after its planned time. |
| `server.scheduler.tasks` | map | {} | No | Per-task scheduler configuration keyed by task identifier. |
| `server.scheduler.timezone` | string | `America/New_York` | No | Time zone used to evaluate scheduled task times. |

#### Server Security

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.security.abuse_detection.auto_alert` | boolean | true | No | AutoAlert writes the detection to the audit log so the configured alert transports can pick it up. |
| `server.security.abuse_detection.auto_block_ip` | boolean | true | No | AutoBlockIP adds a temporary block when a flood is detected. |
| `server.security.abuse_detection.enabled` | boolean | true | No | Enables request-abuse detection for the server. |
| `server.security.abuse_detection.request_flood.block_duration` | string | `1h` | No | How long an IP remains blocked after request-flood detection. |
| `server.security.abuse_detection.request_flood.multiplier` | integer | 10 | No | Request-flood trigger multiplier applied to the configured request limit. |
| `server.security.allowlist` | list of AllowlistEntry | [] | No | Allowlist entries bypass blocklists, rate limiting, GeoIP country blocking, and auto-blocking — never CSRF, path security, or TLS. |
| `server.security.blocked_ips` | list of BlockedIPEntry | [] | No | BlockedIPs are permanent, config-file-only blocks |
| `server.security.blocklists.enabled` | boolean | true | No | Enables configured and built-in IP blocklist checks. |
| `server.security.blocklists.extra_sources` | list of BlocklistSource | [] | No | Additional blocklist sources fetched and checked by the server. |
| `server.security.encryption_key` | string | generated at first start | No | EncryptionKey is the canonical at-rest AES-256-GCM key, base64 (standard encoding) of 32 random bytes |
| `server.security.encryption_key_version` | integer | 0 | No | Version number associated with the active at-rest encryption key. |
| `server.security.reports.retention_days` | integer | 365 | No | Number of days security reports are retained before scheduled cleanup. |

#### Server Seo

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.seo.author` | string | empty | No | Author value used in page metadata. |
| `server.seo.canonical` | string | empty | No | Canonical base URL advertised in page metadata. |
| `server.seo.feed.max_items` | integer | 50 | No | Maximum number of entries included in generated feeds. |
| `server.seo.feed.title` | string | empty | No | Title advertised by generated feeds. |
| `server.seo.keywords` | list of string | [] | No | Keywords included in page metadata. |
| `server.seo.meta_tags` | map | {} | No | Additional named metadata entries rendered in page heads. |
| `server.seo.noindex` | boolean | false | No | Adds directives asking search engines not to index the site. |
| `server.seo.og_image` | string | embedded default | No | Default image used in Open Graph page metadata. |
| `server.seo.opengraph.enabled` | boolean | true | No | Enables Open Graph metadata on rendered pages. |
| `server.seo.opengraph.site_name` | string | empty | No | Site name included in Open Graph metadata. |
| `server.seo.opengraph.type` | string | `website` | No | Default Open Graph object type for rendered pages. |
| `server.seo.sitemap.include_images` | boolean | false | No | Includes image references in generated sitemap entries. |
| `server.seo.sitemap.max_urls` | integer | 50000 | No | Maximum number of URLs emitted in the generated sitemap. |
| `server.seo.title_separator` | string | ` - ` | No | Separator placed between page and site titles. |
| `server.seo.twitter.card` | string | `summary_large_image` | No | Default Twitter card type in page metadata. |
| `server.seo.twitter.creator` | string | empty | No | Twitter account credited as the content creator. |
| `server.seo.twitter.enabled` | boolean | true | No | Enables Twitter card metadata on rendered pages. |
| `server.seo.twitter_handle` | string | empty | No | Site Twitter account included in social metadata. |
| `server.seo.verification.baidu` | string | empty | No | Baidu site-verification token rendered in page metadata. |
| `server.seo.verification.bing` | string | empty | No | Bing site-verification token rendered in page metadata. |
| `server.seo.verification.custom` | list of SEOCustomMetaTag | [] | No | Additional custom site-verification metadata entries. |
| `server.seo.verification.facebook` | string | empty | No | Facebook domain-verification token rendered in page metadata. |
| `server.seo.verification.google` | string | empty | No | Google site-verification token rendered in page metadata. |
| `server.seo.verification.pinterest` | string | empty | No | Pinterest site-verification token rendered in page metadata. |
| `server.seo.verification.yandex` | string | empty | No | Yandex site-verification token rendered in page metadata. |

#### Server Ssl

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.ssl.cert` | string | empty | Yes | TLS certificate file served by the HTTPS listener. |
| `server.ssl.enabled` | boolean | false | Yes | Enabled turns on HTTPS/ACME certificate handling for the resolved FQDN |
| `server.ssl.key` | string | empty | Yes | Private key corresponding to the HTTPS listener certificate. |
| `server.ssl.letsencrypt.challenge` | string | `http-01` | No | ACME challenge method used to prove control of configured domains. |
| `server.ssl.letsencrypt.dns_credentials` | map | {} | No | DNSCredentials maps lego environment variable names to encrypted values. |
| `server.ssl.letsencrypt.dns_provider` | string | empty | No | DNSProvider is a lego provider name, such as cloudflare or route53. |
| `server.ssl.letsencrypt.domains` | list of string | resolved FQDN + DOMAIN values | No | Hostnames included in the ACME certificate request. |
| `server.ssl.letsencrypt.email` | string | empty | No | Contact address registered with the ACME certificate authority. |
| `server.ssl.letsencrypt.enabled` | boolean | false | No | Enables automatic ACME certificate issuance and renewal. |
| `server.ssl.letsencrypt.staging` | boolean | false | No | Uses the ACME staging service for certificate testing. |
| `server.ssl.min_version` | string | `TLS1.2` | Yes | Minimum TLS protocol version accepted by the HTTPS listener. |

#### Server Token

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.token` | string | generated at first start | No | Token is the global operator token (adm_ prefix) |

#### Server Tokens

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.tokens.cookie_max_age` | string | `1y` | No | Maximum lifetime of the owner authentication cookie. |
| `server.tokens.idle_purge_days` | integer | 0 | No | Days of inactivity after which an eligible linked token is purged. |
| `server.tokens.max_linked` | integer | 25 | No | Maximum number of active linked API tokens per owner. |

#### Server Tor

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.tor.bandwidth_burst` | string | `2 MB` | Subsystem | BandwidthBurst is the burst allowance ("2 MB") passed to torrc. |
| `server.tor.bandwidth_rate` | string | `1 MB` | Subsystem | BandwidthRate is the sustained rate ("1 MB") passed to torrc. |
| `server.tor.binary` | string | `` | Subsystem | Binary is an explicit path to the `tor` executable |
| `server.tor.bootstrap_timeout` | integer | 180 | Subsystem | BootstrapTimeout is how long to wait for Tor to reach the network, in seconds (30-600), before giving up on this start attempt. |
| `server.tor.circuit_timeout` | integer | 60 | Subsystem | CircuitTimeout is the per-circuit build timeout in seconds (10-300). |
| `server.tor.close_circuit_on_stream_limit` | boolean | true | Subsystem | CloseCircuitOnStreamLimit closes a circuit that exceeds the stream cap rather than silently queueing. |
| `server.tor.contact_email` | string | `` | Subsystem | ContactEmail is the operator address published in the Tor variant of security.txt (AI.md PART 12 "Tor Privacy Rules") |
| `server.tor.expose` | boolean | false | Subsystem | Publishes the Tor onion service address when Tor is available. |
| `server.tor.max_circuits` | integer | 32 | Subsystem | MaxCircuits caps concurrent circuits (1-128). |
| `server.tor.max_monthly_bandwidth` | string | `100 GB` | Subsystem | MaxMonthlyBandwidth is the accounting cap ("100 GB") |
| `server.tor.max_streams_per_circuit` | integer | 100 | Subsystem | MaxStreamsPerCircuit caps streams multiplexed onto one circuit (10-500). |
| `server.tor.num_intro_points` | integer | 3 | Subsystem | NumIntroPoints is the number of introduction points for the v3 hidden service descriptor (3-10). |
| `server.tor.safe_logging` | boolean | true | Subsystem | SafeLogging keeps sensitive strings out of Tor's own log |
| `server.tor.startup_timeout` | integer | 60 | Subsystem | StartupTimeout bounds Tor's control-port startup wait, in seconds (10-300). |
| `server.tor.use_network` | boolean | false | Subsystem | UseNetwork makes the server build an outbound SOCKS dialer through its own Tor instance |
| `server.tor.virtual_port` | integer | 80 | Subsystem | VirtualPort is the port the .onion address is published on |

#### Server Tracking

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.tracking.id` | string | empty | No | Identifier sent to the configured analytics or tracking provider. |
| `server.tracking.type` | string | empty | No | Analytics or tracking integration selected for page instrumentation. |
| `server.tracking.url` | string | empty | No | Endpoint URL used by the configured tracking integration. |

#### Server Trusted Proxies

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.trusted_proxies.additional` | list of string | [] | No | Additional trusted proxy addresses or networks used to resolve client IPs. |

#### Server URL Detection

```yaml
server:
  url_detection:
    learning: true
    min_samples: 3
    sample_window: 5m
    log_changes: true
    live_reload: true
```

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.url_detection.learning` | boolean | true | No | Learns request hosts only from configured or built-in trusted proxies. |
| `server.url_detection.min_samples` | integer | 3 | No | Minimum trusted-proxy requests before learned hosts count toward wildcard inference. |
| `server.url_detection.sample_window` | duration | 5m | No | Window used to expire URL-detection samples. |
| `server.url_detection.log_changes` | boolean | true | No | Logs detected host, protocol, and wildcard changes. |
| `server.url_detection.live_reload` | boolean | true | No | Applies learned URL and CORS state without restarting the server. |

Explicit `DOMAIN` entries are not samples. Two or more entries skip request
learning and infer a wildcard immediately when they share a base domain. A
single entry remains the primary host and can learn its subdomains from
trusted-proxy requests.

#### Server Update

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `server.update.auto_install` | boolean | false | No | AutoInstall lets the update_check task run the full `--update yes` flow |
| `server.update.branch` | string | empty | No | Branch is the release channel: stable / beta / devel. |
| `server.update.cli_min_version` | string | unset (no minimum) | No | CLIMinVersion is the minimum accepted CLI version returned by autodiscover. |
| `server.update.defer_days` | integer | 0 | No | DeferDays (0-365) is the age a release must reach before the update_check task considers it |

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
| `web.security.report_url` | string | `https://github.com/apimgr/shortner/security/advisories/new` | No | ReportURL is the primary reporting channel: the repository's private vulnerability reporting form |

#### Web Ui

| Key | Type | Default | Restart | Meaning |
|-----|------|---------|---------|---------|
| `web.ui.accent` | string | empty | No | Accent color used by the web interface theme. |
| `web.ui.theme` | string | empty | No | Default visual theme selected for the web interface. |
