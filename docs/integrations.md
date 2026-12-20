# Integrations

This page covers the external systems `qurvynex` talks to, the discovery
and protocol surfaces it exposes, and the ones it deliberately does not.
Routes are shown relative to the deployment origin. Replace `YOUR_SERVER`
with the server's public domain in deployment-specific examples.

## Summary

| Surface | Status |
|---------|--------|
| Prometheus / Grafana metrics | Available, token-gated |
| Remote Loki and syslog log delivery | Optional, disabled by default |
| GeoIP database | Available, local lookups only |
| SMTP email notifications | Available, auto-detected |
| GitHub Releases (self-update) | Available |
| CLI update discovery and binary downloads | Available when CLI builds are colocated with the server binary |
| Reverse proxies | Supported |
| `robots.txt`, `security.txt`, `llms.txt` | Served |
| Atom and RSS feeds | Served at `/feed.xml` and `/rss.xml` |
| WebFinger, OpenID configuration, app association, MTA-STS | Optional; routes return `404` unless the matching feature is defined |
| Browser reporting (CSP, NEL) | Available |
| Role-based webhooks | Available for operator events and contact/security reports |
| Federation, OAuth/OIDC provider, machine identity | **None. Not implemented.** |
| Swagger / OpenAPI / GraphQL | Available at `/server/docs/swagger`, `/server/docs/graphql`, `/api/swagger`, and `/api/graphql` |
| Tor v3 hidden service | Enabled by default when a Tor binary is detected; configurable with `server.tor.enabled` |
| I2P eepsite | On by default in containers; opt-in on bare metal and virtual machines; needs i2pd or a SAM provider |
| PGP key management | Available through the maintenance CLI |

## Metrics

Prometheus-format metrics and a Grafana-oriented JSON view are served from:

```
/server/metrics
/server/metrics/prometheus
/server/metrics/grafana
```

with identical handlers mirrored at `/api/metrics[/{service}]`,
`/api/{api_version}/server/metrics[/{service}]`, and — when
`metrics.root.enabled` is on — `/metrics`. None of the
aliases is a redirect.

The importable Grafana 12 dashboard uses schema version 42 and a Prometheus
datasource template variable. It includes HTTP, database, cache, system,
scheduler, remote log delivery, and shortener business panels for total links,
links created in 24 hours, and clicks in 24 hours.

## Remote log delivery

Remote Loki and syslog sinks are independently optional and disabled by
default. Local files remain canonical. Each sink uses a bounded asynchronous
queue, so network delivery does not delay requests. Queue overflow drops the
newest event, increments `qurvynex_remote_log_dropped_events_total`, and
writes a rate-limited warning locally. Transient failures use bounded
exponential retries. Credentials and configured secrets are redacted before
forwarding. Access, server, error, audit, and security events are forwarded.
Debug events are forwarded only when that sink's `forward_debug` is true;
Loki and syslog are independent, and the setting does not enable debug logging.

Loki sends JSON batches to a complete push URL ending in
`/loki/api/v1/push`. Labels are limited to configured service and environment
plus the event level. Tenant IDs use `X-Scope-OrgID`; bearer and Basic
credentials live in `secrets.yml`, never in the URL. HTTPS is recommended;
HTTP should be used only on a trusted network.

`GET /server/metrics/loki` reports only the local delivery status. It uses the
Loki metrics bearer token (or the explicitly enabled firewalled unauthenticated
mode) and returns `enabled`, `state`, `queue_depth`, `last_success_at`, and
`last_failure_code`. The versioned API and unversioned `/api/metrics/loki`
aliases use the same status handler; `/metrics/loki` is available when root
metrics aliases are enabled. The response contains no log lines, destination,
tenant ID, credentials, or raw error text.

Syslog sends RFC 5424 messages using UDP, octet-counted TCP, or TLS over TCP.
TLS verifies the peer by default, requires TLS 1.2 or newer, and can use a
custom CA and mutual TLS. Referenced TLS files live under
`{config_dir}/ssl/`; backups include them and restore them to the same paths.
The private client key is mode `0600`. The syslog TLS private key stays on
this server; configuring an external database or cache does not transfer it.

### Authentication

Each service has its own bearer token, configured separately:

```yaml
metrics:
  enabled: true
  auth:
    allow_unauthenticated: false
    tokens:
      prometheus: "..."
      grafana: "..."
      loki: "..."
```

The token must be in the `Authorization` header. The `?token=` query
fallback that other endpoints accept is deliberately not honored here, so
a scrape URL in a config file does not carry the credential. Comparison is
constant-time. A service with no configured token returns `403`; a wrong
token returns `401`.

`allow_unauthenticated` exists only for a fully firewalled deployment.
Leave it off.

### Prometheus scrape config

```yaml
scrape_configs:
  - job_name: qurvynex
    metrics_path: /server/metrics/prometheus
    authorization:
      credentials: "your-prometheus-token"
    static_configs:
      - targets: ["your-server.example:8090"]
```

### What is exported

All metrics carry the `qurvynex_` prefix.

| Family | Covers |
|--------|--------|
| HTTP | Request counts, latency histograms, response sizes, status codes |
| Database | Connection pool state, query latency |
| Scheduler | Task runs, failures, durations |
| System | CPU, memory, disk — when `include_system` is on |
| Go runtime | Goroutines, GC, heap — when `include_runtime` is on |
| Remote logging | Dropped events by Loki or syslog sink |

Histogram buckets for durations and sizes are configurable via
`metrics.duration_buckets` and `metrics.size_buckets`.

Business gauges cover total links, links created and clicked in 24 hours,
and active API tokens. The required `owner_tokens_active` gauge is always
emitted for `primary` and `linked` token kinds, including zero values before
an owner is issued. Tor circuit and request gauges are collected when Tor is
configured. Cache metrics cover rate-limit counter hits and misses,
evictions, item count, and bytes. Redis and Valkey report size only when a
cache prefix scopes the keys; the in-process limiter reports its active
counter state. I2P metrics are not defined by the current AI.md contract.

## GeoIP

GeoIP enriches click analytics with a country and region. Operator policy can
also block request countries or restrict selected public content IDs.

```yaml
geoip:
  deny_countries: []
  allow_countries: []
  unknown_behavior: allow
  tor_behavior: allow
  presets: {}
  content_restrictions: {}
```

Databases are `.mmdb` files downloaded from the `latest` GitHub release assets
of sapics/ip-location-db. The server does not use the upstream `.sha256` files;
it validates the MMDB type, metadata, and a known public-address lookup before
atomically replacing a database. A failed or invalid update retains the last
good file and marks that dataset degraded; with no valid file, GeoIP remains
unavailable and the rest of the server continues. The built-in `geoip_update`
task retries weekly. The MMDB `build_epoch` identifies each database build,
and `.last_updated` records a successful refresh time.

ASN and country databases use PDDL public routing and network data from
ip-location-db. City databases use DB-IP data under CC BY 4.0. The required
DB-IP attribution appears on the
instance's About page and in `LICENSE.md`; the license file also records each
database's source, license, build-version field, retrieval record, and the fact
that the downloaded content is not modified.

All lookups are local. **No visitor IP is ever sent to a third party.**
Lookups fail open: if a database is missing or an address is not found,
the request proceeds and the country and region fields are simply omitted.

Country blocking should be treated as a coarse risk signal, not as an
access-control boundary — it is trivially bypassed with a VPN.

## Email and SMTP

`qurvynex` sends operational notifications by SMTP. There is nothing to
configure in the common case.

```yaml
notify:
  email:
    smtp_host: ""
    smtp_port: 587
    smtp_username: ""
    smtp_password: ""
    smtp_tls: "auto"
    from_name: ""
    from_email: ""
    reply_to: ""
```

### Auto-detection

With `host` empty the server probes for a relay at startup, in priority
order:

1. The loopback address — a relay on the same machine
2. `172.17.0.1` — the Docker bridge gateway
3. The default gateway address (Linux)
4. The detected FQDN
5. The last validated public IPv4 address from the scheduled external IP lookup
6. `mail.{fqdn}`
7. `smtp.{fqdn}`

Each candidate is tried on ports 25, 465, and 587 in that order, and the
first successful EHLO handshake wins. The endpoint stays in memory for the
current process and is not written to configuration; detection repeats on
restart.

With `host` set explicitly, that server is tested at startup instead. If
the test fails, email is disabled gracefully and the server still starts.

### No SMTP means no email

Email is available only after the configured or detected endpoint passes
its startup SMTP handshake. A send can still fail after that check; callers
receive the delivery error. Messages are not queued, persisted, retried, or
logged as "would have sent".

### TLS modes

| Value | Behavior |
|-------|----------|
| `auto` | Negotiate the best available (default) |
| `starttls` | Require STARTTLS |
| `tls` | Implicit TLS from connect |
| `none` | Plaintext |

### First-run environment initialization

`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`,
`SMTP_FROM_NAME`, and `SMTP_FROM_EMAIL` seed the corresponding settings on
the first run only. `SMTP_PASSWORD` is stored in `secrets.yml`; the other
values are stored in `server.yml`. Changing these variables later does not
change the saved configuration. See [Configuration](configuration.md#environment-variables)
for the complete precedence and initialization rules.

### Events and templates

Email event switches use flat keys such as `notify.email.events_startup` and
`notify.email.events_backup_failed`; see the complete list in the
[configuration reference](configuration.md#notifications). The operator-
triggered `test` command sends a test message and has no configuration key.
The `database_error` notification has its own enable, failure threshold,
check interval, and repeat settings under `notify.database_error`.

Defaults are conservative — failures notify, successes mostly do not.

Templates use a simple wire format: a `Subject:` line, a `---` separator,
then the body, with `{variable}` substitution. Custom templates go in
`{config_dir}/template/email/{event}.tmpl` and override the embedded
defaults; they reload live, and deleting one restores the default.

Manage them with the `email` subcommand — see
[CLI Reference](cli.md#email).

Messages are RFC 5322 and are built with explicit guards against CRLF
header injection and dot-stuffing errors.

!!! note
    `ssl_renewed` is emitted after autocert renews a certificate and the
    app-managed certificate copy is saved. Initial certificate issuance
    does not count as a renewal.

### Report form relay

The private report form accepts abuse, DMCA, and privacy reports after a
server-rendered review and confirmation step. Abuse and DMCA reports route to
the abuse recipient; privacy requests route to the DPO recipient. Each falls
back to the general recipient and then the administrator recipient. Delivery
is best-effort and never queued; a failure to send does not fail the
submission. Security reports use their dedicated encrypted reporting flow.

## Self-Update via GitHub Releases

The updater queries the GitHub Releases API for `apimgr/qurvynex`,
selecting from the `stable`, `beta`, or `devel` channel. The downloaded
artifact's SHA-256 is verified against the release's `sha256.txt` before
anything is replaced. The asset size must match the release metadata and may
not exceed 512 MiB; staged release metadata is limited to 4 KiB. Scheduled
automatic updates are staged by the service user; root independently retrieves
the official size and checksum before applying them on restart. User-mode
servers and Windows services only notify operators with the manual command.
See [CLI Reference](cli.md#update).

Other outbound connections include GeoIP database downloads, ACME
issuance, GitHub release checks, Tor bootstrap, and configured SMTP
delivery.

## Reverse Proxies

Terminate TLS at a proxy if you are not using the built-in ACME support.
Then declare the proxy so client IPs resolve correctly:

```yaml
proxy:
  trusted:
    - "203.0.113.10"
    - "10.20.0.0/16"
```

Private ranges are always trusted; you only need to add public addresses.
Without this, rate limiting, GeoIP, and click analytics all see the
proxy's address instead of the visitor's. Configured hostnames are resolved
again every five minutes, so proxy address changes take effect without a
server restart.

### nginx

The example uses the private hostname `qurvynex.internal` as the upstream.
Configure that name so the reverse proxy can reach the server; it is not the
public URL clients use.

```nginx
location / {
  proxy_pass http://qurvynex.internal:8090;
  proxy_set_header Host $host;
  proxy_set_header X-Real-IP $remote_addr;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto $scheme;
}
```

`X-Forwarded-Proto` matters: HSTS is only sent when the request is
recognized as HTTPS.

### Caddy

```
your-server.example {
  reverse_proxy qurvynex.internal:8090
}
```

## Browser Reporting Endpoints

Modern browsers post structured reports to:

```
POST /api/{api_version}/server/reports/{name}
```

The accepted `{name}` values are `csp`, `nel`, and `default`; reporting
headers use the corresponding concrete URL.

These are unauthenticated because the browser sends them. Accepted reports
return `204` with an empty body; requests over either per-IP weighted limit
return `429` with `Retry-After`. Every attempt counts toward both limits,
and no submitted content is echoed.

Network Error Logging is enabled by default with a 30-day max age and full
sampling; both are tunable under `web.headers.nel`.

## Discovery Files

| Path | Default | Content |
|------|:-------:|---------|
| `/robots.txt` | on | Generated from `web.robots.allow` and `web.robots.deny` |
| `/.well-known/security.txt` | on | RFC 9116: contact, policy, expiry, preferred languages, keyservers |
| `/.well-known/pgp-key.asc` | routed | The PGP public key, or `404` when none exists |
| `/llms.txt`, `/.well-known/llms.txt` | on | AI-agent-oriented description of the service |

`llms.txt` is always served. Its generated content is controlled by `web.llms.include_endpoints` and
`web.llms.include_schemas`, plus up to ten `custom_sections` entries in
`{title, content}` form. Titles are 1–80 characters and content is Markdown
up to 4096 characters. HTML is escaped; links may target HTTPS or relative
paths. Invalid entries are skipped with one warning.

## Optional Well-Known Endpoints

Optional standards endpoints exist only when the matching product feature,
platform integration, or mail/domain ownership is defined for the project.
There are no enable/disable settings for these routes; this project does not
define the following integrations, so these paths return `404`.

| Path | Required feature |
|------|------------------|
| `/.well-known/webfinger` | Published account identities or federation |
| `/.well-known/openid-configuration` | This project acts as an OIDC provider |
| `/.well-known/assetlinks.json` | Android app links or native credential association |
| `/.well-known/apple-app-site-association` | Apple universal links or web credentials |
| `/.well-known/mta-sts.txt` | Inbound mail policy owned by the served domain |

The namespace is allowlist-only: unimplemented paths return `404`, never a
redirect or generic file response.

This project does not implement OAuth or OIDC discovery. An external
identity provider must serve its own metadata endpoint.

## Webhooks

Outbound webhooks use flat role keys such as
`contact.admin.webhooks_telegram` and `contact.security.webhooks_generic`.
Each configured endpoint has a corresponding generated
`contact.{role}.webhooks_{transport}_secret` key. Supported adapters
are Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and generic HTTPS
JSON. Events include operator notifications and accepted contact/security
reports; shortened-link creation and click events are not emitted.

Every request carries an HMAC-SHA256 `X-Webhook-Signature`, an
`X-Webhook-Timestamp`, a stable retry `X-Webhook-ID`, the event name, and a
project/version user agent. Configure each generated per-endpoint signing
secret from `secrets.yml` at the receiver. Failed deliveries retry after
1 minute, 5 minutes, 15 minutes, 1 hour, 6 hours, and 24 hours, then log a
redacted failure without exposing endpoint URLs or payload contents. Failure
logs are limited to one line per role and transport per minute.

Pushover priorities are 0 for info/warning and 1 for critical. Gotify uses 2,
5, and 8 for info, warning, and critical. Security report webhooks contain
only tracking ID, severity, component, and operator review instructions;
full report content and reporter contact details are never sent by webhook.

## Integrations Not Yet Implemented

Stated explicitly so they are not assumed:

- **No federation.** No ActivityPub, no Matrix, no cross-instance
  protocol.
- **No OAuth or OIDC**, as provider or as client. There are no user
  accounts to authenticate.
- **No machine or agent identity framework** beyond bearer tokens.
- **OpenAPI and GraphQL** are available through the API documentation pages
  and the versioned and current-version API endpoints. GraphQL is read-only.
- **MCP endpoint and help page** expose eligible API operations as tools over
  Streamable HTTP, reuse API Bearer tokens, and are documented at
  `/server/help/mcp`.
- **Cache scope.** Redis and Valkey provide shared atomic rate-limit
  counters. General page, API-response, GeoIP, and blocklist caching is
  not implemented as a shared cache feature. IP and domain blocklist feeds
  are loaded into the blocklist manager and checked by request middleware;
  their feed files use independent atomic refresh and freshness handling.
- **Optional third-party analytics** require an operator-configured provider
  and visitor consent. Tracking is omitted on Tor and I2P. The service does
  not send telemetry.

## Progressive Web App

The server serves an embedded manifest at `/manifest.json` and a root-scoped
service worker at `/sw.js`. The worker synthesizes its offline document from
translated strings stored by the first page load; there is no static
`/offline.html` route or asset.
Service workers require HTTPS in browsers. The install prompt and iOS install
instructions appear in the page body's install section, never in the header or
footer. The user-confirmed update prompt and online/offline indicator also
enhance the pages. The worker caches version-stamped static assets and only
HTML navigations explicitly marked `X-Offline-Cache: public`. The current
public-page set is the link list and stats pages, security information and
acknowledgments, and the DPO contact page. Eligible responses remain
`Cache-Control: no-store` and include `Vary: Cookie, Accept-Language`; the
response also carries an opaque theme/language/consent variant. The page posts
that variant to the worker on each online load; the worker stores each page
under a synthetic `/__offline/{variant}{path}{query}` key because it cannot
read the browser's Cookie header and Cache API `Vary` matching cannot separate
those cookie variants. A cache miss for a different variant shows the
synthesized offline page. Authenticated pages, pages with their own forms,
and other personalized pages stay network-only. A later private response
removes all cached variants of that URL, and API responses are always
network-only.
Background Sync is not implemented because this product has no offline
actions to replay. GeoIP is implemented for country enrichment and optional
country blocking as described above.

## Tor and I2P

Tor is enabled by default when a Tor executable is available; set
`server.tor.enabled: false` to keep it stopped. The server manages a v3
hidden service and serves it over HTTP on the dedicated `.onion` address.
Install Tor separately; the built-in manager does not turn the service into
a Tor relay or exit node.

The maintenance CLI controls Tor through loopback-only internal endpoints.
These endpoints are absent from the public API and feature listings. Mutating
operations require the server to be running; vanity searches run as
background jobs in the server and can be cancelled or inspected through the
CLI.

Publishing either overlay address through `/api/autodiscover` is disabled
by default. Set `server.tor.expose: true` or `server.i2p.expose: true` to
advertise the corresponding address; enabling the overlay alone does not
publish it.

I2P support is off by default on bare metal and VMs, and on by default in
containers. The binary computes that default; the Docker image does not set
`I2P_ENABLED`. On first run, `I2P_ENABLED` seeds `i2p.enabled` only
when no explicit value is configured. It is ignored on later starts; change
the saved `i2p.enabled` setting instead; there is no `--i2p` runtime
flag.
The server can use a managed `i2pd` process or an external SAMv3 bridge. Its
`.b32.i2p` address is served over HTTP.

Both overlays have health checks and scheduler tasks. Metrics for overlay
state remain unpopulated.
