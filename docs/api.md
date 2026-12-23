# API Reference

Endpoint references use relative paths. For a runnable request, replace the
`https://YOUR_SERVER` origin with the public URL of your deployment.

The REST API is the primary interface; the web interface uses the same
server-side operations. CORS follows `web.cors`: the default `*` permits all
origins without credentials and ignores `DOMAIN` and learned proxy origins.
List policies combine explicit origins and `fqdn` or `remote` with every
`DOMAIN` host and trusted-proxy learned origin; credentialed responses are
returned only for a matching list origin. An empty value disables CORS.
Requests without an `Origin` header do not receive CORS headers.

The version prefix is `/api/{api_version}`, which is `/api/v1` by default
and is configurable via `server.api_version`.
The versioned API root returns the same discovery envelope as
`/api/autodiscover`; a trailing slash redirects to the slash-free root.
GraphQL also exposes the slash-free discovery route as
`versionedAPIRoot(apiVersion: "v1")`; the trailing-slash redirect is not a
GraphQL field.

Guest preferences are cookie-only and need no account. The web page at
`/server/preferences` saves appearance, language, consent, and CCPA choices.
`/server/privacy#cookie-preferences` provides the same granular consent form
without JavaScript. Its `POST /server/consent` action accepts `accept`,
`decline`, or `save`; `save` reads the optional
`consent_preferences=on` and `consent_analytics=on` fields.
`/server/preferences/sync` displays a shareable URL and short code and accepts
an import by normal form POST; `/server/preferences/sync/import` applies a
shared link. The API mirrors are `GET /api/{api_version}/server/preferences`
and `POST /api/{api_version}/server/preferences` for snapshots and partial
updates, plus `GET /api/{api_version}/server/preferences/sync` for export and
`GET /api/{api_version}/server/preferences/sync/import` for import. Sync data
contains only theme, language, and documented application preference
cookies; consent, build stamps, and credentials are excluded. Imports are
additive and never clear settings that are absent from the link.

`GET /api/{api_version}/homepage` returns the localized
homepage contract: `title`, `description`, `actions`, and `sections`. A
section contains either linked `items` or a functional `component`; the
short-link creation form is rendered as the `Short link creation` component.
The same validated and localized model drives `/`.

Interactive API pages are available at `/server/docs/swagger` and
`/server/docs/graphql`. OpenAPI JSON is served directly from
`/api/{api_version}/server/swagger` (also `/api/swagger`). The read-only
GraphQL endpoint accepts POST requests and read-only GET queries at
`/api/{api_version}/server/graphql` and its alias
`/api/graphql`. GET accepts `query` and optional `variables`
and `operationName` parameters.

The Streamable HTTP MCP endpoint is available at
`/api/{api_version}/server/mcp`, `/api/mcp`, and `/mcp`. It reuses API Bearer
tokens (required on every request) and exposes permitted OpenAPI operations
as tools through the same API middleware and ownership checks. It implements
protocol revision `2026-07-28`; OAuth is not implemented. See the server's
`/server/help/mcp` page for client setup and the live public tool list.

GraphQL exposes one typed query field for each eligible public read. Internal,
authenticated, binary, cookie-writing, cookie-personalized, stateful, document,
compatibility, and redirect-only reads are excluded; health aliases share the single
`health` field. Other field names come from the OpenAPI operation IDs with a
leading `get`, `list`, `read`, or
`fetch` removed. Path and query parameters become typed arguments, dynamic-key
maps become sorted `{ key, value }` entry lists, and REST-backed fields return
the `data` payload without the REST success envelope.
For example:

```graphql
{
  links(apiVersion: "v1", limit: 10, page: 1) {
    data { shortCode shortUrl destinationUrl }
  }
  health(apiVersion: "v1") {
    status
    checks { name status message }
    stats { name value }
  }
}
```

The schema has no mutation fields. REST failures appear as GraphQL errors
with the REST code and HTTP status in `extensions`. GraphQL requests are limited to 100
field and fragment-spread nodes; use REST for create, update, and delete
operations.

## OpenAPI response contracts

The generated OpenAPI document includes concrete request and response
schemas for link creation, listing, lookup, updates, and statistics; health
checks; CLI autodiscovery; preferences; token management; and GraphQL
requests. Link creation returns HTTP `201`; link updates return `200`; and
accepted browser reports return `204` while rate-limited reports return
`429`. The list-links operation documents
its `page` and `limit` query parameters. Metrics responses are documented
as plain text, and CLI binary downloads as octet streams. Successful
responses that use the API envelope are described with their operation
specific `data` shape. Report endpoints document both legacy
`application/csp-report` and modern `application/reports+json` payloads,
including their object and array forms.

The route annotations cover API, CLI binary, report, link, and metrics routes.
The generated OpenAPI superset excludes internal routes and retains API routes
with operator or service authentication marked `x-listed: false`; the served
document and Swagger UI remove those operations and routes disabled for this
run. GraphQL
derives public read fields and excludes internal, authenticated, binary,
state-changing GET, cookie-personalized, stateful, document, and redirect-only
routes. Dynamic-key
maps are represented as sorted `{ key, value }` entry lists; their values
follow the OpenAPI value schema, and
unconstrained JSON values use a recursively typed `JSONValue` object rather
than a GraphQL JSON scalar.
`src/swagger/openapi.json` and
`src/graphql/schema.graphql` are committed generated snapshots embedded by the
binary. Builds, tests, and provider workflows generate candidates under
`$PROJECT_TMP_DIR/runs/{run-id}/generated-api/` and compare them with the
snapshots using `cmp`; drift fails without changing the checkout. For an
intentional API change, generate candidates inside `casjaysdev/go:latest`,
review them, and promote them to the snapshot paths in the same change:

```bash
set -e
mkdir -p "$PROJECT_TMP_DIR/runs"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/qurvynex-XXXXXX")
trap 'if [ -d "$RUN_DIR" ]; then rm -r -- "$RUN_DIR"; fi' EXIT
go run ./src/api-spec-gen --output-dir "$RUN_DIR/generated-api"
cp -- "$RUN_DIR/generated-api/openapi.json" src/swagger/openapi.json
cp -- "$RUN_DIR/generated-api/schema.graphql" src/graphql/schema.graphql
go run ./src/api-spec-check
rm -r -- "$RUN_DIR"
```

The OpenAPI endpoint
serves the embedded JSON with the request's resolved server URL, and the
GraphQL page renders the embedded SDL schema and query inventory.
Both documentation pages link a generated, page-specific theme stylesheet
from the shared Go palette. The stylesheet follows the selected dark, light,
or automatic theme and is fetched with an ETag; the service worker caches it
network-first under its content-versioned URL.
Some flexible payloads and failure responses remain generic, and several
operations can use more useful response examples.
Swagger lists every annotated operation and provides browser controls to
inspect parameters, send requests, and view responses; JavaScript enhances
the page while the server-rendered inventory and JSON link remain available
without it. The GraphQL page lists fields from the generated schema and
accepts query, operation name, and JSON variables in either its enhanced
form or a standard form submission. The versioned GraphQL endpoint also
accepts GET requests with `query` and optional JSON `variables` and
`operationName` parameters; omitting `query` returns a short usage message
for the no-JavaScript endpoint link. The enhanced form can send an optional
API token in the `Authorization` header; tokens are not persisted by the
page. Inspect the live generated document for the operations currently
available on a server.

## Authentication

Most endpoints need no credentials. Editing or deleting a link requires a
valid primary or linked `own_` token for its owner, or the `adm_` operator
token from `secrets.yml`. A newly created anonymous owner receives a
primary `owner_token`; later resources created with that token belong to
the same owner and do not return another token. Metrics credentials use
the `mtr_` prefix.

Every `GET` route also accepts `HEAD`. It uses the same route, authentication,
status, and representation headers as `GET`, with no response body. `HEAD`
does not issue or rotate tokens, refresh cookies, or trigger build-cache purge
behavior. CORS and `Allow` method lists include `HEAD` wherever `GET` is
available.

A token may be supplied through any of the following, checked in order,
first found wins:

1. `Authorization: Bearer {token}`
2. `Authorization: {token}` (raw, without the `Bearer` prefix)
3. `X-API-Key: {token}`
4. `API-Key: {token}`
5. `X-Auth-Token: {token}`
6. `X-Access-Token: {token}`
7. `X-Token: {token}`
8. `Token: {token}`
9. `?token={token}` in the query string

Token management is available in the browser at `/server/preferences/tokens`.
When no valid owner cookie is present, `POST /server/preferences/token/create`
issues a primary token and redirects back to the page; restore accepts a
primary token through `POST /server/preferences/token/restore`.
The page's ordinary `GET` only lists masked tokens; explicit POST actions
reveal, rotate, create, or revoke tokens. A reveal is shown for that page load
and becomes masked again on the next ordinary visit. The owner token is never
stored in JavaScript-readable browser storage. Primary revoke deletes the
owner, its linked tokens, and its resources.

The same restore form also accepts the operator credential from
`secrets.yml`. It is validated against the configured secret and grants the
operator's global web authority through the HttpOnly owner cookie; the raw
operator credential is never inserted into `api_tokens`. The token page shows
only a masked synthetic operator identity and permits linked-token management
for that identity. It never reveals, rotates, or revokes `server.token`.

The API mirrors primary-token issue and revoke at
`POST /api/{api_version}/server/preferences/tokens/primary` and
`DELETE /api/{api_version}/server/preferences/tokens/primary`. Issuing is
public and returns the token object plus the raw `owner_token` once in the
JSON response. Revoking requires the primary token and returns
`data: {"tokens": n, "resources": m}`. Neither route accepts cookies.
Linked-token actions remain under
`/api/{api_version}/server/preferences/tokens` and require the primary token.

Linked-token management uses UUID token IDs and the JSON contracts in
AI.md PART 8: list returns `primary`, `linked`, and `max_linked`; create
accepts `scope` (`read` or `read-write`, default `read-write`) and `expires`
or `expires_on`, and returns `201` with the token object and its one-time
`linked_token`. Reveal and rotate return the token object plus
`linked_token`; update returns the masked token object; revoke returns its
UUID and `status: "revoked"`. Primary-only management rejects linked-token
credentials with `403`. A `read` token can list and read its owner's links;
link creation, updates, and deletion require `read-write` and answer `403`
with `WWW-Authenticate: Bearer error="insufficient_scope"` otherwise.

Tokens use a prefix plus 32 base62 characters and are looked up by SHA-256
hash. An encrypted owner-token copy is retained for the owner's explicit
reveal action. Token objects use `id`, `name`, `kind`, `scope`,
`token_masked`, `created_at`, nullable `last_used_at` and `expires_at`, and
`status`. Raw tokens are never included in list responses or logs. API routes
accept credentials from headers only; owner cookies are used only by web
forms.

## Content Negotiation

API routes can answer in JSON or plain text; frontend routes return HTML.
The format is chosen in this order:

1. **API `.txt` suffix** forces plain text. There is no `.json` API suffix;
   JSON is the default.
2. **`Accept` header** — explicit `application/json` selects JSON,
   `text/html` selects the browser representation where one exists, and
   `text/plain` selects text. An explicit `Accept` header takes priority over
   client detection.
3. **User-Agent** — non-interactive HTTP tools (`curl`, `wget`, `httpie`,
   common HTTP libraries) get text. An empty or missing User-Agent uses the
   browser/API default. The interactive
   `qurvynex-cli` gets JSON; browser clients get JSON from API routes and
   HTML from frontend routes. Text browsers receive no-JavaScript HTML.

So `curl` gets readable text without flags, while an ordinary browser gets
HTML from frontend routes and JSON from API routes.

## Response Envelope

Successful API responses wrap their payload:

```json
{
  "ok": true,
  "data": { }
}
```

Errors use the same flat envelope:

```json
{
  "ok": false,
  "error": "VALIDATION_FAILED",
  "message": "Human-readable message"
}
```

Health endpoints return their object directly, without the envelope. The
link list endpoint returns a `data` array alongside a `pagination` object.
Text API responses use `OK: {message}` / `ERROR: {code}: {message}` and end
with one newline; health text keeps its dedicated flat `key: value` format.

## Links

### Create a link

```
POST /api/v1/links
```

```json
{
  "url": "https://example.com/a/very/long/path",
  "slug": "my-link",
  "expires_at": "2026-02-15T10:30:00Z"
}
```

| Field | Required | Notes |
|-------|:--------:|-------|
| `url` | yes | The destination. Validated server-side. |
| `slug` | no | Custom short code, 3–20 characters, lowercase alphanumeric and hyphens. Uppercase input is normalized to lowercase and checked against a reserved-name list. |
| `expires_at` | no | RFC 3339 timestamp. Omit for a link that never expires. |

Without a `slug`, a random 6-character lowercase alphanumeric code is
generated from 36 characters, for 36⁶ possible codes. Reserved route names
are excluded from generation as well as custom-slug registration.

Response:

```json
{
  "ok": true,
  "data": {
    "short_code": "abc123",
    "short_url": "https://example.com/abc123",
    "destination_url": "https://example.com/a/very/long/path",
    "created_at": "2026-01-15T10:30:00Z",
    "expires_at": null,
    "click_count": 0,
    "owner_token": "own_..."
  }
}
```

`owner_token` is present only when the request created a new anonymous
owner. Save it to restore that owner's browser identity. It remains
viewable, masked by default, on `/server/preferences/tokens`.

### Get a link

```
GET /api/v1/links/{slug}
```

Returns the same object without `owner_token`. No authentication.

### List all links

```
GET /api/v1/links?q=article&expiry=active&sort=clicks&page=1&limit=50
```

`q` searches case-insensitively within the short code and destination URL
(maximum 256 characters). `expiry` accepts `active`, `expired`, or `never`;
omitting it includes every link. `sort` accepts `newest` (the default),
`oldest`, `clicks`, or `slug`. `page` defaults to 1 and `limit` defaults to
250, with a maximum of 250. Invalid filter and sort values fall back to the
unfiltered, newest-first defaults.

```json
{
  "data": [
    {
      "short_code": "abc123",
      "short_url": "https://example.com/abc123",
      "destination_url": "https://example.com/a/very/long/path",
      "created_at": "2026-01-15T10:30:00Z",
      "expires_at": null,
      "click_count": 42
    }
  ],
  "pagination": {
    "page": 1,
    "limit": 250,
    "total": 500,
    "pages": 2
  }
}
```

!!! warning
    This endpoint is public and unauthenticated, and it lists every link on
    the server including its destination. That is a deliberate design
    decision for this project — an accepted trade-off, not an oversight.
    Do not create links to sensitive URLs on a public instance, and put the
    instance behind access control if that listing is unacceptable for
    your deployment.

### Update a link

```
PATCH /api/v1/links/{slug}
```

Requires a valid token belonging to the link's owner or the operator token.

```json
{
  "url": "https://example.com/new/destination",
  "expires_at": "2026-06-01T00:00:00Z"
}
```

Both fields are optional; send only what changes.

```json
{
  "ok": true,
  "id": "abc123",
  "message": "Link updated successfully",
  "link": { }
}
```

### Delete a link

```
DELETE /api/v1/links/{slug}
```

Requires a valid token belonging to the link's owner or the operator token.

```json
{
  "ok": true,
  "id": "abc123",
  "message": "Link deleted successfully"
}
```

### Click analytics

```
GET /api/v1/links/{slug}/stats
```

No authentication.

```json
{
  "ok": true,
  "data": {
    "short_code": "abc123",
    "total_clicks": 42,
    "referrers": {
      "(direct)": 20,
      "https://example.com": 15
    },
    "time_series": [
      { "date": "2026-01-15", "count": 10 },
      { "date": "2026-01-16", "count": 15 }
    ],
    "recent": [
      {
        "timestamp": "2026-01-16T14:30:00Z",
        "referrer": "https://example.com",
        "country": "US",
        "region": "CA"
      }
    ]
  }
}
```

`recent` holds the most recent clicks, newest first. Clearnet client IPs are
retained in server-side click records for operator investigations but are
omitted from public statistics. `country` and `region` come from GeoIP and are
omitted when the address is not found.

Clicks from recognized bot user agents are not counted at all.

## Redirect Behavior

```
GET /{slug}
```

| Situation | Response |
|-----------|----------|
| Link exists and is live | `302 Found` to the destination, click recorded |
| Link existed but has expired | `410 Gone` |
| Link never existed | `404 Not Found` |

The distinction between `410` and `404` is deliberate — an expired link is
reported as having existed.

## Health

```
GET /server/healthz
GET /api/healthz
GET /api/v1/server/healthz
GET /api/v1/server/healthz.txt
```

The server-rendered `/server/healthz` route negotiates HTML for browsers,
human-readable text for command-line clients, and JSON when explicitly
requested. `/api/healthz` is the unversioned machine-readable alias. If
`healthz.root.enabled` is on, `/healthz` mounts the same negotiated handler
as `/server/healthz`; it never redirects. When configuration causes
degraded health, `degraded_reasons` lists safe reason codes in JSON, appears
as `degraded_reasons: a, b` in plain text, and is shown with human labels on
the HTML page. Current configuration reasons are `server_token_invalid`,
`secrets_unreadable`, and `config_conflict` when conflicting legacy aliases
prevent migration. The versioned
`/api/{api_version}/server/healthz.txt` route returns the same health data as
flat `key: value` lines regardless of `Accept`.

The HTML page always includes a Refresh link beside its last-checked time.
JavaScript adds a 30-second countdown and a Pause/Resume button; browsers that
request reduced motion start with refresh paused. The countdown is not
announced on every tick, and the page never uses a timed meta refresh.

Every field is safe for anyone to see. Response:

```json
{
  "project": {
    "name": "Qurvynex",
    "tagline": "...",
    "description": "..."
  },
  "status": "healthy",
  "version": "1.0.0",
  "go_version": "go1.26.0",
  "build": {
    "commit": "abc1234",
    "date": "2026-01-15T00:00:00Z"
  },
  "uptime": "2d 5h 30m",
  "mode": "production",
  "db_type": "sqlite",
  "db_locality": "local",
  "timestamp": "2026-01-15T10:30:00Z",
  "features": {
    "tor": { "enabled": false, "running": false, "state": "no_provider", "status": "disabled", "hostname": "" },
    "i2p": { "enabled": false, "running": false, "state": "disabled", "status": "disabled", "hostname": "", "provider": "none" },
    "geoip": "active",
    "cache": { "fallback": false }
  },
  "checks": {
    "database": "ok",
    "cache": "ok",
    "disk": "ok",
    "scheduler": "ok",
    "geoip_asn": "ok",
    "geoip_country": "ok",
    "geoip_city_ipv4": "ok",
    "geoip_city_ipv6": "ok",
    "cve_nvd": "degraded"
  },
  "stats": {
    "requests_total": 10000,
    "requests_24h": 250,
    "active_connections": 3
  }
}
```

`checks.tor` and `checks.i2p` are omitted unless those features are enabled.
Tor starts by default when enabled and a Tor binary is available. I2P is opt-in on bare metal and
virtual machines, and enabled by default in containers; its status reports
startup, health, or provider unavailability.

`features.geoip` is always the literal `active`; dataset availability is
reported only by checks. Each GeoIP database has its own check; city
IPv4 and IPv6 are independent. Missing GeoIP and other fail-open enrichment
data reports `degraded`. `cve_nvd` is always reported and `trivy_db` is
included only when Trivy data is enabled; CVE data without a valid copy
reports `error`. Stale or failed data with a usable last-good copy reports
`degraded`. These noncritical dataset states keep the overall service
`degraded` rather than preventing startup.

The API plain-text form flattens machine values, one `key: value` per line,
in a fixed order: project, status, optional restart and maintenance fields,
version and build, runtime and database identity, timestamp, features,
checks, and stats. Frontend-route text is a translated human-readable layout.
`db_type` is `sqlite`, `libsql`, `postgres`, `mysql`, or `mssql`;
`db_locality` is `local` or `remote` and
never contains a hostname or IP. `features.cache.fallback` is always present;
`features.database.fallback` appears only when the remote database has a local
mirror. `pending_restart` and `restart_reason` appear only when a restart is
required. HTTP 503 is used for unhealthy, maintenance, and shutting-down
states; healthy, degraded, and restart-required responses use HTTP 200.

When a critical database connection is unavailable, health returns HTTP 503
with `status: "maintenance"` and a public-safe `maintenance` object containing
the reason, message, start time, and reconnect progress. The server retries in
the background. Writes return the canonical `MAINTENANCE` error with
`Retry-After: 30`, `X-Maintenance-Mode: true`, and
`X-Maintenance-Reason: database_connection`. When the remote database is
unavailable and a complete local mirror exists, reads and writes continue
against that mirror. Writes are journaled for replay when the remote returns;
without a usable mirror, the server remains in maintenance and returns `503`
for application operations.

The `qurvynex --status` command queries this local health endpoint: it exits
`0` for `healthy` or `restart_required`, and `1` for degraded or unavailable
health. On Windows it also reports the Service Control Manager state; the exit
code follows the health result.

## Metrics

```
GET /server/metrics
GET /server/metrics/prometheus
GET /server/metrics/grafana
```

Mirrored at `/api/metrics` and its `/prometheus` and `/grafana`
paths, `/api/v1/server/metrics` and its `/prometheus` and
`/grafana` paths, and — when
`metrics.root.enabled` is on — bare `/metrics`. All aliases are the
same handler; none is a redirect.

Each service requires its own bearer token, supplied only in the
`Authorization` header. The query-string fallback is deliberately not
accepted here. Comparison is constant-time.

| Condition | Response |
|-----------|----------|
| No token configured for the service | `403` |
| Token supplied but wrong | `401` |
| Correct token | `200` with the metrics |

See [Integrations](integrations.md#metrics).

## Browser Reporting

```
POST /api/v1/server/reports/{name}
```

`{name}` is `csp`, `nel`, `default`, `deprecation`, `intervention`, `crash`,
or `error`; the browser reporting headers resolve `default` and `nel` to
their concrete URLs. CSP accepts `application/csp-report` and
`application/reports+json`; error accepts `application/json`; other routes
accept `application/reports+json`.

Receives Content Security Policy violation reports, Network Error Logging
reports and other browser reporting types. These are unauthenticated by
necessity — the browser sends them. Audit events record the canonical client
IP address, like other security events, so operators can investigate and block
abuse. The report body and URL paths are never retained.

Accepted or malformed reports with a supported media type return `204 No
Content` with an empty body; malformed payloads are silently discarded.
Every report attempt consumes one token from the shared per-IP bucket, which
refills at `rate_limit_per_minute` and starts with capacity
`rate_limit_per_ip_burst`. A depleted bucket returns `429 Too Many Requests`
with `Retry-After` and an empty body. Unsupported media types return `415`;
unknown names and methods return `404` and `405`.
Nothing the caller sent is ever echoed back, so the endpoints cannot be used
as an open reflector.

`GET /server/tracking.js` serves the configured provider bootstrap only when
analytics consent is present. It returns `404` when tracking is disabled,
consent is absent, or the request arrives over Tor or I2P.

## Web Interface Routes

Server-rendered HTML. Every one of these works with JavaScript disabled.

| Route | Purpose |
|-------|---------|
| `GET /` | Home page with the link-creation form |
| `POST /` | Create a link from the form |
| `GET /{slug}` | Redirect to the destination |
| `GET /{slug}/stats` | Click analytics page |
| `GET /list` | Public paginated listing of all links |
| `GET /server/about` | About page |
| `GET /server/help` | Help page |
| `GET /server/help/mcp` | MCP connection guide |
| `GET /server/privacy` | Privacy policy |
| `GET /server/terms` | Terms of service |
| `GET /server/dpo` | DPO contact page when a DPO is configured |
| `GET /server/contact` | Private noindex report-type chooser; the security pointer and abuse-report guidance appear below it |
| `GET /server/contact?type={type}` | One noindex form containing only the selected type's fields |
| `POST /server/contact` | Submit the selected report type, then confirm it in the server-rendered review step |
| `GET /server/security` | Security and vulnerability reporting page |
| `GET /server/security/policy` | Coordinated disclosure policy |
| `GET /server/security/thanks` | Researcher acknowledgments |
| `GET /server/healthz` | Health page |
| `GET /api/v1/server/healthz.txt` | Health data as plain text |
| `GET /server/ccpa` | Do Not Sell page when `privacy.data.sold` is enabled |
| `GET /server/docs/swagger` | Interactive OpenAPI explorer; the JSON specification is available at `/api/{api_version}/server/swagger` |
| `GET /server/docs/graphql` | Interactive GraphQL explorer; the endpoint is available at `/api/{api_version}/server/graphql` |
| `GET /server/preferences` | Cookie-only interface preferences |
| `POST /server/preferences` | Save appearance, language, consent, and application preferences |
| `GET /server/preferences/sync` | Preference sync page with an export URL and code; also supports text and JSON responses |
| `POST /server/preferences/sync` | Import preferences from the page's form and redirect back to the selected local page |
| `GET /server/preferences/sync/import` | Apply preferences from a shared URL and redirect back to the referring local page |
| `GET /server/preferences/tokens` | Owner-token management page |
| `GET /api/{api_version}/server/preferences/tokens` | Masked token list (primary Bearer token required) |
| `POST /api/{api_version}/server/preferences/tokens` | Create a linked token |
| `POST /api/{api_version}/server/preferences/tokens/primary/reveal` | Reveal primary token |
| `POST /api/{api_version}/server/preferences/tokens/primary/rotate` | Rotate primary token |
| `POST /api/{api_version}/server/preferences/tokens/{token_id}/reveal` | Reveal linked token |
| `POST /api/{api_version}/server/preferences/tokens/{token_id}/rotate` | Rotate linked token |
| `PATCH /api/{api_version}/server/preferences/tokens/{token_id}` | Rename linked token or change expiry |
| `DELETE /api/{api_version}/server/preferences/tokens/{token_id}` | Revoke linked token |
| `GET /api/{api_version}/server/security/policy` | Coordinated disclosure policy data |
| `GET /api/{api_version}/server/dpo` | Public DPO contact data |
| `GET /api/{api_version}/server/contact` | Type-specific report field descriptors, offered types, CAPTCHA descriptor, form token, security URL, and abuse email |
| `POST /api/{api_version}/server/contact` | Submit a type-specific report for review; repeat its fields with the review token and confirmation to deliver |
| `GET /api/{api_version}/server/auth/check` | Validate a Bearer token and return its kind |
| `GET /api/{api_version}/server/help` | Help content and registry-backed list of all registered help pages |
| `GET /api/{api_version}/server/help/mcp` | MCP help sections and resolved endpoint |
| `GET /api/{api_version}/server/about` | About content |
| `GET /api/{api_version}/server/privacy` | Privacy content |
| `GET /api/{api_version}/server/terms` | Terms content |
| `GET /api/{api_version}/server/security` | Security overview |
| `GET /api/{api_version}/server/security/thanks` | Security acknowledgments |
| `GET /api/{api_version}/server/security/policy` | Disclosure policy |
| `GET /server/security/report/{tracking_id}` | Researcher report status (requires the one-time status token) |
| `POST /server/consent` | Cookie consent choice (`accept`, `decline`, or granular `save`) |
| `POST /server/theme` | Theme preference |
| `POST /announcements/dismiss` | Dismiss a configured announcement without JavaScript |
| `GET /static/*` | Embedded CSS, JS, and images |
| `GET /manifest.json` | PWA manifest |
| `GET /sw.js` | Build-stamped service worker |
| `GET /favicon.ico` | Embedded default favicon (the page head may use a configured HTTPS or same-origin branding icon) |
| `GET /sitemap.xml` | Public-page sitemap or sitemap index |
| `GET /sitemap-{n}.xml` | A numbered sitemap page when the URL limit is exceeded |
| `GET /feed.xml` | Atom 1.0 feed of recent public links |
| `GET /rss.xml` | RSS 2.0 feed of the same links |
| `GET /api/autodiscover` | Server and available CLI update metadata |
| `GET /api/{api_version}/cli/binaries/{filename}` | Download a verified CLI build from `{data_dir}/cli/` (public unless `cli.binary_download.require_auth` is enabled) |

The DPO JSON response always includes `privacy_url`. It is an absolute URL
built from the request's resolved origin, including the configured FQDN
fallbacks; it is `null` when no origin resolves. The HTML page keeps its
privacy link root-relative at `/server/privacy`.

Some routes are conditionally mounted. The root `/healthz` alias requires
`healthz.root.enabled`; `/server/ccpa` requires
`privacy.data.sold`; and `/server/dpo` requires compliance settings or a
configured DPO name. Feature-gated pages are linked and registered only while
their enabling condition is true.

A trailing slash on any path other than the root redirects once to the
canonical path with `301`.

The privacy JSON response includes translated cookie-category descriptions,
the sold-status analytics suffix, and a localized built-in consent message
when the selected configured message is empty. `cookies.preferences.enabled` and
`cookies.analytics.enabled` show whether each optional category is offered.
The `extension` field contains the sanitized, language-resolved
`branding.content.privacy` HTML extension, or an empty string when none is
configured.

`HEAD /server/security/report/{tracking_id}` returns the same status and
headers as `GET` without consuming the researcher's once-per-day status view.

## Rate Limiting

Limits use weighted sliding windows and separate counters per class. Requests
without a valid bearer token are keyed per client IP; requests with a valid
bearer token are keyed per token:

| Class | Methods | Default |
|-------|---------|---------|
| Read | `GET`, `HEAD` | 120 per 60 seconds |
| Write | `POST`, `PUT`, `PATCH`, `DELETE` | 10 per 60 seconds |
| Health | health endpoints | 120 per 60 seconds |
| Global burst | all requests | 240 per minute |
| Strict | token issue, reveal, rotate, primary revoke, restore | 10 per 15 minutes per owner or IP |
| Failed authentication | invalid, revoked, or expired token | 5 per 15 minutes per IP |

When a limit is exceeded the server responds `429 Too Many Requests` with
a `Retry-After` header giving whole seconds until the window reopens (at
least 1).

The client IP is resolved through the trusted proxy chain, so put your
reverse proxy in `proxy.trusted` or every anonymous and
failed-authentication request will be attributed to the proxy. Valid bearer
tokens use a token-specific HMAC identity. Rate-limit counters are HMAC-keyed,
stored in `server.db`, flushed every 30 seconds and on shutdown, and shared
through Valkey/Redis when configured. Failed-authentication lockout blocks
every request from an affected IP, even when it later presents a valid token.

`X-RateLimit-*` response headers are not currently emitted on successful
requests.

Rate limiting is always enabled. There is no configuration switch to turn
it off. See [Configuration](configuration.md#rate-limiting).

## Errors

| Status | Meaning |
|--------|---------|
| `400` | Malformed request or invalid JSON |
| `403` | Missing or wrong token for a protected operation |
| `404` | No such link, or a well-known path that is not enabled |
| `405` | Method not allowed on this route |
| `410` | The link existed and has expired |
| `422` | Validation failed |
| `429` | Rate limit exceeded |
| `500` | Internal error |

Error messages never reveal filesystem paths, internal hostnames, database
details, or token values, in any mode — including debug.
