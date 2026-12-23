## Project description

A self-hosted URL shortening service with REST, OpenAPI, and read-only GraphQL
interfaces, a server-rendered web interface, and companion CLI/TUI with optional
native GUI. Anyone can shorten a URL anonymously (rate-limited); created links
belong to a persistent anonymous owner whose primary token can be restored and
managed. Owners may create linked tokens for integrations. Every link has a full
click-analytics page, while full client IPs remain in restricted server-side
records for operator investigations and are omitted from public statistics.

The GeoIP content-restriction resource type is `link`; its immutable canonical
ID is the decimal `links.id` primary key.

## Project variables

project_name:    qurvynex
project_org:     apimgr
# FROZEN — reset only for an explicit repo rename with coordinated host migration
internal_name:   qurvynex
# FROZEN — equals project_org on first install, never changes
internal_org:    apimgr
app_name:        Qurvynex
official_site:   https://csj.lol
maintainer_name: casjay
maintainer_email: casjay@yahoo.com
## Business logic

### Product scope & non-goals
- Self-hosted URL shortener: create short links (auto-generated code or custom slug),
  anonymous redirect resolution, per-link click analytics.
- Target users: individuals/small teams self-hosting a shortener; developers integrating
  via API + Bearer token; anyone wanting basic click analytics without a full account
  system.
- Non-goals: no user accounts, no passwords, no login sessions, no per-user/per-tenant custom
  domains (single fixed domain: `official_site` — there is no owner entity to scope a
  custom domain to), no team/multi-tenant features, no destination-URL content
  moderation beyond operator manual takedown (see "Security decisions & exceptions").

### Roles & permissions
- **Anonymous (public)**: may create a link (subject to write rate limits), resolve/
  redirect any link, and view any link's click-stats page — all without authentication.
- **Resource owner** (holds a primary or linked owner token): may update destination/
  expiration or delete any link belonging to that anonymous owner. The primary token
  also manages linked tokens and can restore browser access. There are no accounts or
  passwords; the token is the owner's credential.
- **Operator** (holds `server.token` from `secrets.yml`): global access — may moderate/
  delete any link and revoke an owner's primary token, which revokes all its tokens
  (`--maintenance token revoke <prefix>` / `token list`, PART 8/11).
- No other roles exist; no admin web UI (PART 16 public-nav rule — nav is app-focused
  only).

### Data model & sensitivity
- Link: id, short_code (or custom slug), destination_url, created_at, expires_at,
  click_count, owner_id. Tier 2/3 (PART 11) — destination_url and click_count are shown
  on the link's public stats page; owner_id identifies an anonymous owner, not a person.
- Click: id, link_id, timestamp, full client ip (restricted to server-side records),
  user_agent, referrer, country/region (GeoIP, derived from the full client IP where
  possible). Public analytics omit the IP address.
- `owners` (PART 8): random owner id, created and last-seen timestamps. Owners with
  resources are never idle-purged.
- `api_tokens` (PART 8): owner id, primary/linked kind, optional linked-token name,
  SHA-256 token hash, masked prefix, encrypted copy for explicit reveal, creation,
  rotation, expiry, last-used, and revocation timestamps. Raw tokens never appear in
  logs or list responses.
- No passwords or accounts are collected. Full visitor IPs are retained in click records
  and restricted to server-side records; they are omitted from public analytics.
- Operators can export an owner's resource and token metadata without token secrets,
  delete owner data, and generate an aggregate compliance summary.

### Original bundled artwork
- The favicon, PWA icons, and iOS splash-screen artwork are original project
  content released under the project's MIT license.

### Trust boundaries & external services
- GeoIP database (PART 19): local/offline lookup only, used to derive approximate click
  location from the full client IP — not a live third-party API call per click.
- Tor and I2P provide optional overlay ingress for the same server-rendered service.
  Tor starts when its runtime is present; I2P defaults off on local machines and on in
  containers. Overlay addresses use HTTP within their networks.
- No identity provider, no OAuth, or payment processor. Operator notifications and
  report routing use customizable email over a successfully probed SMTP relay and
  configured outbound webhooks; unavailable email is not queued or retried. These
  are server-to-operator integrations, not user-facing callbacks.
- Optional browser analytics use one configured provider only after visitor consent;
  tracking scripts and third-party tracking requests are omitted on Tor and I2P.
- Optional remote log delivery sends redacted operational and security events to
  configured Loki or RFC 5424 syslog collectors; local log files remain canonical.
- User-supplied `destination_url` is untrusted input: validated for well-formed URL
  syntax only. No SSRF exposure server-side, since redirects are 302 responses sent to
  the client's browser — the server never fetches, renders, or proxies the destination.

### Threat model & abuse cases
- Primary assets: integrity of the link → destination-URL mapping, click records
  containing client IPs, and resource owner tokens (link
  management authority).
- Untrusted inputs: `destination_url`, custom slug, and the `User-Agent`/`Referer`
  headers on both link creation and click events.
- Attacker/abuser goals: mass-create links for spam/phishing redirect abuse, brute-force
  or guess a resource owner token to hijack a link, scrape/enumerate short codes to
  discover all live links, or misuse visitor IP data from click records.
- Abuse cases & defenses:
  - Spam/phishing redirect abuse → write-rate-limited anonymous creation and the
    built-in IP/operator-configured domain blocklists required by AI.md (PART 7/11/18).
    There is no destination-URL malware scanning (see below).
  - Resource owner token brute-force/hijack → `own_` + 32 random base62 chars keyspace,
    SHA-256 hashed at rest, AES-256-GCM encrypted for owner recovery, and constant-time
    compare (PART 11).
  - Short-code enumeration/scraping → 36^6 random keyspace for lowercase auto-generated codes makes
    guessing infeasible; a public, paginated list-all-links endpoint/page does exist
    (`/list`, `GET /api/{api_version}/links` — see "Security decisions & exceptions"),
    which is a faster enumeration path than guessing but an accepted trade-off, not an
    oversight, since every link is public data by design (no accounts to scope
    visibility to).
  - Misuse of visitor IPs in click data → restrict raw addresses to server-side records,
    omit them from public statistics, and follow AI.md retention and access controls;
    known bot/crawler user agents are excluded from click counts.

### Security decisions & exceptions
- Anonymous, unauthenticated link creation is an intentional design choice (no account
  system, per "Product scope & non-goals"). Abuse mitigation includes rate limiting,
  AI.md's built-in IP and operator-configured domain blocklists, plus operator-initiated
  takedown via `server.token`. There is no automated destination-URL content or malware
  scanning; blocklists match operator-supplied domain feeds only.
- Resource owner tokens are recoverable bearer credentials. Owners can reveal their
  primary and linked tokens from `/server/preferences/tokens`; each token's encrypted
  copy is stored with its hash. The `adm_` operator token remains separate in
  `secrets.yml` and can revoke owner tokens.
- Existing hash-only token rows retain their token hash, prefix, owner identity, and
  authentication validity; they are never auto-rotated, deleted, or guessed. Startup
  backfills the last four characters only from a decryptable encrypted copy that matches
  the stored hash and prefix. Unrecoverable rows remain valid for authentication but have
  no suffix or reveal value. A raw token that passes normal hash, revocation, and ownership
  checks lazily restores the suffix and, when the encryption key is available, its
  encrypted reveal copy. Startup warnings are aggregate-only and omit row identifiers,
  prefixes, and secrets.
- Single fixed domain, no per-tenant custom domains — there is no user/owner entity to
  scope a custom domain to, so custom domains are out of scope entirely, not merely
  deferred.
- A public, paginated listing of every created link (`/list` page, mirrored by
  `GET /api/{api_version}/links`) is intentional, not an oversight: since there are no
  accounts, every link is already public data (its stats page is reachable by anyone who
  has or guesses the short code), so aggregating that same public data into a list adds
  discoverability but no new information disclosure. No rate limit beyond the standard
  read-rate limits (PART 9) is applied to list requests specifically.

**Features:**
- **URL shortening**: generate a short code (auto) or a custom slug on create
- **Redirect**: resolving a short link 302-redirects to the destination URL
- **Analytics**: per-link click statistics page — total clicks, referrers, time series,
  and approximate location (GeoIP); public statistics omit IP addresses
- **Management**: update destination, set/clear expiration, delete — via resource owner
  token (issued at creation) or the operator's `server.token`
- **Privacy operations**: operators can export an owner's data without token
  secrets, delete an owner's data, and generate an aggregate compliance report

**Business rules:**
- Short codes: 6-char lowercase alphanumeric, auto-generated (36^6 keyspace)
- Custom slugs: 3–20 chars, lowercase alphanumeric + hyphens; uppercase input is
  normalized to lowercase and checked against the reserved-names
  list (PART 16 → "Reserved Names") before registration
- Reserve `list` for the public link directory page.
- Expired links resolve with 410 Gone instead of redirecting
- Click tracking excludes known bot/crawler user agents
- Full client IP addresses are retained in server-side click records for operator
  investigation and abuse blocking; public statistics omit the IP address
- Single fixed domain (`official_site`) — no per-user custom domains; the framework has
  no user accounts, so there is no owner to scope a custom domain to (PART 11)

**Endpoints (WHAT, not paths — see PART 14):**
- Create short link with auto-generated or custom code (anonymous, rate-limited) →
  returns the link and, only for a newly created owner, its recoverable `own_` token
- Resolve/redirect short link (public, anonymous)
- Get link click statistics — totals, time series, referrers, approximate locations
  (public GET; per the `/{slug}/{sub}` vanity convention in PART 16, exposed as the
  link's `stats` sub-resource, e.g. short link `/{slug}` pairs with its stats page at
  `/{slug}/stats`)
- Update destination URL, expiration (owner token or operator token required)
- Delete link (owner token or operator token required)
- List all created links, paginated (public, anonymous) — `/list` page and
  `GET /api/{api_version}/links`; search matches the short code or destination
  URL, expiration filtering uses the existing expiration state, and sorting
  uses creation time, click count, or short code.
- The private report form accepts security, abuse, DMCA, and privacy reports.
  A server-side review and confirmation step precedes delivery, with configured
  recipient routing, CAPTCHA, single-use signed tokens, origin checks, and
  in-memory rate controls. Content filters, strike bans, and a silent honeypot
  limit abuse; Tor and I2P submissions do not share a per-IP limit or strike
  ban. Security reports are encrypted at rest. Maintainers can track status,
  severity, comments, expected disclosure dates, and CVE assignments; assigning
  a CVE sends a content-free milestone notice to the researcher.

### API routes

These project-defined link routes extend the template API. JSON request bodies
are capped by the configured global request-body limit (10 MiB by default).
Single-item success uses `{ok, data}`; list success uses `{data, pagination}`;
errors use RFC 7807. API authentication uses Bearer tokens only; cookies are
ignored. New anonymous owners own resources created without a valid token;
valid primary or linked tokens reuse their owner. The operator token can
manage any link. Owner identity is persisted as `links.owner_id`, and tokens
resolve to owners rather than being stored on link rows. Mutations emit
`link.created`, `link.updated`, or `link.deleted` audit events with owner actor,
link target, and token prefix when available. Persistence failures return a
server error. Audit writes are best-effort: failure is logged and does not
roll back or change the response to a successful database mutation.

There are no compatibility aliases under `/api/links`.

| Method | Path | Auth | Purpose | Request/response summary | GraphQL field |
|--------|------|------|---------|-------------------------|---------------|
| GET | `/api/{api_version}/links` | None | List links | `q` ≤256 chars; `expiry` accepts active, expired, or never; `sort` accepts newest, oldest, clicks, or slug; `page` ≥1 (default 1); `limit` 1–250 (default 250). Invalid filter/sort values use defaults. Returns public summaries and pagination. `200`; `500` on persistence failure. | `links` |
| POST | `/api/{api_version}/links` | Optional Bearer owner/operator | Create link | JSON `url` required (HTTP(S), host, ≤2048 bytes), optional `slug` (3–20 lowercase alphanumeric/hyphen after lowercase normalization; reserved names rejected), optional RFC3339 `expires_at`. Generates a six-character code if absent. Persists link and `owner_id`; `201` with link and `owner_token` only for a newly issued owner. `400` validation/body, `403` read-only token, `409` slug conflict, `500` persistence failure. | - |
| GET | `/api/{api_version}/links/{slug}` | None | Read link | Public link summary; `200`, `403` content restricted, `404` missing, `500` persistence failure. | `link` |
| PATCH | `/api/{api_version}/links/{slug}` | Owner or operator Bearer token with write scope | Update link | JSON optional `url` and `expires_at`; empty expiry clears it, omitted fields stay unchanged. `200` updated link, `400` validation/body, `403` invalid or insufficient scope, `404` missing or not owned, `500` persistence failure. Audits `link.updated`. | - |
| DELETE | `/api/{api_version}/links/{slug}` | Owner or operator Bearer token with write scope | Delete link | Deletes the owned link and click rows transactionally. `200` action result, `403` invalid or insufficient scope, `404` missing or not owned, `500` persistence failure. Audits `link.deleted`. | - |
| GET | `/api/{api_version}/links/{slug}/stats` | None | Read analytics API | Returns click totals, series, referrers, and approximate locations; `200`, `403` content restricted, `404` missing, `500` persistence failure. | `linkStats` |

Create ownership is selected from a valid Bearer token; absent/invalid tokens
create a new anonymous owner. Successful creation audits `link.created`.
Unauthorized or non-owned update/delete requests are deliberately reported as
`404` to avoid exposing link existence. No mutation audit event is emitted for
rejected requests. Link and click data persist in SQLite; deleting a link and
its click rows is one transaction.

### Page routes

These project-defined server-rendered pages and HTML form actions extend the
template pages. Page routes are separate from the API inventory above.

| Method | Path | Page or action | Auth | Purpose | Form fields | Paired API route |
|--------|------|---------------|------|---------|-------------|------------------|
| GET | `/` | Homepage | None | Render the short-link creation form and its result state | N/A | N/A |
| POST | `/` | Create-link form action | None; CSRF | Create a short link from the homepage form; browser receives 303 to `/` | `url` (HTTP(S), host, ≤2048 bytes), optional `slug` (3–20 chars) | `POST /api/{api_version}/links` |
| GET | `/list` | Link list page | None | Render the public paginated list for HTML clients; non-HTML clients receive the API list representation | Query fields and limits match `GET /api/{api_version}/links` | `GET /api/{api_version}/links` |
| GET | `/{slug}` | Short-link redirect | None | Record click and redirect 302; 404 missing, 410 expired, 403 content restricted | N/A | N/A |
| GET | `/{slug}/stats` | Link analytics page | None | Render HTML for browser requests; other clients receive API analytics representation; 403 restricted, 404 missing | N/A | `GET /api/{api_version}/links/{slug}/stats` |

The homepage POST uses CSRF validation and the global request-body limit;
without a valid owner cookie it creates an anonymous owner, persists the link
under that owner, sets the owner cookie, and records `link.created`. A valid
owner cookie reuses that owner. Validation and slug conflicts render the
homepage with the corresponding error; storage failure renders a server error.
The redirect persists click analytics; a click-write failure is logged and
does not prevent the redirect. Public list, redirect and stats requests do
not require owner identity. All durable link and click data is stored in
SQLite; delete behavior is defined in the API route contract above.

**Data sources:**
- Database for links and clicks — see PART 10
- GeoIP for approximate click location — see PART 19

### Homepage content

| Section ID | Component | Items |
|------------|-----------|-------|
| `create-link` | Short link creation form, rendered directly on the homepage without a section title or card. | None |

### UI components

| Name | Block and elements | Variants | States |
|------|--------------------|----------|--------|
| Short link creation | Shared `.form-group`, `.input`, `.btn`, and `.stack` components; the form and result render directly without a card. | Form and success result | Default, validation error, successful result, one-time token reveal |

### JavaScript features

| File | Page or component | User action | Why HTML and CSS cannot do it |
|------|------------------|-------------|-------------------------------|
| `src/server/static/js/app.js` | `/server/healthz` | Lets a visitor pause or resume the 30-second health-page refresh; reduced-motion visitors start paused. | HTML and CSS cannot reload the page on a timer or expose a visitor-controlled pause state. The server-rendered Refresh link is the no-JavaScript path. |
| `src/server/static/js/pages/swagger.js` | `/server/swagger` | Loads the OpenAPI document and lets visitors try documented API operations. | HTML cannot fetch and render the live schema or submit arbitrary documented requests. |
| `src/server/static/js/pages/graphql.js` | `/server/graphql` | Lets visitors submit GraphQL queries and variables and inspect the result. | HTML cannot submit a query and render its asynchronous response. |

### Frontend design reference

The prior implementation of this project was a Node.js app
(`github.com/casjaydns/csj.lol`). The homepage (`/`) presents the application
title and description, the single-column short-link form (destination URL,
optional custom slug, and submit), and a success state with the resulting
short URL and a "create another" action. Navigation and footer links use this
project's actual routes and reserved names. Homepage content and shared
component markup follow AI.md PART 16.

Theming does NOT come from the reference app — use AI.md PART 16's own CSS
Variable Reference and `theme-dark`/`theme-light`/`theme-auto` system
(`--color-bg`, `--color-text`, `--color-primary`, etc. in `common.css`,
toggled via the `theme` cookie), not reference-app-specific custom
properties or hardcoded hex. AI.md's default dark palette already derives
from the same Dracula colors the reference app used, so visually the
result should be close — but the CSS variables and theme-toggle mechanism
must be AI.md's own, not copied from the reference app.

The layout parity described above has been implemented. The temporary
reference snapshot (`reference/csjlol/`) has since been removed.

**Adapt, do not copy verbatim** — the reference app used Vue 2 loaded from
`unpkg.com` CDN and Tailwind-generated `styles.css`. This project is a
self-contained single binary with embedded static assets (PART 7) and MUST
work with JavaScript disabled (PART 16 "No JavaScript-Disabled Broken State"):
the create-link form must be a real HTML `<form method="POST">` that works via
server-rendered response, with any Vue/AJAX behavior layered on top as
progressive enhancement only — no CDN script tags, no JS-only form.
