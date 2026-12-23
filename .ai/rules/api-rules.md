# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never retain project-owned legacy endpoints, aliases, redirects, or deprecation shims when AI.md requires removal.
- Never advertise internal-only metrics or control endpoints in OpenAPI, discovery, or public feature metadata.
- Never let route handlers diverge from response envelopes, content negotiation, authentication, or status rules in AI.md.
- Never redirect overlay HTTP requests to HTTPS or apply HSTS to them.

## CRITICAL - ALWAYS DO
- Keep health/version output and its exceptional schema exactly aligned with PART 13.
- Use a valid incoming request ID from `X-Request-ID`, then `X-Correlation-ID`, then `X-Trace-ID`; otherwise generate a UUID. Return it only in the `X-Request-ID` response header and request log entries, never as a JSON error-envelope field.
- Register every public route in the route contract, OpenAPI, tests, and docs; exclude internal routes.
- Validate requests and return the exact error/status formats required by PART 14.
- Treat an empty or missing User-Agent as the browser/API default; only recognized non-interactive HTTP tools default to formatted text.
- Keep reporting media types specific: `csp` accepts `application/csp-report` and `application/reports+json`; `error` accepts `application/json`; `nel`, `default`, `deprecation`, `intervention`, and `crash` accept `application/reports+json`. Expose the parameterized route and all seven names in OpenAPI.
- Keep REST, GraphQL, Swagger UI/spec, and documented API surfaces synchronized.
- Derive one query-only GraphQL field per eligible public OpenAPI GET, excluding non-public, binary, cookie-writing, cookie-personalized, stateful, document, and redirect-only reads; all health aliases map to the single `health` field. Use lowerCamel operation IDs with read verbs removed unless that collides, typed lowerCamel arguments/results, no REST success envelope, and REST `code` plus HTTP `status` error extensions.
- Represent dynamic-key maps as sorted `{ key, value }` entry lists with values typed from the OpenAPI map schema; do not use a JSON scalar. For unconstrained JSON values, use the recursively typed `JSONValue` object.
- Keep every project-defined public read's GraphQL field (or its explicit exclusion reason) in IDEA.md's API route inventory; verify generated SDL against the OpenAPI read set.
- Always mount `/.well-known/security.txt`, `/.well-known/llms.txt`, and `/llms.txt`; there is no route enable/disable key. A data-directory override replaces only the clearnet body; overlays use generated responses.
- Every GET route also accepts HEAD with the same resolution, authentication, redirect, status, and representation headers, but no body or product-state/cookie/build-purge side effects. Include HEAD in Allow and CORS method lists.
- Report each enabled GeoIP database independently, including city IPv4 and IPv6, and report `cve_nvd` plus optional `trivy_db`. Missing GeoIP and other fail-open enrichment data is `degraded`; CVE data with no valid copy is `error`. Stale last-good data or update failures are `degraded`.
- `features.geoip` is always the literal string `active`; dataset availability appears only in `checks.geoip_*`.
- `/server/healthz` reads cached probe and dataset results. Refresh core probes every 30 seconds, dataset checks no more than once per 60 seconds, and refresh affected dataset statuses after a data update; requests never probe or parse datasets.
- The health HTML page always has a same-URL Refresh link; JavaScript adds a 30-second countdown and Pause/Resume control, starts paused for reduced-motion visitors, and never uses meta refresh. The countdown is not a live region.
- Bound each NVD page request, including response-body reads, to five minutes; the scheduler deadline bounds the complete update.
- Fetch NVD with 2,000 records per page, walk all pages, request incremental changes in windows of at most 120 days, and atomically replace the validated merged database only after complete pagination.
- Apply SSL/TLS and certificate behavior from PART 15 without weakening overlay rules.
- Build ordinary page links with `BuildURL`; consumers requiring absolute URLs use `BuildAbsoluteURL` and follow the specified no-origin behavior. Never emit an absolute URL with an empty host.
- Validate MCP `Origin` against the independently resolved own-origin set, public origins, or explicit CORS entries; never trust the request `Host` echo or wildcard CORS. Reject JSON-RPC notifications with `400` / `-32600` before method/header validation.
- `HEAD` mirrors `GET` except on WebSocket upgrade routes: those rows remain `GET` only and answer `HEAD` with `405` and `Allow: GET`.
- Only projects whose IDEA.md declares user archive uploads/imports implement the archive-import upload exception to `limit.max_body_size`; that route uses `import.max_archive_size`, streams to a run-directory temporary file, and returns `413` above its own limit. Disaster-recovery restore uses its separate limits.
- A dual-port listener `{http},{https}` always enables HTTPS on its second port and performs certificate lookup/issuance even when `ssl.enabled` is false.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Where are versioned routes? | `/api/{api_version}/...` with only specified aliases. | PART 14 |
| Is `/server/metrics` public API metadata? | No; it is internal. | PART 20 |
| Does GET imply HEAD? | Yes; HEAD matches GET metadata and has no body or state side effects. | PART 14 |

## QUICK REFERENCE
For an intentional API change, generate candidates under
`$PROJECT_TMP_DIR/runs/{run-id}/generated-api/`, review them, then promote the
snapshots. Builds, tests, and provider workflows only compare candidates with
the committed OpenAPI and GraphQL snapshots; update route coverage,
server-rendered pages, and prose docs with every API change.

---
For complete details, see AI.md PART 13, 14, 15
