# Testing Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never run Go builds, tests, or binaries on the host; never place runtime/test output in the project tree.
- Never use production/development Compose for AI testing or silently fall back from Docker tests to Incus.
- Never accept less than 60% Go coverage or incomplete endpoint coverage.
- Test SQLite rollback after callback and commit failures, and verify file URLs and absolute paths open the same database.
- Never omit a localization key or ship untranslated visible UI strings.
- Never claim accessibility or documentation checks that were not performed.

## CRITICAL - ALWAYS DO
- Run unit checks through the approved Go container and test/lint wrapper; use the project scripts for Docker/Incus/E2E suites.
- Every `tests/*.sh` file that starts a container, sidecar, network, or volume registers `trap cleanup EXIT INT TERM` before starting the first resource; cleanup uses exact recorded names. Every disposable Docker run uses `--rm --no-healthcheck`, random project names, resource caps, and a timeout.
- `make test` covers local toolchain gates plus the basic binary tier; secret scans, workflow policy, and conditional image scans are provider-specific CI checks and must not be claimed as locally passed.
- Test metrics with default bearer-token enforcement and with the explicit unauthenticated setting enabled only in an isolated firewalled test instance; then restore defaults and verify rejection.
- Achieve at least 60% Go coverage and cover every endpoint/integration route.
- Keep MkDocs Material and ReadTheDocs configuration/pages current for installation, configuration, API, CLI, security, integrations, development, and translation.
- Maintain locale parity and WCAG 2.1 AA behavior, including keyboard and screen-reader support.
- Format request-aware dates in UTC for Tor requests and in the configured server timezone for other requests; requestless code must pass an explicit IANA zone and never use the host's implicit local timezone.
- Keep shared Go caches in `$PROJECT_TMP_DIR/go/mod/` and `$PROJECT_TMP_DIR/go/build/`; keep test runtime data under `$PROJECT_TMP_DIR/runs/{run-id}/`, remove each run on exit, and check for active processes before pruning stale runs.
- Keep the 500,000-connection check and its 2-minute acceptance soak in the explicit acceptance run; the optional 24-hour soak requires a separate explicit user request. Never include performance runs in `make test` or routine CI gates.
- Cover updated CSS ownership/selector rules, submit input/button state behavior, WebSocket `HEAD`, MCP notification errors, independent own-origin checks, no-origin absolute URL handling, and streamed archive-import limits in the relevant unit or browser suites.
- Cover the health page's no-JavaScript Refresh link and JavaScript Pause/Resume behavior, required always-served discovery files, clearnet-only well-known overrides, and I2P contact-email suppression.
- Keep `healthcheck_self` distinct from cached health probes: it performs one loopback request against the actually bound HTTP/HTTPS listener, accepts 200 and maintenance 503, disables proxies, and times out after 10 seconds.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Minimum Go coverage? | 60%. | PART 28 |
| Is browser E2E part of commit gate? | No; on-demand beta testing. | PART 28 |
| Where do docs live? | `docs/`, for MkDocs/ReadTheDocs only. | PART 29 |

## QUICK REFERENCE
Verify server-rendered and no-JavaScript flows, route/API errors, locale parity, and docs build when relevant.

---
For complete details, see AI.md PART 28, 29, 30
