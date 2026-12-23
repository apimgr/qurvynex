# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never commit generated `server.yml`, `cli.yml`, secrets, or runtime config.
- Never add runtime configuration APIs or an admin UI for settings; configuration is file-based.
- Never bypass validation, path security, secret handling, or precedence rules.
- Never silently change defaults or config key names.

## CRITICAL - ALWAYS DO
- Use the exact canonical config paths defined in AI.md, including root-level `web.*`, `log.*`, `config.*`, and the documented `server.*` process keys.
- Validate config values and environment/flag overrides before use.
- Parse every boolean input through `config.ParseBool()` or `config.IsTruthy()`; never use `strconv.ParseBool()`.
- Normalize and validate filesystem directory overrides with the filesystem-path contract; do not pass absolute filesystem paths through URL-path normalization.
- Keep the configuration hierarchy at CLI flags, environment variables, config files, then embedded defaults; use only the exact environment variable names documented in PART 5.
- First-run startup creates `server.yml` and `secrets.yml`; it does not create files in `server.d/`.
- Keep request middleware ordered as request ID, access logging, URL normalization, path security, security headers, allowlist, blocklist, rate limit, country blocking, and authentication.
- Database and cache client certificate and key settings must be paired; reject a disabled TLS mode with CA or client-certificate settings as an invalid connection while allowing startup to continue.
- Normalize each `DOMAIN` entry once before validation: accept only an optional `http://` or `https://` prefix, remove path/query/fragment, port and trailing dot, lowercase it, and collapse normalized duplicates. Never derive protocol from the entry's scheme.
- Resolve SQLite file URLs to one absolute filesystem path before opening; reject SQLite URL query options and resolve relative paths under `DATABASE_DIR` (`{data_dir}/db` by default).
- Treat database/cache connection environment variables as first-run seeds only; later changes are ignored with a warning.
- Ignore an invalid value only in the layer where it appears, warn once with its source location, and let the next lower configuration layer apply; use the built-in default only when no valid lower layer supplies a value. During reload, keep the last good copy of an unparseable file.
- Preserve precedence: command-line flags, environment variables, config files, embedded defaults.
- Store the owner-cookie legacy-name migration window once in persistent `server_state`; restart or later config changes must not reset its expiry.
- Keep the `update.branch` channel distinct from the client's server-following release behavior.
- `metrics.allow_unauthenticated` is the only metrics-auth exception; it must be explicitly enabled on a firewalled internal network and defaults to false.
- Keep Loki and syslog remote credentials in `secrets.yml`; never persist them in `server.yml` or a push URL.
- Default `branding.title` to IDEA.md's `app_name` (`Qurvynex`); use it as the application display name unless an explicit config value overrides it.
- Keep server config, area files, secret files, help, and documentation synchronized.
- Respect mode-specific behavior and server/operator allowlists.
- Keep CORS resolution aligned with PART 16: wildcard allows all without credentials and ignores `DOMAIN`/learned sources; empty disables CORS; every list policy is additive with `DOMAIN` and trusted-proxy-learned origins, and credentials require an exact list match.
- Treat `server.mode` as fixed at process start; config reload reports a restart-required warning and never changes live mode state.
- Keep `AppMode` limited to `AppModeProduction`, `AppModeDevelopment`, and `AppModeDebug`; `MODE=debug` defaults the separate debug flag on, while an explicitly supplied `--debug` or non-empty `DEBUG` value (truthy or falsey) always wins. Report the configured mode as `production`, `development`, or `debug`, with ` [debugging]` only when the flag is enabled.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Where is operator configuration stored? | Generated OS config directory files. | PART 5, 12 |
| Can settings be changed through a runtime API? | No; file-only configuration. | PART 5 |
| Does the legacy owner-cookie window restart on each startup? | No; its UTC deadline is persisted once. | PART 10, 11 |
| Can metrics authentication be disabled? | Only through the explicit firewalled-network exception; default bearer-token auth remains required. | PART 20 |

## QUICK REFERENCE
Read configuration defaults and path security before changing fields; update validation, tests, CLI help, and docs together.

---
For complete details, see AI.md PART 5, 6, 12
