# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never store passwords with bcrypt; use Argon2id where the spec requires password hashing.
- Never store API tokens in plaintext; store SHA-256 hashes and reveal plaintext only at creation/reveal flows specified by AI.md.
- Never add an external runtime dependency beyond available Tor and i2pd overlay daemons.
- Never expose overlay addresses through HTTPS redirects, HSTS, or insecure-request upgrades.
- Never add an external cron scheduler.

## CRITICAL - ALWAYS DO
- Validate inputs and use consistent error, cache, database, security, and audit patterns.
- Use transactional, additive migrations that preserve existing user data.
- Give every SQLite file separate serialized write and query-only read handles; always roll back a write transaction after callback or commit failure.
- Root-run CLI maintenance prepares and repairs app paths, then drops to `{internal_name}:{internal_name}` before opening the database or writing app data.
- After schema creation and updates, verify every declared table and column; a missing element marks the affected database anomalous and gates its writes. Never identify corruption by parsing driver error text.
- Auto-enable Tor when available; compute I2P's default from the host/container context in PART 31.2.
- Protect credentials and tokens in logs and errors; retain security auditability.
- Keep the built-in scheduler responsible for periodic work.
- Use the specified HMAC-SHA-256 identity for rate counters; standard API limits use weighted fixed windows, while browser reports use PART 11's shared per-IP token bucket. Never persist raw IPs, tokens, or token prefixes as rate-limit keys.
- Keep full canonical clearnet IPs in click records, report security audit events, and access/security logs for investigation and abuse blocking; never hash, truncate, or anonymize them. The PART 11 consent-event IP rule is an explicit event-specific exception, and Tor uses its circuit identity or `tor` sentinel.
- Evaluate log rotation in UTC, independent of the configurable scheduler timezone.
- Persist cookie-migration deadlines atomically in non-secret `server_state`; keep audit records in the prescribed append-only, verifiable format.
- Keep `server.token` stable: generate it only when absent or blank; never silently replace or rotate a nonempty configured value. Primary owner tokens never expire; cookie expiry and refresh do not change the token, and restore changes no token records.
- Keep remote log delivery asynchronous with bounded queues, secret redaction, bounded retries, and non-recursive local queue warnings; remote failures never affect requests.
- Route security events through the configured `security.log` formatter and redact credentials before local or remote delivery. Fail2ban support writes logs and documents operator-owned rules; it never edits Fail2ban or firewall state.
- Use Loki as an outbound log sink. `/server/metrics/loki` exposes only the authenticated local delivery-status JSON defined in AI.md PART 20; it never returns Loki streams or log content.
- Keep token views masked on ordinary GETs. Token issue, reveal, rotation, and revocation require their explicit POST actions; browser credentials use HttpOnly cookies and never JavaScript-readable storage.
- Keep metrics bearer authentication enabled by default; the sole exception requires the explicit unauthenticated setting on a firewalled internal network.
- Select display timezone from request context: Tor uses UTC; other requests use configured `TZ` (default `America/New_York`); requestless formatting takes an explicit IANA zone.
- Never expose project, operator, or profile contact email on I2P requests; security/contact/DPO pages and footers omit it, while contact-form review may display the visitor's own submitted address.
- A local SQLite mirror of a remote database is one SQLite file with one shared namespace; server and users tables must have unique remote names, and colliding shared table names receive both schema prefixes. Scoped queries resolve through the same table-name function.
- Include the active database driver as `source_driver` in full and incremental backup manifests; restore may use it only to decide whether to seed an empty remote database, never to skip validation.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| API token storage? | SHA-256 hash; never plaintext at rest. | PART 11 |
| Tor default? | Auto-enable when available. | PART 31.1 |
| I2P default? | Off on hosts/VMs; on by computed default in application containers. | PART 31.2 |
| What identifies rate-limit buckets? | HMAC-SHA-256 of canonical identity and endpoint class. | PART 10, 11 |

## QUICK REFERENCE
Database changes require safe migrations, tests, data-flow review, and matching operator documentation.

---
For complete details, see AI.md PART 9, 10, 11, 31
