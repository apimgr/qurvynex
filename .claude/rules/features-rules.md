# Features Rules (PART 17, 18, 19, 20, 21, 22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add premium tiers, license keys, paywalls, or feature gating.
- Never use external cron or duplicate the built-in scheduler.
- Never expose internal metrics outside their specified loopback/internal visibility.
- Never weaken backup encryption, restore validation, or update integrity checks.

## CRITICAL - ALWAYS DO
- Keep notifications, scheduler jobs, GeoIP, metrics, backups, and updates complete and configurable as specified.
- Keep metrics limited to the Prometheus and Grafana services; remote Loki is an optional log-delivery sink, not a metrics endpoint.
- Back up referenced remote syslog TLS files and restore them to the same config SSL paths, preserving private client-key mode `0600`.
- Use the built-in scheduler for periodic tasks and make task execution safe to retry.
- Run log rotation on its fixed UTC schedule regardless of `scheduler.timezone`.
- Encrypt backups using the specified password-based protection and verify before restore.
- Daily and hourly incrementals each occupy one rolling slot and may protect different base fulls; neither consumes a count-retention slot. Size pruning counts all files but preserves both incrementals and both named bases, logging the specified warning if the protected sets alone exceed the target.
- Keep update downloads, checksums/signatures, and release metadata validated.
- Order stable server updates by strict SemVer and beta updates by timestamp or SemVer-beta within format; compare unlike formats by exact release publication time. CLI timestamp-beta and SemVer-beta versions are separate incomparable formats.
- `update.branch` controls the server's update channel and the CLI release channel advertised by autodiscover; the client itself follows its configured server.
- Release checksum manifests cover every other staged asset, excluding both checksum manifests, and are generated from one captured asset list.
- Keep feature settings, localized UI, docs, and tests synchronized.
- Render notification event values from server-side event records; translate the enumerated `channel`, `stage`, `cause`, and `status` values before display, preserve unknown values, and keep update/recovery template variables aligned in every locale.
- `public_ip_refresh` queries `ifcfg.us`, then `ifconfig.co`, `ifconfig.me`, `api.ipify.org`, `icanhazip.com`, and `checkip.amazonaws.com` over each address family. Accept only HTTP 200 responses containing a bare public IP; fall through on errors and use a local global-unicast IPv6 address only when external IPv6 lookup fails.
- Every backup manifest records `source_driver`; an older archive without it counts as SQLite only when its contents list `server.db`.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| External cron? | No, use the built-in scheduler. | PART 18 |
| Is log rotation timezone-configurable? | No; it is evaluated in UTC. | PART 11, 18 |
| What does `max_total_size` cap? | A target after count retention; protected incremental restore sets are retained even when they exceed it. | PART 21 |
| Paid feature tiers? | No, all features are free and available. | PART 1 |

## QUICK REFERENCE
Feature changes cross config, storage, scheduler, security, i18n, pages, docs, and API surfaces as applicable.

---
For complete details, see AI.md PART 17, 18, 19, 20, 21, 22
