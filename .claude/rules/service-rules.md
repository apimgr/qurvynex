# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never perform service installation, privilege, or lifecycle operations on the host during tests.
- Never run the daemon with unnecessary privileges or weaken ownership/permission boundaries.
- Never ship service units that reference stale binary paths, flags, or config locations.

## CRITICAL - ALWAYS DO
- Follow the privilege transition and least-privilege startup sequence in PART 23.
- On Windows, request UAC only for an explicitly requested operation in an interactive desktop; offer console `runas` only after explicit choice in an interactive console, never capture or pass passwords.
- On Unix, `su` is never evidence that escalation is available and never independently triggers a prompt; it is only a final post-consent terminal fallback after detected methods fail.
- Provide and maintain the supported systemd, OpenRC/runit, SysV, and launchd service integrations from PART 24.
- Test service lifecycle behavior in the prescribed isolated environment.
- Keep generated unit files, CLI help, installation docs, and platform support aligned.
- Treat `server.mode` as a restart-required setting; a config reload logs it and leaves process mode unchanged. Keep raw protocol listener profiles separate with their own bind address, port, TLS, and authentication behavior.
- Read `data.dir`, `log.dir`, `cache.dir`, and `backup.dir` from merged config before staged-update inspection; CLI and environment overrides retain precedence. No raw listener profiles are enabled for this project's HTTP-only ingress.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Where do service tests run? | Isolated Incus/container environments, never host. | PART 28 |

## QUICK REFERENCE
Any service change needs lifecycle, restart/failure, permissions, and install/uninstall coverage.

---
For complete details, see AI.md PART 23, 24
