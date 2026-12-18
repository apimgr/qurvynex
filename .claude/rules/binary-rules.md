# Binary Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never build, test, or run Go binaries on the host; use `casjaysdev/go:latest` through approved project commands.
- Never enable CGO or omit `CGO_ENABLED=0` for builds.
- Never omit the required `shortner-cli` companion or its shared CLI behavior.
- Never print secrets, tokens, or passwords in CLI output or logs, except the newly generated operator token in the first-start server banner; later starts print no token line.
- Root-run maintenance commands repair runtime directories and ownership, then drop to the service identity before database access or application-file writes.

## CRITICAL - ALWAYS DO
- Build static server and CLI binaries for Linux, macOS, Windows, and FreeBSD on amd64 and arm64.
- Keep command-line parsing, validation, help, color, language, and NO_COLOR behavior aligned with AI.md.
- Direct screen-reader users to line-oriented CLI commands; the full-screen TUI redraws and is not the accessible path.
- Treat recognized command names as commands; unmatched first words remain bare search input where supported, and `-- <term>` explicitly forces a search term.
- Resolve `{PROJECT_NAME}_SERVER_PRIMARY` before generic `DOMAIN`/`PORT`; check every candidate with `/api/autodiscover`, and never save either environment source. If no embedded `OfficialSite` exists or any default candidate fails, interactive use opens the setup wizard when no candidate works; noninteractive use reports setup instructions.
- Explain the canonical server update branch setting accurately; it is server configuration and does not alter the client's server-following update channel.
- Warn about server/CLI version incompatibility only when their major versions differ; minor and patch differences are compatible.
- Keep the rolling devel platform-binary artifacts in the standalone `devel.yml` workflow; the `:devel` container image is built only by the Docker workflow.
- Strip optional leading `v` or `V` from stable and SemVer-beta tag versions; timestamp beta versions keep their full tag. Compare server update candidates by strict SemVer, beta format ordering, and publication time across formats.
- Compare CLI versions by declared format: stable SemVer, timestamp beta, SemVer beta, or devel commit ID. Different beta formats and cross-format versions are incomparable.
- Implement the client as a complete API client with the specified token discovery, first-run, and context behavior.
- Update help, man pages, completions, docs, and tests when commands or flags change.
- Keep the server `--maintenance` allowlist and help output exact to PART 8; security report export uses `security export TRACKING_ID --output FILE`, and the specified setup-token, PGP, secret rotation, masked token, and scheduler-history operations retain their authorization and confirmation rules.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Is the companion client required? | Yes, `shortner-cli`. | PART 32 |
| Is CGO allowed? | No. | PART 7 |

## QUICK REFERENCE
CI builds all eight OS/architecture pairs; validate both binaries and their help/translation surfaces.

---
For complete details, see AI.md PART 7, 8, 32
