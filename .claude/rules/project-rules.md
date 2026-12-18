# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never place Docker files outside `docker/` or runtime data in the source tree.
- Never invent project variables, official URLs, license details, or product behavior.
- Keep LICENSE.md current with code dependency licenses; review bundled content item by item for its license and provenance before distribution.
- Never add a forbidden or duplicate project file; inspect the allowed/forbidden file rules first.
- Never change frozen `internal_name` or `internal_org` values without explicit direction and a full migration plan.

## CRITICAL - ALWAYS DO
- Keep README and project structure synchronized with actual server, client, install, and Docker behavior.
- Follow the exact source, docs, runtime-data, and build-output paths in AI.md.
- Preserve project variables in IDEA.md; resolve template values from that file.
- Use the platform-specific paths and permissions defined by the OS path rules.
- Keep runtime state out of the source tree; persistent non-secret state belongs in its specified database table, not configuration or schema-version metadata.
- ReadTheDocs dependencies live in `docs/requirements.txt`; never add a root-level `requirements.txt` for MkDocs.
- Keep the Go source under `src/`, including `src/config`, `src/mode`, `src/paths`, `src/ssl`, `src/scheduler`, `src/svcmgr`, and `src/server`; keep container files under `docker/` and tests under `tests/`.
- Keep `AGENTS.md` as a real, byte-for-byte copy of the root `CLAUDE.md` loader.
- Use `server.yml` as the generated configuration filename; never commit generated config, secrets, or runtime state.
- Always serve the required `security.txt` and `llms.txt` entries; do not add an enable/disable switch. A `{data_dir}/web/.well-known/llms.txt` override applies only to clearnet requests.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Where are container definitions? | Under `docker/`. | PART 3 |
| Where does runtime data go? | OS-specific config/data/log/cache paths, never source files. | PART 4 |
| Where do persistent owner-cookie migration deadlines live? | In the database `server_state` record, inserted once and never extended by restart/config changes. | PART 10, 11 |

## QUICK REFERENCE
README is user-facing and current; docs are in `docs/` for ReadTheDocs; generated runtime configuration is not committed.

---
For complete details, see AI.md PART 2, 3, 4
