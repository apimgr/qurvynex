# AI Rules (PART 0, 1, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never modify AI.md; it is the read-only source of implementation requirements.
- Never guess product behavior or skip a relevant PART. Search the spec, follow references, and ask only when it is genuinely silent or contradictory.
- Never add unspecified features, stubs, TODO/FIXME/HACK comments, or commented-out code.
- Never treat existing code, docs, TODO files, or audit files as authoritative over AI.md.
- Never make project workarounds in host configuration, another repository, or global tool configuration.

## CRITICAL - ALWAYS DO
- Read the relevant complete AI.md PART and its FINAL checklist before changing code or docs.
- Before editing, inventory the whole topic: list its terms, synonyms, paths, limits, and scope words; grep them across implementation, tests, docs, configuration, i18n, templates, examples, checklists, CI, Makefile, rule guides, IDEA.md, TODO.AI.md, and AI.md; read each hit and classify it as change, keep with reason, or reference; repeat the search after edits and report the inventory.
- After AI.md changes, refresh every rule guide when AI.md is newer; use only current AI.md text and preserve each guide's assigned PART scope.
- Treat IDEA.md as product intent and variables; AI.md controls implementation. Do not edit project variables without user confirmation.
- Every IDEA-defined route outside AI.md includes its complete method/path, auth and role, bounded request, response/statuses, persistence, failure behavior, owner selection, and audit contract before implementation.
- Search before adding; preserve existing user work and make targeted changes.
- Keep implementation, server-rendered pages, API schemas, docs, tests, and deployment files synchronized.
- Verify actual behavior with the project-required checks and report exact commands/results.
- Follow the project commit workflow and never bypass hooks.
- Keep `.claude/memory/MEMORY.md` as a frontmatter-bearing index; record only durable project discoveries that are not already in AI.md or the rule guides.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Which specification wins? | AI.md; it is read-only. | PART 0 |
| Where do project features and variables come from? | IDEA.md; variables are user-confirmed. | PART 0 |
| What if AI.md contradicts itself? | Record the AI.md-only defect in the named API-template issue log after searching it. | PART 0 |
| How should cross-references be handled? | Read the referenced PART, then return and finish the original PART. | PART 0 |

## TERMINOLOGY
| Term | Meaning |
|---|---|
| Server | Main `qurvynex` binary and web/API service. |
| Client | Required companion `qurvynex-cli` binary. |

## QUICK REFERENCE
Before each edit: read the current file, reread its relevant AI.md clauses, search for existing behavior, then update paired docs/pages and verify.

For project initialization, check the applicable rule guides, `.claude/memory/`, and both TODO files; refresh stale rule guides when AI.md is newer. Keep AI.md read-only and retain the root `CLAUDE.md`/`AGENTS.md` byte-for-byte loader copy.

---
For complete details, see AI.md PART 0, 1
