# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use Makefile targets in CI.
- Never use unpinned third-party actions, excessive workflow permissions, unsafe fork-triggered publishing, or exposed secrets.
- Never omit a required provider workflow or any of the eight platform builds.
- Never report completion after push without checking the resulting CI run.

## CRITICAL - ALWAYS DO
- Keep GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows aligned with the same explicit build/test/security behavior.
- Build with `CGO_ENABLED=0` for Linux, macOS, Windows, and FreeBSD on amd64 and arm64.
- Set Go module and build caches to `$PROJECT_TMP_DIR/go/mod/` and `$PROJECT_TMP_DIR/go/build/` in every CI Go container; keep coverage and disposable run data under `$PROJECT_TMP_DIR/runs/{run-id}/`.
- Generate API specification candidates under the run directory and compare them with committed snapshots; CI must fail on drift without rewriting the checkout.
- Run vet, staticcheck, coverage tests, vulnerability scans, secret scans, workflow policy, and image security checks as specified.
- Pin actions to verified full commit SHAs and use least-privilege permissions.
- Publish only verified artifacts with checksums, SBOM, release notes, and provenance/attestation where required.
- Filter markdown-only/documentation-only branch push and pull-request events before jobs start; retain tag, manual, and scheduled triggers, including the weekly full-history secret scan.
- Check CI only for pushes that start a branch workflow; after any such push, resolve failures and verify the resulting run.
- Generate both checksum manifests from the same staged asset list; each covers all other release assets and neither includes either manifest.
- Keep the 03:00 rolling devel platform-binary release separate from the 04:00 `:devel` container image; only the Docker workflow/job builds or publishes that image.
- Accept stable tag refs as `MAJOR.MINOR.PATCH`, `vMAJOR.MINOR.PATCH`, or `VMAJOR.MINOR.PATCH`; beta refs are timestamp `YYYYMMDDHHMMSS-beta` or SemVer `MAJOR.MINOR.PATCH-beta`, optionally prefixed by `v` or `V`.
- Release preflight rejects non-tag refs, invalid tags, whitespace/control characters, and tags that do not resolve to checked-out HEAD. Manual dispatch reruns an existing tag ref and never creates a tag.
- Normalize an optional leading `v` or `V` from the embedded version, while preserving the exact immutable tag in the release record.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| CI uses Makefile? | No; commands are explicit. | PART 27 |
| Required platform matrix? | Eight OS/architecture pairs. | PART 7, 27 |
| Do documentation-only branch events start CI? | No; branch workflows filter them before jobs, while scheduled and tag runs remain active. | PART 27 |
| Which workflow produces the rolling `devel` platform artifacts? | `devel.yml`; the `:devel` container image belongs only to `docker.yml`'s dedicated job. | PART 27 |

## QUICK REFERENCE
After pushing, inspect the provider run, resolve failures, and verify the final run is green.

---
For complete details, see AI.md PART 27
