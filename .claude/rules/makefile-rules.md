# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never call Makefile targets from CI/CD; workflows use explicit commands.
- Never run Go builds/tests directly on the host.
- Never write runtime or test data into the project source tree.

## CRITICAL - ALWAYS DO
- Use Makefile targets for local development/build/test entry points as specified.
- Run Go toolchain work through the approved `casjaysdev/go:latest` Docker image.
- Keep local binaries and release outputs under `$PROJECT_TMP_DIR/go/bin/` and `$PROJECT_TMP_DIR/go/release/`; keep the shared module and build caches under `$PROJECT_TMP_DIR/go/mod/` and `$PROJECT_TMP_DIR/go/build/`.
- Keep coverage, runtime data, logs, and disposable outputs under `$PROJECT_TMP_DIR/runs/{run-id}/`; never create generated output in the checkout.
- Keep target names, help output, and documented commands accurate.
- For release archives, create SHA-256 and SHA-512 manifests from the staged asset list, including every other release asset and excluding both manifests themselves.
- Keep release version extraction consistent with stable `MAJOR.MINOR.PATCH` tags with optional `v`/`V`, and timestamp or SemVer-beta tags; remove a version prefix without renaming the immutable tag.
- `make test` runs local toolchain checks and the basic binary tier; provider-specific security and policy jobs are CI-only, so a green local gate does not claim CI is green.
- Keep the Makefile's six specified targets only. Disposable Docker runs use `--rm --no-healthcheck`, random eight-lowercase-hex project names, memory/CPU/CPU-share caps, and a timeout; test networks use private random project names and exact trap cleanup.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Are Make targets used by CI? | No; CI spells out explicit commands. | PART 25, 27 |

## QUICK REFERENCE
Run the documented Make target locally; ensure each target uses explicit random container names, cleanup, caps, and correct environment.

---
For complete details, see AI.md PART 25
