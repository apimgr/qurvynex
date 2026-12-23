# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never put Dockerfiles or Compose files outside `docker/`.
- Never copy or symlink prebuilt host binaries into an image; build inside the image workflow.
- Never run production or development Compose files during AI testing.
- Never use project-directory runtime volumes or host networking for tests.

## CRITICAL - ALWAYS DO
- Use the specified multi-stage, static, non-root image design and exact runtime paths.
- Keep production, development, and test Compose configurations distinct.
- Use `docker/docker-compose.test.yml` only through the project test scripts and isolate runtime data in project-scoped temp directories.
- Scan built images and verify published image metadata and behavior.
- Branch-triggered image builds follow the documentation-only filter; version/beta tags and scheduled runs remain independent triggers.
- Normalize optional `v` or `V` from stable and SemVer-beta image versions; preserve the beta suffix and keep timestamp beta tags unchanged.
- `docker/Dockerfile.dev` and the `:devel` image are built/published only by the dedicated Docker workflow job (04:00 UTC schedule and eligible main push); `devel.yml` publishes platform binaries, never an image.
- Remove an exact project container with `docker rm -v` so its anonymous volumes are removed too; never remove named or unrelated volumes.
- Name every disposable container `{project_name}-XXXXXXXX` with eight lowercase hexadecimal characters; name sidecars `{project_name}-{service}-XXXXXXXX`. Use `--rm`, `--no-healthcheck`, memory/CPU/CPU-share caps, and bounded timeouts; detached log-preserving containers need exact-name stop and removal.
- Give each test network a private random `{project_name}-XXXXXXXX` name and remove it by exact name in a cleanup trap registered before resource creation. Never use the default bridge or host network for tests.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|---|---|---|
| Where are Docker files? | `docker/`. | PART 26 |
| May AI run production Compose? | No. | PART 28 |

## QUICK REFERENCE
One-off containers and test networks must use random project names and exact cleanup; remove only resources created for this task.

---
For complete details, see AI.md PART 26
