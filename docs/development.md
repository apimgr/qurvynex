# Development Guide

This project is spec-driven. `AI.md` in the repository root is the
authoritative specification and is **read-only** — never edit it. Project
specifics (name, org, business logic) live in `IDEA.md`. A `TODO.AI.md` is
used when the project has a multi-item implementation backlog. `CLAUDE.md`
and `.claude/rules/*.md` are condensed quick references to `AI.md`.

## Prerequisites

- **Docker** — every build, test, and lint run happens inside a container.
  Never build on the local machine.
- **Make** — local development only. CI/CD never invokes `make`; the
  workflows use explicit `go` commands.
- **Go** — supplied by the `casjaysdev/go:latest` toolchain image. The
  module targets the latest stable Go (`go 1.26` in `go.mod`); no Go
  installation is required on the local machine.

## Repository Layout

| Path | Contents |
|------|----------|
| `src/` | All Go source. `src/main.go` is the server entry point. |
| `src/client/` | The `qurvynex-cli` client binary: `main.go`, `cmd/`, `config/`, `paths/`, `api/`, `tui/`, `setup/`. |
| `src/server/template/`, `src/server/static/` | Embedded HTML templates, CSS, JS, and email templates. |
| `tests/` | Shell test entry points and the chromedp browser suite. |
| `docker/` | `Dockerfile`, `Dockerfile.dev`, compose files, and the runtime rootfs overlay. |
| `docs/` | This ReadTheDocs documentation set — nothing else belongs here. |
| `scripts/` | Helper scripts. |
| `${TMPDIR:-$HOME/.local/tmp}/apimgr/qurvynex/go/` | Persistent Go module/build caches and local build/release outputs. |
| `${TMPDIR:-$HOME/.local/tmp}/apimgr/qurvynex/runs/` | Disposable coverage, runtime, test, and log data. |

Key packages under `src/`:

| Package | Responsibility |
|---------|----------------|
| `config` | `server.yml` schema, defaults, load/save, validation, env overrides |
| `paths` | Per-platform path resolution, privileged/unprivileged/container detection |
| `mode` | `production`/`development` and debug resolution |
| `db` | SQLite schema and CRUD (links, clicks, API tokens, scheduler, security reports) |
| `server` | Router, middleware, handlers, security headers, well-known files |
| `security` | Token generation/hashing, Argon2id, rate-limit identity keys, slug/short-code generation, bot detection, AES-GCM sealing |
| `apperr` | Canonical error envelope and HTTP status mapping |
| `applog` | Log formatters, file logger, audit logger, in-memory ring buffer |
| `notify` | Email templates, SMTP detection, RFC 5322 message sending |

Built-in email templates reference `email.<event>.subject` and
`email.<event>.body` keys in the embedded locale catalog. Operator messages use
`i18n.default_language`; unsupported or untranslated keys resolve to
English. Custom files in `template/email/` may use the same `{{t:key}}`
notation or literal text, and are reloaded for every send.

Web pages use one parsed template set: `layout/base.tmpl`,
`layout/public.tmpl`, the shared shell and public partials, and one file from
`template/page/`. The base shell owns the document head, skip links, banner
dock, toast, consent dialog, and scripts. The public layout supplies the
header, page main region, footer, and mobile navigation drawer. Each page
defines only its `content` block; the renderer executes the `base` template.
The project has no account or admin layouts because it defines no regular
user accounts or admin web panel.
| `scheduler` | Internal cron-equivalent task scheduler |
| `geoip` | Offline GeoIP lookup and database updates |
| `metrics` | Prometheus registry and instrumented collectors |
| `backup` | Encrypted archive create/verify/restore and retention |
| `updater` | Self-update over GitHub Releases |
| `service` | Privilege escalation, system account, init-system integration |
| `certmgr`, `fqdn` | Certificate lookup/ACME and FQDN resolution |

The HTTP handler caps active request work at the configured
`limit.max_active_requests` value, or the CPU-scaled default when it is
omitted. Saturation returns `503 Service Unavailable` with
`Retry-After: 1`; idle keep-alive connections do not hold worker slots.

## Build

```bash
git clone https://github.com/apimgr/qurvynex
cd qurvynex
make build
```

All build and test `make` targets run inside `casjaysdev/go:latest` with
`CGO_ENABLED=0` and `GOFLAGS=-buildvcs=false`:

| Target | Description |
|--------|-------------|
| `make build` | Build debug binaries for all 8 target platforms into `$PROJECT_TMP_DIR/go/bin/` |
| `make test` | Run lint and vulnerability checks, Go tests with the 60% coverage gate, then the Docker basic suite through `tests/run_tests.sh` |
| `make release` | Build production binaries, source archive, and checksums in `$PROJECT_TMP_DIR/go/release/`; it does not tag or publish |
| `make docker` | Build the local-platform container image without pushing |
| `make clean` | Remove `$PROJECT_TMP_DIR/go/bin/` and `$PROJECT_TMP_DIR/go/release/` |
| `make help` | List the supported targets (also the default target) |

Target platforms are `linux`, `darwin`, `windows`, and `freebsd`, each on
`amd64` and `arm64` — eight binaries, all statically linked with no CGO.

Build metadata is embedded via `-ldflags` into
`src/common/version`: local Makefile builds use `$VERSION`, then a non-empty
`release.txt`, then the seven-character commit ID (or `devel` outside git).
CI never reads `release.txt` or `$VERSION`: stable releases use SemVer from the
pushed tag with an optional leading `v` or `V` removed, beta builds use either
`YYYYMMDDHHMMSS-beta` or `MAJOR.MINOR.PATCH-beta` (also allowing an optional
leading `v` or `V`), and devel builds use the seven-character commit ID.
`--version` prints `{project_name} {project_version} ({short_commit})` on its
first line, followed by the build date, Go version, and OS/architecture.
`CommitID`, `BuildEpoch`, and `OfficialSite` (from `site.txt`) are also
embedded.
The CLI checks the embedded `OfficialSite` with `/api/autodiscover` as its
last server candidate and uses it only when the response identifies Qurvynex.

### Building without Make

CI uses explicit toolchain commands rather than Make targets. To reproduce its
binary build locally while keeping caches and outputs outside the checkout:

```bash
PROJECT_NAME=qurvynex
PROJECT_ORG=apimgr
INTERNAL_NAME=qurvynex
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
BIN_DIR="$PROJECT_TMP_DIR/go/bin"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
make --no-print-directory docker-guard
RUN_ID="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
RUN_DEADLINE=$(( $(date +%s) + ${DOCKER_TIMEOUT:-3600} + 60 ))
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "qurvynex-$RUN_ID" --label "owner=qurvynex" --label "deadline=$RUN_DEADLINE" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$PWD:/app" \
  -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app \
  -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  casjaysdev/go:latest \
  sh -c 'go run ./src/api-spec-check && go build -buildvcs=false -trimpath -o "$PROJECT_TMP_DIR/go/bin/qurvynex" ./src'
```

### Docker image

```bash
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker buildx build --load -f docker/Dockerfile -t qurvynex:local .
bash docker/verify-image.sh qurvynex:local
```

The image is a multi-stage build: `casjaysdev/go:latest` compiles the
binary, `alpine:latest` runs it under `tini` as PID 1 with
`STOPSIGNAL SIGRTMIN+3` and a `HEALTHCHECK` that calls
`qurvynex --status`. The image verification checks its required runtime
tools, health route, Tor/I2P lifecycle and normalized status fields, and
overlay bootstrap behavior.

## Run a Debug Build in Docker

```bash
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/apimgr/qurvynex"
umask 077
mkdir -p "$PROJECT_TMP_DIR/runs"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/qurvynex-XXXXXX")
mkdir -p "$RUN_DIR/config" "$RUN_DIR/data"
RUN_ID="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
RUN_DEADLINE=$(( $(date +%s) + ${DOCKER_TIMEOUT:-3600} + 60 ))
NETWORK_NAME="qurvynex-$RUN_ID"
trap 'docker stop "qurvynex-server-$RUN_ID" >/dev/null 2>&1 || true; docker rm -v "qurvynex-server-$RUN_ID" >/dev/null 2>&1 || true; docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true; rm -r -- "$RUN_DIR"' EXIT INT TERM
make --no-print-directory docker-guard
docker network create --driver bridge --label "owner=qurvynex" --label "deadline=$RUN_DEADLINE" "$NETWORK_NAME" >/dev/null
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "qurvynex-server-$RUN_ID" --label "owner=qurvynex" --label "deadline=$RUN_DEADLINE" --network "$NETWORK_NAME" \
  --memory=2g --cpus=2 --cpu-shares=256 \
  -p 8080:8080 \
  -v "$PROJECT_TMP_DIR/go/bin:/app:ro" \
  -v "$RUN_DIR/config:/config" \
  -v "$RUN_DIR/data:/data" \
  alpine:latest /app/qurvynex --debug --mode development \
  --config /config --data /data --address 0.0.0.0 --port 8080
```

The server runs inside a disposable `alpine:latest` container; never execute
the project binary directly on the local machine. On first run it creates `server.yml`
and private `secrets.yml` under `RUN_DIR/config`, generates the operator
token, and prints the startup banner. See
[Configuration](configuration.md) for platform paths. Stop the container with
Ctrl+C, then remove only this disposable `RUN_DIR` when finished.

## Testing

```bash
make test
```

This runs `go vet`, `staticcheck`, `govulncheck`, ShellCheck and `shfmt`,
then `go test -v -cover ./...` inside the toolchain container. It fails if
total coverage drops below 60%, then runs `tests/run_tests.sh` for the basic
binary checks. The test run sets `TMPDIR` to its project-scoped run directory,
so coverage files and `t.TempDir()` data stay under `$PROJECT_TMP_DIR/runs/`;
the run directory is removed when the command exits.

The shell entry points in `tests/` layer integration testing on top:

| Script | Purpose |
|--------|---------|
| `tests/run_tests.sh` | Docker-only basic suite; runs `tests/docker.sh` and never falls back to Incus |
| `tests/docker.sh` | Builds the server and client in `casjaysdev/go:latest`, then runs the binary suite inside a disposable `alpine:latest` container. The shipped image contract is checked after an image build and in CI. |
| `tests/incus.sh` | Same suite inside `images:debian/trixie`, plus a real systemd service install/uninstall lifecycle |
| `tests/suite.sh` | The shared in-container suite (binary info, first run, health, content negotiation, well-known, frontend pages, link CRUD, redirect/410/404, stats, token authorization, the `qurvynex-cli` client, rate limiting) |
| `tests/docs-test.sh` | Strict MkDocs Material build with output in a project-scoped temporary directory |
| `tests/test_content_negotiation.sh` | Standalone negotiation matrix against any running instance |
| `tests/e2e.sh` + `tests/e2e/` | chromedp browser suite behind the `e2e` build tag; standalone, never invoked by `run_tests.sh` |

Run the Debian systemd and Alpine OpenRC full-app checks explicitly with
`bash tests/incus.sh all`. They are separate from `make test` and are never
selected by a Makefile variable.

`tests/assert.sh` and `tests/common.sh` hold shared helpers. All runtime
and test data goes to `$PROJECT_TMP_DIR/runs/{run-id}/` — never the project
directory. The shared Go caches use `$PROJECT_TMP_DIR/go/mod/` and
`$PROJECT_TMP_DIR/go/build/`.

`tests/incus.sh` is the explicit Incus full-app suite. The e2e suite is tagged so `go test ./...` still builds without a browser:

```bash
bash tests/e2e.sh
```

The performance acceptance run is an explicit Docker run. It holds 500,000
connections for three minutes, then closes the excess connections in steps of
no more than 5,000 per second and runs a two-minute resource soak at 50,000
connections on the same server process. A separate 24-hour soak is available
only when explicitly requested:

```bash
bash tests/performance-test.sh soak
```

Run the acceptance contract with:

```bash
bash tests/performance-test.sh acceptance
```

It starts the production `/server/healthz` handler in one container and the
load generators in separately addressed containers. The acceptance run opens
500,000 HTTP/1.1 keep-alive connections at no more than 5,000 new connections
per second, sends a valid health request first on every connection, then
repeats the request at intervals shorter than half the configured idle
timeout. It holds the full target for three minutes and counts only connections
that remain open and return valid responses. Without restarting the server, it
reduces the load to 50,000 connections and holds them for two minutes, with one
health request per connection every 30 seconds. The optional long soak uses
the same load for 24 hours. None of these runs are part of routine `make test`.

The server container defaults to 32 GiB and four CPUs. Generator containers
are separately resource-limited, and enough are created to provide distinct
source addresses within the available ephemeral-port range. The external
report records local machine and container resource settings, kernel connection
settings, connection ramp, request latency, and memory/descriptor/goroutine
stability. The temporary run directory is removed when the test exits; the
acceptance report remains under `$PROJECT_TMP_DIR/performance-reports/`.
Capacity requires exactly 500,000 connections and a three-minute hold, then
the same-server acceptance soak uses 50,000 connections for two minutes. The
optional long soak defaults to 50,000 connections and 24 hours. The acceptance
run uses the specified 120-second idle-timeout default, with staggered health
requests sent more frequently than every 60 seconds. Use
`QURVYNEX_PERF_CONNECTIONS`, `QURVYNEX_PERF_IDLE_TIMEOUT`,
`QURVYNEX_PERF_MEMORY`, `QURVYNEX_PERF_CPUS`,
`QURVYNEX_PERF_GENERATOR_MEMORY`, and `QURVYNEX_PERF_GENERATOR_CPUS` to size
the explicit run. `QURVYNEX_PERF_GOGC` sets the server container's Go GC
target for a diagnostic run and defaults to Go's standard value of `100`; the
selected value is included in the report. Reduced soak loads are diagnostic
and do not satisfy capacity acceptance.

## Linting

```bash
PROJECT_NAME=qurvynex
PROJECT_ORG=apimgr
INTERNAL_NAME=qurvynex
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$GO_CACHE" "$GO_BUILD"
make --no-print-directory docker-guard
RUN_ID="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
RUN_DEADLINE=$(( $(date +%s) + ${DOCKER_TIMEOUT:-3600} + 60 ))
docker run --rm --no-healthcheck \
  --name "qurvynex-$RUN_ID" --label "owner=qurvynex" --label "deadline=$RUN_DEADLINE" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$PWD:/app" \
  -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app \
  -e PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  casjaysdev/go:latest sh -c 'gofmt -l ./src && go vet ./... && staticcheck ./...'
```

`gofmt -l` must print nothing, and `go vet` and `staticcheck` must both be
clean. The same checks run as the `lint` job in `.github/workflows/ci.yml`.

## Continuous Integration

Workflows live in `.github/workflows/`:

| Workflow | Trigger | Jobs |
|----------|---------|------|
| `ci.yml` | code-changing push / PR, plus a weekly Monday cron | Markdown/docs/`.claude`-only branch changes are filtered; weekly full-history security scanning remains enabled. Jobs: `lint`, `secret-scan`, `workflow-policy`, `test` (60% gate), `build`, `vuln-scan`, `image-scan` |
| `release.yml` | stable SemVer tag push (optional `v`/`V`) | 8-platform build matrix, SBOM, sha256/sha512 checksums, build provenance attestation, GitHub Release |
| `beta.yml` | timestamp or SemVer `*-beta` tag push | Prerelease build |
| `devel.yml` | 3am UTC cron and code-changing push to the default branch | Rolling platform-binary `devel` release artifacts; Markdown/docs/`.claude`-only pushes are filtered |
| `docker.yml` | non-documentation main push / version or beta tag / 4am UTC schedule / dispatch | Multi-arch (`linux/amd64`, `linux/arm64`) standard and `:devel` images pushed to `ghcr.io` |

Equivalent CI/CD pipelines are maintained for GitHub Actions, GitLab CI,
Gitea Actions, Forgejo Actions, and Jenkins. Each provider runs explicit
commands rather than Make targets and includes build, test, lint, coverage,
secret and vulnerability scans, stable and beta releases, devel builds, and
container image publishing. Third-party CI images and GitHub Actions are
pinned to immutable digests or full commit SHAs; the maintained
`casjaysdev/go:latest` toolchain image is the documented exception.

The beta workflow starts when a timestamp or SemVer `*-beta` tag is pushed.
There is no Makefile target that creates or publishes release tags.

## Code Style

- Standard Go formatting (`gofmt`); tabs come from `gofmt`, everything else
  in the repo uses spaces.
- Go directory names are singular (`handler/`, `model/`), matching package
  names; tooling directories (`scripts/`, `tests/`) stay plural.
- Comments go **above** the line they describe, never inline, and never in
  pure data formats such as JSON or `KEY=VALUE` env files. YAML comments
  are the same — above the setting.
- Every text file ends with exactly one trailing newline.
- No `TODO`/`FIXME`/`HACK` markers and no commented-out code in committed
  files. Multi-item implementation backlogs belong in `TODO.AI.md`.
- No CGO, ever. `CGO_ENABLED=0` in every build path, which is why the
  database driver is pure-Go `modernc.org/sqlite`.
- Every remote database uses the SQLite mirror configured at
  `db.cache`. The remote database is authoritative during normal
  operation; while it is unavailable, the mirror serves reads and accepts
  writes into a durable journal. On reconnection, journal entries replay in
  order only when their base row is unchanged; conflicting remote rows are
  kept and audited. A full table-by-table synchronization completes before
  writes return to the remote database.
- Server-side rendering only. No React, Vue, or any client-side framework;
  JavaScript may enhance a page but must never be required for a feature.
- Validate on the server for everything. Client-side validation is a
  convenience layer, never the enforcement point.

## Contributing

1. Fork the repository.
2. Create a feature branch.
3. Read the relevant `AI.md` PART before implementing — the spec is the
   source of truth, and guessing at behavior it already defines is a bug.
4. Make your changes, including tests that fail before and pass after.
5. Run `make test` and the lint commands above; both must be clean.
6. Update `docs/` if your change affects operators, integrators, or end
   users. If a feature exists in code and is user-visible, it belongs here.
7. Submit a pull request.

## License

MIT — see
[LICENSE.md](https://github.com/apimgr/qurvynex/blob/main/LICENSE.md).
