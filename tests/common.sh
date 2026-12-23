#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Shared helpers for the qurvynex test scripts (AI.md PART 28)
#
# Sourced by run_tests.sh, docker.sh, incus.sh, e2e.sh and
# test_content_negotiation.sh. Never executed directly.
#
# Everything here obeys the two hard rules from AI.md PART 28:
#   - the project directory holds SOURCE ONLY; all run data lives under
#     $PROJECT_TMP_DIR/runs/{run-id}/
#   - nothing is ever built or run on the local machine; the toolchain is always the
#     casjaysdev/go:latest container, mirroring the Makefile's GO_DOCKER

# Absolute project root, resolved from this file's own location so the
# scripts work no matter what the caller's working directory is.
COMMON_SCRIPT_PATH="${BASH_SOURCE[0]}"
case "$COMMON_SCRIPT_PATH" in
  /*) ;;
  *) COMMON_SCRIPT_PATH="$PWD/$COMMON_SCRIPT_PATH" ;;
esac
COMMON_SCRIPT_DIR="$(cd "${COMMON_SCRIPT_PATH%/*}" && pwd -P)"
project_dir="$(cd "$COMMON_SCRIPT_DIR/.." && pwd -P)"

# Project identity, derived exactly the way the Makefile derives it: the
# git remote wins, the directory layout is the fallback.
project_remote=""
if [ -e "$project_dir/.git" ]; then
  project_remote="$(git -C "$project_dir" remote get-url origin 2>/dev/null || true)"
fi
project_name="$(printf '%s\n' "$project_remote" | sed -E 's|\.git/?$||' | sed -E 's|.*/||')"
[ -n "$project_name" ] || project_name="${project_dir##*/}"
project_org="$(printf '%s\n' "$project_remote" | sed -E 's|\.git/?$||' | sed -E 's|.*/([^/]+)/[^/]+$|\1|')"
if [ -z "$project_org" ]; then
  project_parent="${project_dir%/*}"
  project_org="${project_parent##*/}"
fi

# internal_name is the frozen on-disk identifier (AI.md PART 2/4). It
# matches project_name for this project.
internal_name="$project_name"

# Toolchain and runtime images (AI.md PART 28 / global execution hierarchy).
go_image="${QURVYNEX_GO_IMAGE:-casjaysdev/go:latest}"
# These shared values are consumed by scripts that source common.sh.
# shellcheck disable=SC2034
docker_test_image="${QURVYNEX_DOCKER_TEST_IMAGE:-alpine:latest}"
# shellcheck disable=SC2034
incus_test_image="${QURVYNEX_INCUS_TEST_IMAGE:-images:debian/trixie}"

# One stable root holds the project's persistent Go caches and disposable
# run directories, matching the Makefile and AI.md PART 28.
project_tmp_dir="${QURVYNEX_PROJECT_TMP_DIR:-${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$project_org/$internal_name}}"
go_cache="${QURVYNEX_GO_CACHE:-$project_tmp_dir/go/mod}"
go_build_cache="${QURVYNEX_GO_BUILD:-$project_tmp_dir/go/build}"

# Build output uses the stable Go binary directory under the project temp root.
bin_dir=""

# Counters, color, __pass/__fail/__skip, __assert_* and __print_summary live in a
# dependency-free file so the in-container suite can source the same code.
# shellcheck source=tests/assert.sh
# shellcheck disable=SC1091
. "$project_dir/tests/assert.sh"

# Emits an 8-character random hexadecimal suffix for unique container names.
__random_suffix() {
  head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8
}

# Creates the mandatory temp-dir structure and echoes its path:
#   $PROJECT_TMP_DIR/runs/{run-id}/volumes/{config,data,logs}
__make_temp_dir() {
  local base="$project_tmp_dir/runs"
  mkdir -p "$base"
  local dir
  dir="$(mktemp -d "$base/${internal_name}-XXXXXX")"
  mkdir -p "$dir/volumes/config" "$dir/volumes/data" "$dir/volumes/logs"
  printf '%s\n' "$dir"
}

# Version string, resolved the same way the Makefile resolves local builds.
__build_version() {
  local release_version
  if [ -n "${VERSION:-}" ]; then
    printf '%s' "$VERSION"
    return 0
  fi
  if [ -r "$project_dir/release.txt" ]; then
    release_version="$(tr -d '[:space:]' <"$project_dir/release.txt")"
    if [ -n "$release_version" ]; then
      printf '%s' "$release_version"
      return 0
    fi
  fi
  if [ -e "$project_dir/.git" ]; then
    git -C "$project_dir" rev-parse --short=7 HEAD 2>/dev/null || printf 'devel'
  else
    printf 'devel'
  fi
}

# Reports whether src/client is a real buildable `package main`. It is, as
# of PART 32, but the probe stays so a tree mid-refactor skips the CLI
# checks loudly instead of failing the whole run on a build error.
__has_client_main() {
  [ -d "$project_dir/src/client" ] || return 1
  grep -rqs --include='*.go' -- '^package main' "$project_dir/src/client" || return 1
  return 0
}

# Resolves the embedded server URL using the AI.md source precedence.
__build_official_site() {
  if [ -r "$project_dir/site.txt" ]; then
    tr -d '\r\n' <"$project_dir/site.txt"
  else
    printf '%s' "${OFFICIAL_SITE:-}"
  fi
}

# Builds the Linux binaries used by a test run in its unique run directory
# under the project-scoped OS temp root.
# Runs inside casjaysdev/go:latest with CGO disabled, mirroring the
# Makefile's GO_DOCKER recipe. Never builds on the local machine.
__build_binaries() {
  local version commit epoch site ldflags
  if [ -z "${TEST_NETWORK:-}" ]; then
    printf 'TEST_NETWORK must name an isolated Docker bridge before building test binaries\n' >&2
    return 64
  fi
  version="$(__build_version)"
  commit="unknown"
  if [ -e "$project_dir/.git" ]; then
    commit="$(git -C "$project_dir" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"
  fi
  epoch="$(date -u +%s)"
  site="$(__build_official_site)"
  ldflags=""
  ldflags="$ldflags -X 'github.com/$project_org/$project_name/src/common/version.Version=$version'"
  ldflags="$ldflags -X 'github.com/$project_org/$project_name/src/common/version.CommitID=$commit'"
  ldflags="$ldflags -X 'github.com/$project_org/$project_name/src/common/version.BuildEpoch=$epoch'"
  ldflags="$ldflags -X 'github.com/$project_org/$project_name/src/common/version.OfficialSite=$site'"

  if [ -z "$bin_dir" ]; then
    printf 'bin_dir must point to this test run\x27s temporary bin directory\n' >&2
    return 64
  fi
  mkdir -p "$bin_dir" "$go_cache" "$go_build_cache"

  local build_cmd
  build_cmd="go run ./src/api-spec-check && GOOS=linux GOARCH=${TEST_GOARCH:-amd64} go build -buildvcs=false -gcflags 'all=-N -l' -ldflags \"$ldflags\" -o $bin_dir/$project_name ./src"
  if __has_client_main; then
    build_cmd="$build_cmd && GOOS=linux GOARCH=${TEST_GOARCH:-amd64} go build -buildvcs=false -gcflags 'all=-N -l' -ldflags \"$ldflags\" -o $bin_dir/$project_name-cli ./src/client"
  fi

  printf 'Building %s %s in %s...\n' "$project_name" "$version" "$go_image"
  __docker run --rm --no-healthcheck \
    --name "$project_name-$(__random_suffix)" \
    --network "$TEST_NETWORK" \
    --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
    -v "$project_dir:/app" \
    -v "$project_tmp_dir:$project_tmp_dir" \
    -v "$bin_dir:$bin_dir" \
    -v "$go_cache:/usr/local/share/go/pkg/mod" \
    -v "$go_build_cache:/usr/local/share/go/cache" \
    -w /app \
    -e PROJECT_TMP_DIR="$project_tmp_dir" \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod \
    -e GOCACHE=/usr/local/share/go/cache \
    -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false \
    "$go_image" \
    sh -c "$build_cmd"
}

# Reports whether a command exists on the local machine.
__have_cmd() {
  command -v -- "$1" >/dev/null 2>&1
}

# Runs a bounded Docker command with the project's default timeout.
__docker() {
  local command="${1:-}"
  shift || true
  timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker "$command" "$@"
}
