#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Strict MkDocs Material documentation build for qurvynex
#
# Run manually from any directory:
#   bash tests/docs-test.sh

set -euo pipefail

docs_script_path="${BASH_SOURCE[0]}"
case "$docs_script_path" in
  /*) ;;
  *) docs_script_path="$PWD/$docs_script_path" ;;
esac
docs_script_dir="$(cd "${docs_script_path%/*}" && pwd -P)"
# shellcheck source=tests/common.sh
. "$docs_script_dir/common.sh"

if ! __have_cmd docker; then
  printf 'ERROR: docker is required for the strict documentation build\n' >&2
  exit 69
fi

docs_image="${QURVYNEX_MKDOCS_IMAGE:-squidfunk/mkdocs-material:latest}"
container_name="$project_name-$(__random_suffix)"
network_name="$project_name-docs-$(__random_suffix)"
network_created=0
test_dir=""

__cleanup() {
  local exit_code="$?"
  local cleanup_failed=0
  trap - EXIT INT TERM
  if docker container inspect "$container_name" >/dev/null 2>&1; then
    if ! docker stop --time 10 "$container_name" >/dev/null; then
      printf 'ERROR: could not stop documentation container %s\n' "$container_name" >&2
      cleanup_failed=1
    elif docker container inspect "$container_name" >/dev/null 2>&1 && ! docker rm -v "$container_name" >/dev/null; then
      printf 'ERROR: could not remove documentation container %s\n' "$container_name" >&2
      cleanup_failed=1
    fi
  fi
  if [ "$network_created" -eq 1 ] && docker network inspect "$network_name" >/dev/null 2>&1; then
    if ! docker network rm "$network_name" >/dev/null; then
      printf 'ERROR: could not remove documentation network %s\n' "$network_name" >&2
      cleanup_failed=1
    fi
  fi
  if [ -n "$test_dir" ] && [ -d "$test_dir" ]; then
    if ! rm -r -- "$test_dir"; then
      printf 'ERROR: could not remove documentation output %s\n' "$test_dir" >&2
      cleanup_failed=1
    fi
  fi
  if [ "$cleanup_failed" -ne 0 ] && [ "$exit_code" -eq 0 ]; then exit_code=1; fi
  exit "$exit_code"
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

test_dir="$(__make_temp_dir)"
__docker network create --driver bridge "$network_name" >/dev/null
network_created=1
printf 'Building documentation strictly with %s.\n' "$docs_image"
__docker run --rm --no-healthcheck \
  --name "$container_name" \
  --network "$network_name" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "$project_dir:/docs:ro" \
  -v "$test_dir:/build" \
  -w /docs \
  "$docs_image" \
  build --strict --site-dir /build/site
