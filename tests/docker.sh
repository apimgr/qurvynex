#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Beta testing with Docker — alpine:latest (AI.md PART 28)
#
# Builds the binaries in casjaysdev/go:latest, boots a disposable
# alpine:latest container, pushes the binaries and tests/suite.sh into it,
# and runs the full integration suite there. Nothing is ever built or
# executed on the local machine, and no runtime data touches the project directory:
# the container's working root is a bind mount of
# $PROJECT_TMP_DIR/runs/{run-id}/volumes.
#
# This is the Docker half of tests/run_tests.sh. Run it directly for a
# quick beta pass without Incus:
#
#   ./tests/docker.sh

set -eo pipefail

docker_script_path="${BASH_SOURCE[0]}"
case "$docker_script_path" in
  /*) ;;
  *) docker_script_path="$PWD/$docker_script_path" ;;
esac
docker_script_dir="$(cd "${docker_script_path%/*}" && pwd -P)"
# shellcheck source=tests/common.sh
. "$docker_script_dir/common.sh"

container_name="$project_name-$(__random_suffix)"
test_network="${TEST_NETWORK:-$project_name-$(__random_suffix)}"
network_created=0
temp_dir=""

__cleanup() {
  trap - EXIT INT TERM
  __docker stop --time 10 "$container_name" >/dev/null 2>&1 || true
  __docker rm -v "$container_name" >/dev/null 2>&1 || true
  if [ "$network_created" -eq 1 ]; then __docker network rm "$test_network" >/dev/null; fi
  if [ -n "$temp_dir" ] && [ -d "$temp_dir" ]; then
    if [ -d "$temp_dir" ]; then rm -r -- "$temp_dir"; fi
  fi
}
# ShellCheck does not follow the signal trap when deciding whether functions run.
# shellcheck disable=SC2329
__signal_cleanup() {
  local exit_code="$1"
  __cleanup
  exit "$exit_code"
}
trap __cleanup EXIT INT TERM
trap '__signal_cleanup 130' INT
trap '__signal_cleanup 143' TERM

if ! __have_cmd docker; then
  printf 'docker is not installed — cannot run the Docker beta suite\n' >&2
  exit 1
fi

if ! __docker network inspect "$test_network" >/dev/null 2>&1; then
  __docker network create --driver bridge "$test_network" >/dev/null
  network_created=1
fi
TEST_NETWORK="$test_network"
export TEST_NETWORK

__section "Build"
temp_dir="$(__make_temp_dir)"
bin_dir="$temp_dir/bin"
mkdir -p "$bin_dir"
__build_binaries
if [ ! -x "$bin_dir/$project_name" ]; then
  printf 'build produced no %s binary\n' "$bin_dir/$project_name" >&2
  exit 1
fi
__pass "server binary built: $bin_dir/$project_name"
if __has_client_main; then
  __pass "client binary built: $bin_dir/$project_name-cli"
else
  __skip "client binary build" "src/client has no package main yet"
fi

__section "Container: $docker_test_image"
printf 'test root: %s\n' "$temp_dir"

# The server drops to its dedicated UID and needs to traverse the mounted
# volume root to reach the private config, data, and log directories.
chmod 0711 "$temp_dir/volumes"

__docker run -d --rm \
  --name "$container_name" \
  --network "$TEST_NETWORK" \
  --no-healthcheck --memory="${DOCKER_MEM:-2g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "$temp_dir/volumes:/opt/$internal_name-test" \
  -w "/opt/$internal_name-test" \
  "$docker_test_image" \
  sleep 900 >/dev/null

# The suite needs bash/curl/file/jq; Alpine supplies the account tools used
# during server startup through BusyBox.
__docker exec "$container_name" sh -c 'apk add --no-cache bash curl file jq ca-certificates tor i2pd tzdata >/dev/null'
__pass "test tooling installed in the container"

__docker exec "$container_name" mkdir -p /opt/tests
__docker cp "$project_dir/tests/suite.sh" "$container_name:/opt/tests/suite.sh"
__docker cp "$project_dir/tests/assert.sh" "$container_name:/opt/tests/assert.sh"
__docker cp "$bin_dir/$project_name" "$container_name:/usr/local/bin/$project_name"
__docker exec "$container_name" chmod +x "/usr/local/bin/$project_name" /opt/tests/suite.sh

suite_cli=""
if [ -x "$bin_dir/$project_name-cli" ]; then
  __docker cp "$bin_dir/$project_name-cli" "$container_name:/usr/local/bin/$project_name-cli"
  __docker exec "$container_name" chmod +x "/usr/local/bin/$project_name-cli"
  suite_cli="/usr/local/bin/$project_name-cli"
fi
__pass "binaries and suite copied into the container"

__section "Integration suite"
__docker exec \
  -e SUITE_BIN="/usr/local/bin/$project_name" \
  -e SUITE_CLI="$suite_cli" \
  -e SUITE_ROOT="/opt/$internal_name-test" \
  -e SUITE_PORT="${SUITE_PORT:-64580}" \
  -e SUITE_NAME="$project_name" \
  -e NO_COLOR="${NO_COLOR:-}" \
  "$container_name" \
  bash /opt/tests/suite.sh

__print_summary || exit 1
