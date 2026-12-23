#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Browser end-to-end beta testing (AI.md PART 28)
#
# Standalone entry point — deliberately NOT invoked by tests/run_tests.sh,
# because it needs a browser image and takes far longer than the binary
# suite.
#
# It wires up three disposable pieces on a private Docker network:
#   1. chromedp/headless-shell — the browser, exposing a CDP endpoint
#   2. casjaysdev/go            — runs `go test -tags e2e ./tests/e2e/...`,
#                                 which itself starts the server binary
#   3. a temp dir on the local machine — receives screenshots and HTML dumps for
#                                 failing tests (never the project dir)
#
# The three PART 28 tiers all run inside that go test invocation:
#   Tier 1  server-side rendering, plain net/http, no browser at all
#   Tier 2  JavaScript execution disabled at the browser level
#   Tier 3  full browser journey, zero console errors allowed
#
#   ./tests/e2e.sh

set -eo pipefail

e2e_script_path="${BASH_SOURCE[0]}"
case "$e2e_script_path" in
  /*) ;;
  *) e2e_script_path="$PWD/$e2e_script_path" ;;
esac
e2e_script_dir="$(cd "${e2e_script_path%/*}" && pwd -P)"
# shellcheck source=tests/common.sh
. "$e2e_script_dir/common.sh"

browser_image="${E2E_BROWSER_IMAGE:-chromedp/headless-shell:latest}"
run_id="$(__random_suffix)"
network_name="$project_name-$run_id"
TEST_NETWORK="$network_name"
export TEST_NETWORK
network_created=0
browser_name="$project_name-browser-$run_id"
runner_name="$project_name-$(__random_suffix)"
runner_host="$runner_name.example.com"
e2e_port="${E2E_PORT:-64123}"
temp_dir=""
keep_artifacts=0

# ShellCheck does not follow the EXIT trap when deciding whether functions run.
# shellcheck disable=SC2329
__cleanup() {
  trap - EXIT INT TERM
  __docker stop --time 10 "$runner_name" >/dev/null 2>&1 || true
  __docker rm -v "$runner_name" >/dev/null 2>&1 || true
  __docker stop --time 10 "$browser_name" >/dev/null 2>&1 || true
  __docker rm -v "$browser_name" >/dev/null 2>&1 || true
  if [ "$network_created" -eq 1 ]; then __docker network rm "$network_name" >/dev/null 2>&1 || true; fi
  if [ -n "$temp_dir" ] && [ -d "$temp_dir" ]; then
    if [ "$keep_artifacts" = "1" ]; then
      printf 'artifacts kept at: %s\n' "$temp_dir"
    else
      if [ -d "$temp_dir" ]; then rm -r -- "$temp_dir"; fi
    fi
  fi
}
# ShellCheck does not follow the signal traps when deciding whether functions run.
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
  printf 'docker is required for the browser e2e suite\n' >&2
  exit 1
fi

__docker network create --driver bridge "$network_name" >/dev/null
network_created=1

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

__section "Browser: $browser_image"
# The server drops to its dedicated uid, so it must traverse the bind mount
# root to reach its private per-run directory beneath it.
chmod 0711 "$temp_dir"
__docker run -d --rm --no-healthcheck \
  --name "$browser_name" \
  --network "$network_name" \
  --memory="${E2E_BROWSER_MEMORY:-2g}" --cpus="${E2E_BROWSER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  --shm-size=1g \
  "$browser_image" >/dev/null
browser_ip="$(__docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$browser_name")"
if [ -z "$browser_ip" ]; then
  printf 'could not resolve the browser container IP on the private network\n' >&2
  exit 1
fi

# Bounded wait for the DevTools endpoint; never an open-ended sleep.
browser_ready=0
for _ in $(seq 1 60); do
  if __docker run --rm --no-healthcheck --name "$project_name-$(__random_suffix)" --network "$network_name" --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" "$docker_test_image" \
    sh -c "wget -q -O- http://$browser_ip:9222/json/version >/dev/null 2>&1"; then
    browser_ready=1
    break
  fi
  sleep 1
done
if [ "$browser_ready" = "1" ]; then
  __pass "browser DevTools endpoint is up"
else
  __fail "browser never exposed a DevTools endpoint"
  __docker logs "$browser_name" 2>&1 | tail -n 20 >&2 || true
  exit 1
fi

__section "End-to-end suite"
keep_artifacts=1
e2e_status=0
__docker run --rm --no-healthcheck \
  --name "$runner_name" \
  --network "$network_name" \
  --network-alias "$runner_host" \
  --user 0:0 \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "$project_dir:/app" \
  -v "$bin_dir:/e2e-binaries" \
  -v "$go_cache:/usr/local/share/go/pkg/mod" \
  -v "$go_build_cache:/usr/local/share/go/cache" \
  -v "$temp_dir:/artifacts" \
  -w /app \
  -e CGO_ENABLED=0 \
  -e GOFLAGS=-buildvcs=false \
  -e TMPDIR=/artifacts \
  -e E2E_BIN="/e2e-binaries/$project_name" \
  -e E2E_CDP_URL="ws://$browser_ip:9222/" \
  -e DOMAIN="$runner_host" \
  -e E2E_SELF_HOST="$runner_host" \
  -e E2E_PORT="$e2e_port" \
  -e E2E_ORG="$project_org" \
  -e E2E_NAME="$project_name" \
  "$go_image" \
  go test -tags e2e -count=1 -v -timeout 15m ./tests/e2e/... || e2e_status=$?

if [ "$e2e_status" = "0" ]; then
  keep_artifacts=0
  __pass "browser end-to-end suite passed"
else
  __fail "browser end-to-end suite failed (exit $e2e_status)"
fi

__print_summary || exit 1
exit "$e2e_status"
