#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Explicit isolated connection-capacity acceptance or 24-hour soak
#
# Run the acceptance contract or explicitly select the optional long soak:
#   bash tests/performance-test.sh acceptance
#   bash tests/performance-test.sh soak
#
# This long-running resource test is never part of CI or the default test gate.

set -euo pipefail

perf_script_path="${BASH_SOURCE[0]}"
case "$perf_script_path" in
  /*) ;;
  *) perf_script_path="$PWD/$perf_script_path" ;;
esac
perf_script_dir="$(cd "${perf_script_path%/*}" && pwd -P)"
# shellcheck source=tests/common.sh
. "$perf_script_dir/common.sh"

if ! __have_cmd docker; then
  printf 'ERROR: docker is required for the isolated performance test\n' >&2
  exit 69
fi

mode="${1:-}"
if [ "$mode" = acceptance ]; then
  QURVYNEX_PERF_MODE=acceptance \
    QURVYNEX_PERF_CONNECTIONS=500000 \
    QURVYNEX_PERF_CAPACITY_HOLD=3m \
    QURVYNEX_PERF_SOAK_HOLD=2m \
    QURVYNEX_PERF_SOAK_CONNECTIONS=50000 \
    QURVYNEX_PERF_IDLE_TIMEOUT="${QURVYNEX_PERF_IDLE_TIMEOUT:-120s}" \
    bash "$perf_script_path" capacity
  exit 0
fi

run_mode="${QURVYNEX_PERF_MODE:-$mode}"

case "$mode" in
  capacity)
    if [ -z "${QURVYNEX_PERF_CAPACITY_HOLD:-}" ]; then
      printf 'ERROR: set QURVYNEX_PERF_CAPACITY_HOLD to explicitly select the capacity-check duration\n' >&2
      exit 64
    fi
    hold_duration="$QURVYNEX_PERF_CAPACITY_HOLD"
    idle_timeout="${QURVYNEX_PERF_IDLE_TIMEOUT:-120s}"
    test_name="TestPerformanceConnectionCapacity"
    test_timeout="${QURVYNEX_PERF_TEST_TIMEOUT:-2h}"
    docker_timeout="${QURVYNEX_PERF_DOCKER_TIMEOUT:-9000}"
    default_connections=500000
    if [ "$hold_duration" != 3m ]; then
      printf 'ERROR: capacity acceptance requires QURVYNEX_PERF_CAPACITY_HOLD=3m\n' >&2
      exit 64
    fi
    ;;
  soak)
    hold_duration="${QURVYNEX_PERF_SOAK_HOLD:-24h}"
    if [ "$hold_duration" != 24h ]; then
      printf 'ERROR: the optional long soak requires QURVYNEX_PERF_SOAK_HOLD=24h\n' >&2
      exit 64
    fi
    idle_timeout="${QURVYNEX_PERF_IDLE_TIMEOUT:-26h}"
    test_name="TestPerformanceTwentyFourHourSoak"
    test_timeout="${QURVYNEX_PERF_TEST_TIMEOUT:-25h}"
    docker_timeout="${QURVYNEX_PERF_DOCKER_TIMEOUT:-93600}"
    default_connections=50000
    ;;
  *)
    printf 'Usage: bash tests/performance-test.sh acceptance\n'
    printf '       bash tests/performance-test.sh soak\n'
    exit 64
    ;;
esac

if [ "$run_mode" != "$mode" ] && { [ "$mode" != capacity ] || [ "$run_mode" != acceptance ]; }; then
  printf 'ERROR: unsupported performance mode %s for command %s\n' "$run_mode" "$mode" >&2
  exit 64
fi
if [ "$run_mode" = acceptance ] && [ "${QURVYNEX_PERF_SOAK_HOLD:-2m}" != 2m ]; then
  printf 'ERROR: acceptance soak requires QURVYNEX_PERF_SOAK_HOLD=2m\n' >&2
  exit 64
fi

connection_count="${QURVYNEX_PERF_CONNECTIONS:-$default_connections}"
soak_hold="${QURVYNEX_PERF_SOAK_HOLD:-$hold_duration}"
soak_connections="${QURVYNEX_PERF_SOAK_CONNECTIONS:-$connection_count}"
case "$connection_count" in
  '' | *[!0-9]* | 0)
    printf 'ERROR: QURVYNEX_PERF_CONNECTIONS must be a positive integer\n' >&2
    exit 64
    ;;
esac
if [ "$mode" = capacity ] && [ "$connection_count" -ne 500000 ]; then
  printf 'ERROR: capacity acceptance requires exactly 500000 connections\n' >&2
  exit 64
fi
allow_small="${QURVYNEX_PERF_ALLOW_SMALL:-}"
if [ "$mode" = soak ] && [ "$connection_count" -lt 500000 ] && [ -z "$allow_small" ]; then
  allow_small=1
fi
perf_nofile_limit="$(ulimit -Hn)"
case "$perf_nofile_limit" in
  '' | *[!0-9]*)
    printf 'ERROR: unable to determine the machine hard file-descriptor limit\n' >&2
    exit 69
    ;;
esac
# shellcheck disable=SC2154
container_name="$project_name-$(__random_suffix)-perf-$mode"
server_container_name="$container_name-server"
network_name="$container_name-net"
network_created=0
test_dir=""
report_file=""
report_collected=0
declare -a generator_names=()
declare -a generator_pids=()

__cleanup() {
  local exit_code="$?"
  local cleanup_failed=0
  local generator_index generator_log generator_name
  trap - EXIT INT TERM
  if [ "$report_collected" -eq 0 ] && [ -n "$report_file" ]; then
    for generator_index in "${!generator_names[@]}"; do
      generator_log="$test_dir/generator-$generator_index.log"
      if [ -n "$test_dir" ] && [ -f "$generator_log" ]; then
        printf '\n--- Generator %s: %s ---\n' "$generator_index" "${generator_names[$generator_index]}" >>"$report_file"
        cat "$generator_log" >>"$report_file"
      fi
    done
    if docker container inspect "$server_container_name" >/dev/null 2>&1; then
      printf '\n--- Performance server ---\n' >>"$report_file"
      docker logs "$server_container_name" >>"$report_file" 2>&1 || true
    fi
    report_collected=1
  fi
  for generator_name in "${generator_names[@]}"; do
    if docker container inspect "$generator_name" >/dev/null 2>&1; then
      if ! docker stop --time 10 "$generator_name" >/dev/null 2>&1 && docker container inspect "$generator_name" >/dev/null 2>&1; then
        printf 'ERROR: could not stop performance generator %s\n' "$generator_name" >&2
        cleanup_failed=1
      fi
    fi
  done
  if docker container inspect "$server_container_name" >/dev/null 2>&1; then
    if ! docker stop --time 10 "$server_container_name" >/dev/null; then
      printf 'ERROR: could not stop performance server %s\n' "$server_container_name" >&2
      cleanup_failed=1
    fi
    if docker container inspect "$server_container_name" >/dev/null 2>&1 && ! docker rm -v "$server_container_name" >/dev/null; then
      printf 'ERROR: could not remove performance server %s\n' "$server_container_name" >&2
      cleanup_failed=1
    fi
  fi
  if [ -n "$test_dir" ] && [ -d "$test_dir" ]; then
    if ! rm -r -- "$test_dir"; then
      printf 'ERROR: could not remove performance test directory %s\n' "$test_dir" >&2
      cleanup_failed=1
    fi
  fi
  if [ "$network_created" -eq 1 ] && docker network inspect "$network_name" >/dev/null 2>&1; then
    if ! docker network rm "$network_name" >/dev/null; then
      printf 'ERROR: could not remove performance test network %s\n' "$network_name" >&2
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
mkdir -p "$project_tmp_dir/performance-reports"
report_file="$project_tmp_dir/performance-reports/$project_name-$mode-$(__random_suffix).txt"
# shellcheck disable=SC2154
mkdir -p "$go_cache" "$go_build_cache"
export DOCKER_TIMEOUT="$docker_timeout"
__docker network create --driver bridge "$network_name" >/dev/null
network_created=1
network_subnet="$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$network_name")"
if [ -z "$network_subnet" ]; then
  printf 'ERROR: created performance network has no IPv4 subnet\n' >&2
  exit 69
fi

port_range="$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || true)"
read -r port_first port_last <<<"$port_range"
case "${port_first:-}:${port_last:-}" in
  *[!0-9:]* | :* | *:)
    printf 'ERROR: unable to determine the machine ephemeral source-port range\n' >&2
    exit 69
    ;;
esac
source_ports=$((port_last - port_first + 1))
if [ "$source_ports" -le 0 ]; then
  printf 'ERROR: machine ephemeral source-port range is invalid\n' >&2
  exit 69
fi
source_address_count=$(((connection_count + source_ports - 1) / source_ports))
if [ "$source_address_count" -lt 1 ]; then source_address_count=1; fi
generator_count="$source_address_count"
if [ "$generator_count" -gt 3 ]; then generator_count=3; fi
shard_size=$(((connection_count + generator_count - 1) / generator_count))
addresses_per_shard=$(((shard_size + source_ports - 1) / source_ports))
generator_cpus="${QURVYNEX_PERF_GENERATOR_CPUS:-0.5}"
generator_memory="${QURVYNEX_PERF_GENERATOR_MEMORY:-4g}"
server_memory="${QURVYNEX_PERF_MEMORY:-32g}"
server_cpus="${QURVYNEX_PERF_CPUS:-4}"
server_gogc="${QURVYNEX_PERF_GOGC:-100}"
case "$server_gogc" in
  off | *[!0-9]* | '')
    if [ "$server_gogc" != off ]; then
      printf 'ERROR: QURVYNEX_PERF_GOGC must be a non-negative integer or off\n' >&2
      exit 64
    fi
    ;;
esac

printf 'Running %s with %s server connections for %s in Docker.\n' \
  "$run_mode" "$connection_count" "$hold_duration"
# shellcheck disable=SC2154
printf 'Idle timeout: %s; toolchain: %s; generator containers: %s\n' "$idle_timeout" "$go_image" "$generator_count"

python3 - "$network_subnet" "$generator_count" "$addresses_per_shard" "$test_dir/address-plan" <<'PY'
import ipaddress
import sys

network = ipaddress.ip_network(sys.argv[1], strict=True)
generator_count = int(sys.argv[2])
addresses_per_shard = int(sys.argv[3])
hosts = list(network.hosts())
if len(hosts) < generator_count + generator_count * addresses_per_shard + 2:
    raise SystemExit("performance network does not have enough IPv4 addresses")
server_ip = hosts[1]
primaries = hosts[2 : 2 + generator_count]
reserved = {server_ip, *primaries}
aliases = [address for address in reversed(hosts) if address not in reserved]
cursor = 0
with open(sys.argv[4], "w", encoding="utf-8") as plan:
    print(f"server\t{server_ip}\t{network.prefixlen}", file=plan)
    for shard_index, primary in enumerate(primaries):
        addresses = [primary]
        while len(addresses) < addresses_per_shard:
            address = aliases[cursor]
            cursor += 1
            if address not in reserved:
                reserved.add(address)
                addresses.append(address)
        print(f"shard\t{shard_index}\t{primary}\t{','.join(map(str, addresses))}", file=plan)
PY
IFS=$'\t' read -r _ server_static_ip network_prefix <"$test_dir/address-plan"

{
  printf 'Performance acceptance report\n'
  printf 'Mode: %s\nTarget connections: %s\nCapacity hold: %s\nIdle timeout: %s\n' \
    "$run_mode" "$connection_count" "$hold_duration" "$idle_timeout"
  printf 'Server container: %s\nGenerator containers: %s\nEphemeral source ports per address: %s\n' \
    "$server_container_name" "$generator_count" "$source_ports"
  printf 'Allowlisted generator network: %s\n' "$network_subnet"
  printf 'Machine CPU count: %s\n' "$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf unknown)"
  printf 'Machine memory: %s\n' "$(awk '/MemTotal:/ {print $2 " kB"}' /proc/meminfo 2>/dev/null || printf unknown)"
  printf 'Machine file-descriptor limit: soft=%s hard=%s\n' "$(ulimit -n)" "$perf_nofile_limit"
  for setting_name in net.core.somaxconn net.core.netdev_max_backlog net.ipv4.ip_local_port_range net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_fin_timeout; do
    setting_value="$(sysctl -n "$setting_name" 2>/dev/null || printf unavailable)"
    printf 'Machine kernel %s: %s\n' "$setting_name" "$setting_value"
  done
  printf 'Server container limits: memory=%s cpus=%s nofile=%s:%s\n' \
    "$server_memory" "$server_cpus" "$perf_nofile_limit" "$perf_nofile_limit"
  printf 'Server Go GC target: GOGC=%s\n' "$server_gogc"
  printf 'Each generator container limits: memory=%s cpus=%s nofile=%s:%s\n' \
    "$generator_memory" "$generator_cpus" "$perf_nofile_limit" "$perf_nofile_limit"
  printf 'Server host: this Docker host; CPU count, memory, file-descriptor limit, and kernel settings are listed above.\n'
  printf 'Generator containers: %s separately running containers on this Docker host, using %s allowlisted source addresses on %s.\n' \
    "$generator_count" "$source_address_count" "$network_subnet"
  printf 'Generator containers use the host kernel settings listed above.\n'
  if [ "$run_mode" = acceptance ] || [ "$mode" = soak ]; then
    perf_soak_interval=30
    if [ "$run_mode" = acceptance ]; then
      perf_soak_interval=10
    fi
    soak_request_rate="$(awk -v count="$soak_connections" -v interval="$perf_soak_interval" 'BEGIN { printf "%.2f", count / interval }')"
    printf 'Soak load: %s connections; one health request per connection every %ss; average request rate=%s/s.\n' \
      "$soak_connections" "$perf_soak_interval" "$soak_request_rate"
    printf 'Soak hold: %s; server process is shared with the capacity phase.\n' "$soak_hold"
    printf 'Resource baselines: server forces GC after each phase warm-up before measuring RSS.\n'
  fi
} >"$report_file"

server_test_timeout="$test_timeout"
timeout -k 30 "$docker_timeout" docker run --detach --no-healthcheck \
  --name "$server_container_name" \
  --network "$network_name" \
  --ip "$server_static_ip" \
  --network-alias "$project_name-perf-server" \
  --memory="$server_memory" \
  --cpus="$server_cpus" \
  --ulimit "nofile=$perf_nofile_limit:$perf_nofile_limit" \
  -v "$project_dir:/app" \
  -v "$go_cache:/usr/local/share/go/pkg/mod" \
  -v "$go_build_cache:/usr/local/share/go/cache" \
  -v "$test_dir:/report" \
  -v "$test_dir:/testtmp" \
  -w /app \
  -e CGO_ENABLED=0 \
  -e GOGC="$server_gogc" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache \
  -e GOFLAGS=-buildvcs=false \
  -e TMPDIR=/testtmp \
  -e QURVYNEX_PERF_IDLE_TIMEOUT="$idle_timeout" \
  -e QURVYNEX_PERF_SERVER_STANDALONE=1 \
  -e QURVYNEX_PERF_TARGET_CONNECTIONS="$connection_count" \
  -e QURVYNEX_PERF_SOAK_CONNECTIONS="$soak_connections" \
  -e QURVYNEX_PERF_SOAK_HOLD="$soak_hold" \
  -e QURVYNEX_PERF_SHARDS="$generator_count" \
  -e QURVYNEX_PERF_SERVER_HOLD="$hold_duration" \
  -e QURVYNEX_PERF_REPORT_DIR=/report \
  -e QURVYNEX_PERF_ALLOWLIST_CIDR="$network_subnet" \
  -e QURVYNEX_PERF_MODE="$run_mode" \
  "$go_image" \
  go test -v ./src/server -run '^TestPerformanceConnectionServerProcess$' -count=1 -timeout "$server_test_timeout" >/dev/null

server_ready=0
for _ in {1..60}; do
  if docker logs "$server_container_name" 2>&1 | rg -q '^READY[[:space:]]'; then
    server_ready=1
    break
  fi
  if ! docker container inspect "$server_container_name" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if [ "$server_ready" -ne 1 ]; then
  docker logs "$server_container_name" >>"$report_file" 2>&1 || true
  printf 'ERROR: performance server did not become ready; report: %s\n' "$report_file" >&2
  exit 1
fi
server_address="$(docker inspect --format "{{(index .NetworkSettings.Networks \"$network_name\").IPAddress}}" "$server_container_name")"
if [ -z "$server_address" ]; then
  printf 'ERROR: performance server has no IPv4 address on %s\n' "$network_name" >&2
  exit 69
fi

remainder=$((connection_count % generator_count))
for shard_index in $(seq 0 $((generator_count - 1))); do
  shard_connections=$((connection_count / generator_count))
  if [ "$shard_index" -lt "$remainder" ]; then
    shard_connections=$((shard_connections + 1))
  fi
  generator_name="$container_name-gen-$shard_index"
  IFS=$'\t' read -r _ planned_index generator_primary source_addresses < <(sed -n "$((shard_index + 2))p" "$test_dir/address-plan")
  if [ "$planned_index" -ne "$shard_index" ]; then
    printf 'ERROR: invalid source-address plan for generator %s\n' "$shard_index" >&2
    exit 1
  fi
  generator_names+=("$generator_name")
  log_file="$test_dir/generator-$shard_index.log"
  # shellcheck disable=SC2016
  generator_command='printf "%s\n" "$QURVYNEX_PERF_SOURCE_ADDRESSES" | tr "," "\n" | sed "1d" | \
    while IFS= read -r source_address; do ip addr add "$source_address/$QURVYNEX_PERF_NETWORK_PREFIX" dev eth0; done; \
    exec go test -v ./src/server -run "^${QURVYNEX_PERF_TEST_NAME}$" -count=1 -timeout "$QURVYNEX_PERF_TEST_TIMEOUT"'
  timeout -k 30 "$docker_timeout" docker run --rm --no-healthcheck \
    --name "$generator_name" \
    --network "$network_name" \
    --ip "$generator_primary" \
    --cap-add NET_ADMIN \
    --memory="$generator_memory" \
    --cpus="$generator_cpus" \
    --ulimit "nofile=$perf_nofile_limit:$perf_nofile_limit" \
    -v "$project_dir:/app" \
    -v "$go_cache:/usr/local/share/go/pkg/mod" \
    -v "$go_build_cache:/usr/local/share/go/cache" \
    -v "$test_dir:/report" \
    -v "$test_dir:/testtmp" \
    -w /app \
    -e CGO_ENABLED=0 \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod \
    -e GOCACHE=/usr/local/share/go/cache \
    -e GOFLAGS=-buildvcs=false \
    -e TMPDIR=/testtmp \
    -e QURVYNEX_PERF_CONNECTIONS="$shard_connections" \
    -e QURVYNEX_PERF_ALLOW_SMALL="$allow_small" \
    -e QURVYNEX_PERF_TARGET_CONNECTIONS="$connection_count" \
    -e QURVYNEX_PERF_SHARDS="$generator_count" \
    -e QURVYNEX_PERF_SHARD_INDEX="$shard_index" \
    -e QURVYNEX_PERF_SOURCE_ADDRESSES="$source_addresses" \
    -e QURVYNEX_PERF_NETWORK_PREFIX="$network_prefix" \
    -e QURVYNEX_PERF_TEST_NAME="$test_name" \
    -e QURVYNEX_PERF_TEST_TIMEOUT="$test_timeout" \
    -e QURVYNEX_PERF_SERVER_ADDRESS="$server_address:8090" \
    -e QURVYNEX_PERF_REPORT_DIR=/report \
    -e QURVYNEX_PERF_MODE="$run_mode" \
    -e QURVYNEX_PERF_CAPACITY_HOLD="$hold_duration" \
    -e QURVYNEX_PERF_SOAK_HOLD="$soak_hold" \
    -e QURVYNEX_PERF_SOAK_CONNECTIONS="$soak_connections" \
    -e QURVYNEX_PERF_IDLE_TIMEOUT="$idle_timeout" \
    "$go_image" \
    sh -c "$generator_command" >"$log_file" 2>&1 &
  generator_pids+=("$!")
done

pending_generator_pids=("${generator_pids[@]}")
while ((${#pending_generator_pids[@]})); do
  if wait -n -p completed_generator_pid "${pending_generator_pids[@]}"; then
    next_generator_pids=()
    for generator_pid in "${pending_generator_pids[@]}"; do
      if [ "$generator_pid" != "${completed_generator_pid:-}" ]; then
        next_generator_pids+=("$generator_pid")
      fi
    done
    pending_generator_pids=("${next_generator_pids[@]}")
  else
    generator_status=$?
    generator_index=0
    for generator_pid in "${generator_pids[@]}"; do
      if [ "$generator_pid" = "${completed_generator_pid:-}" ]; then
        break
      fi
      generator_index=$((generator_index + 1))
    done
    printf 'Generator %s failed (exit %s).\n' "$generator_index" "$generator_status" >&2
    exit "$generator_status"
  fi
done

for generator_index in "${!generator_names[@]}"; do
  printf '\n--- Generator %s: %s ---\n' "$generator_index" "${generator_names[$generator_index]}" >>"$report_file"
  cat "$test_dir/generator-$generator_index.log" >>"$report_file"
done

server_wait_status="$(timeout -k 30 120 docker wait "$server_container_name" 2>/dev/null || printf timeout)"
if [ "$report_collected" -eq 0 ]; then
  printf '\n--- Performance server ---\n' >>"$report_file"
  docker logs "$server_container_name" >>"$report_file" 2>&1 || true
  report_collected=1
fi
if [ "$server_wait_status" != 0 ]; then
  printf 'ERROR: performance server exited with status %s; report: %s\n' "$server_wait_status" "$report_file" >&2
  exit 1
fi

printf 'Performance report: %s\n' "$report_file"
