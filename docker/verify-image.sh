#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Verify a built qurvynex runtime image against AI.md PART 26

set -eo pipefail

image="${1:-}"
if [ -z "$image" ]; then
  printf 'usage: %s IMAGE\n' "${0##*/}" >&2
  exit 2
fi

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
timeout_seconds="${DOCKER_TIMEOUT:-3600}"
export DOCKER_TIMEOUT="$timeout_seconds"
# shellcheck source=tests/common.sh
. "$project_dir/tests/common.sh"
require_overlay="${REQUIRE_OVERLAY:-0}"
run_id="$(__random_suffix)"
container_name="$project_name-runtime-$run_id"
network_name="$project_name-$run_id"

__cleanup() {
  __docker stop --time 10 "$container_name" >/dev/null 2>&1 || true
  __docker rm -v "$container_name" >/dev/null 2>&1 || true
  __docker network rm "$network_name" >/dev/null 2>&1 || true
}
trap __cleanup EXIT INT TERM
__docker network create --driver bridge "$network_name" >/dev/null

printf 'Checking required runtime commands in %s...\n' "$image"
# The single-quoted program must expand variables inside the image's shell.
# shellcheck disable=SC2016
__docker run --rm --no-healthcheck --name "$container_name" --network "$network_name" --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" --entrypoint sh "$image" \
  -c '
    for command in git bash curl tor i2pd tini; do
      command -v "$command" >/dev/null || exit 1
    done
    test -s /usr/share/zoneinfo/UTC && test -s /etc/ssl/certs/ca-certificates.crt
  '

__docker run --detach --rm --name "$container_name" --network "$network_name" --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" -p 127.0.0.1::80 "$image" >/dev/null
host_port="$(__docker port "$container_name" 80/tcp | sed 's/.*://')"
if [ -z "$host_port" ]; then
  printf 'could not resolve the published application port for %s\n' "$container_name" >&2
  exit 1
fi

__health() {
  curl -q -sS --max-time 2 -H 'Accept: application/json' "http://127.0.0.1:$host_port/api/v1/server/healthz" 2>/dev/null || true
}

__print_container_logs() {
  __docker logs "$container_name" 2>&1 | sed -E 's/((Admin|Operator) token[^:]*: ).*/\1xxxxx/I' >&2 || true
}

response=''
health_ok=0
health_deadline=$(($(date +%s) + 60))
while [ "$(date +%s)" -lt "$health_deadline" ]; do
  response="$(__health)"
  if printf '%s' "$response" | jq -e '
    (.status == "healthy" or .status == "degraded")
    and .checks.database == "ok"
    and .features.tor.enabled == true
    and (.features.tor.state == "starting" or .features.tor.state == "running")
    and (.features.tor.status == "starting" or .features.tor.status == "healthy" or .features.tor.status == "unavailable")
    and .features.tor.hostname == ""
    and .features.i2p.enabled == true
    and (.features.i2p.state == "starting" or .features.i2p.state == "building" or .features.i2p.state == "running")
    and (.features.i2p.status == "starting" or .features.i2p.status == "healthy" or .features.i2p.status == "unavailable")
    and .features.i2p.hostname == ""
  ' >/dev/null 2>&1; then
    health_ok=1
    break
  fi
  sleep 2
done
if [ "$health_ok" != 1 ]; then
  printf 'image health route failed: %s\n' "$response" >&2
  __print_container_logs
  exit 1
fi

expected_status_code=1
if printf '%s' "$response" | jq -e '.status == "healthy"' >/dev/null 2>&1; then
  expected_status_code=0
fi
status_code=0
__docker exec "$container_name" /usr/local/bin/qurvynex --status >/dev/null 2>&1 || status_code=$?
if [ "$status_code" != "$expected_status_code" ]; then
  printf 'container --status exited %s, expected %s for health status %s\n' \
    "$status_code" "$expected_status_code" "$(printf '%s' "$response" | jq -r '.status')" >&2
  exit 1
fi

__wait_overlay() {
  local feature="$1" wait_seconds="$2" deadline status hostname check
  deadline=$(($(date +%s) + wait_seconds))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    response="$(__health)"
    status="$(printf '%s' "$response" | jq -r ".features.$feature.status // empty" 2>/dev/null || true)"
    case "$status" in
      healthy | unavailable | error) break ;;
    esac
    sleep 2
  done

  if [ "$status" = healthy ]; then
    hostname="$(printf '%s' "$response" | jq -r ".features.$feature.hostname // empty")"
    check="$(printf '%s' "$response" | jq -r ".checks.$feature // empty")"
    if [ "$check" != ok ]; then
      printf '%s health check is not ok\n' "$feature" >&2
      return 1
    fi
    if [ -n "$hostname" ]; then
      if [ "$feature" = tor ]; then
        [[ "$hostname" =~ ^[a-z2-7]{56}\.onion$ ]] || {
          printf 'invalid Tor hostname\n' >&2
          return 1
        }
      else
        [[ "$hostname" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]] || {
          printf 'invalid I2P hostname\n' >&2
          return 1
        }
      fi
    else
      printf '%s healthy; hostname withheld by expose policy\n' "$feature"
      return 0
    fi
    printf '%s healthy: %s\n' "$feature" "$hostname"
    return 0
  fi

  if [ "$status" = error ]; then
    printf '%s reported an error: %s\n' "$feature" "$response" >&2
    return 1
  fi
  if [ "$require_overlay" = 1 ]; then
    printf '%s did not become healthy within %ss\n' "$feature" "$wait_seconds" >&2
    return 1
  fi
  printf 'SKIP: no outbound network; %s did not bootstrap\n' "$feature" >&2
}

__has_outbound_network() {
  __docker exec "$container_name" curl -q -fsS --max-time 5 https://example.com/ -o /dev/null >/dev/null 2>&1
}

__container_running() {
  [ "$(__docker inspect --format '{{.State.Running}}' "$container_name" 2>/dev/null)" = true ]
}

__wait_tor() {
  local deadline status
  deadline=$(($(date +%s) + 180))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    response="$(__health)"
    status="$(printf '%s' "$response" | jq -r '.features.tor.status // empty' 2>/dev/null || true)"
    case "$status" in
      healthy)
        __wait_overlay tor 1
        return 0
        ;;
      error)
        printf 'tor reported an error: %s\n' "$response" >&2
        return 1
        ;;
      unavailable)
        break
        ;;
    esac
    sleep 2
  done

  if ! __container_running; then
    printf 'image container stopped before Tor health could be verified\n' >&2
    __print_container_logs
    return 1
  fi
  if [ "$require_overlay" = 1 ] || __has_outbound_network; then
    printf 'tor did not become healthy within 180s: %s\n' "$response" >&2
    __print_container_logs
    return 1
  fi
  case "$status" in
    starting | unavailable)
      printf 'SKIP: no outbound network; tor did not bootstrap\n' >&2
      ;;
    *)
      printf 'tor reported an unexpected status %s: %s\n' "$status" "$response" >&2
      return 1
      ;;
  esac
}

__wait_tor
__wait_overlay i2p 600
printf 'Image contract passed for %s\n' "$image"
