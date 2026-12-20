#!/usr/bin/env bash
# @@License      : MIT
# @@Description  : Full application tests in Debian systemd and Alpine OpenRC Incus containers (AI.md PART 28)

set -eo pipefail

incus_script_path="${BASH_SOURCE[0]}"
case "$incus_script_path" in
  /*) ;;
  *) incus_script_path="$PWD/$incus_script_path" ;;
esac
incus_script_dir="$(cd "${incus_script_path%/*}" && pwd -P)"
# shellcheck source=tests/common.sh
. "$incus_script_dir/common.sh"

# Check if incus is available
if ! command -v incus &>/dev/null; then
  echo "ERROR: incus not found. Install incus or use tests/docker.sh" >&2
  exit 69
fi

# Usage: tests/incus.sh [systemd|openrc|all]   (default: all)
# systemd runs in a Debian container, openrc in an Alpine container; each gets the full test run
MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES="$MODE" ;;
  all) MODES="systemd openrc" ;;
  *)
    echo "Usage: $0 [systemd|openrc|all]" >&2
    exit 2
    ;;
esac

# Detect project info
PROJECT_NAME="$project_name"
PROJECT_ORG="$project_org"
INTERNAL_NAME="$internal_name"
INTERNAL_ORG="$project_org"
CONTAINERS=()
temp_dir=""

# Incus images, one per init system: systemd uses the latest Debian stable, OpenRC uses the
# latest stable Alpine release (update both when new stable releases ship)
INCUS_IMAGE_SYSTEMD="images:debian/trixie"
INCUS_IMAGE_OPENRC="images:alpine/3.24"

# Resource caps for every instance (the counterparts of DOCKER_CPUS and DOCKER_MEM); override from the environment
INCUS_CPUS="${INCUS_CPUS:-2}"
INCUS_MEM="${INCUS_MEM:-4GiB}"

# CPU priority for a container (0 lowest, 10 highest, the Incus default); only matters while CPU is contended
INCUS_CPU_PRIORITY="${INCUS_CPU_PRIORITY:-2}"

# Ceilings in seconds: one quick exec step, a package install, and the whole __remote test run; override from the environment
INCUS_OP_TIMEOUT="${INCUS_OP_TIMEOUT:-60}"
INCUS_INSTALL_TIMEOUT="${INCUS_INSTALL_TIMEOUT:-900}"
INCUS_RUN_TIMEOUT="${INCUS_RUN_TIMEOUT:-3600}"
INCUS_NETWORK_NAME="${PROJECT_NAME:0:6}-$(__random_suffix)"
TEST_NETWORK="${PROJECT_NAME}-build-$(__random_suffix)"
docker_network_created=0
incus_network_created=0
export TEST_NETWORK

__cleanup() {
  trap - EXIT INT TERM
  local c
  for c in "${CONTAINERS[@]}"; do incus delete "$c" --force 2>/dev/null || true; done
  if [ "$incus_network_created" -eq 1 ]; then timeout "$INCUS_OP_TIMEOUT" incus network delete "$INCUS_NETWORK_NAME" >/dev/null 2>&1 || true; fi
  if [ "$docker_network_created" -eq 1 ]; then __docker network rm "$TEST_NETWORK" >/dev/null 2>&1 || true; fi
  if [ -n "$temp_dir" ] && [ -d "$temp_dir" ]; then rm -r -- "$temp_dir"; fi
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

if ! __docker network inspect "$TEST_NETWORK" >/dev/null 2>&1; then
  __docker network create --driver bridge "$TEST_NETWORK" >/dev/null
  docker_network_created=1
fi
if ! timeout "$INCUS_OP_TIMEOUT" incus network show "$INCUS_NETWORK_NAME" >/dev/null 2>&1; then
  timeout "$INCUS_OP_TIMEOUT" incus network create "$INCUS_NETWORK_NAME" >/dev/null
  incus_network_created=1
fi

# Build output is isolated to this run and removed by the exit trap.
PROJECT_TMP_DIR="$project_tmp_dir"
temp_dir="$(__make_temp_dir)"
bin_dir="$temp_dir/bin"
mkdir -p "$bin_dir"
BIN_DIR="$bin_dir"

# Build the local-platform debug binaries directly with the toolchain container; never `make build` (it builds every platform)
__build_binaries
if [ ! -x "$BIN_DIR/$PROJECT_NAME" ]; then
  printf 'build produced no %s binary\n' "$PROJECT_NAME" >&2
  exit 1
fi

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
FAILURES=0
__fail() { echo "✗ FAILED: $*" >&2; FAILURES=$((FAILURES + 1)); }
__pass() { echo "✓ $*"; }
__check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __pass "$d"; else __fail "$d"; fi; }
__check_not() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __fail "$d"; else __pass "$d"; fi; }
__wait_for() { local n="$1" i; shift; for i in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

# A native service listens on the port the server saved in server.yml (a random 64xxx port; 80 is only the container default), so read it there
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
# server.port is read inside the server: section at ANY indentation; a dual port such as "8090,8443" yields its first number
__port() {
    awk '
      /^server:/ {s=1; next}
      /^[^[:space:]#]/ {s=0}
      s && /^[[:space:]]+port:/ {
        v=$2
        gsub(/[^0-9,]/, "", v)
        sub(/,.*/, "", v)
        print v
        exit
      }
    ' "$CONFIG_FILE" 2>/dev/null
}
__api() { echo "http://localhost:$(__port)/api/v1/server/healthz"; }
# The health helper asks for JSON: without an Accept header a curl client gets plain text and every jq __check below would __fail
__healthz() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__api)"; }
__healthz_up() { __healthz | jq -e '.status' >/dev/null; }
__overlay() { __healthz | jq -r ".features.$1.$2"; }

# One set of service helpers per init system; the test steps are identical for both
if [ "$INIT_MODE" = "systemd" ]; then
    UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
    __svc_active()  { systemctl is-active --quiet "$INTERNAL_NAME"; }
    __svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
    __svc_pid()     { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
    UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
    __svc_active()  { rc-service "$INTERNAL_NAME" status 2>&1 | grep -- started >/dev/null; }
    __svc_enabled() { rc-update show default | grep -w -- "$INTERNAL_NAME" >/dev/null; }
    __svc_pid()     { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
__svc_stopped() { ! __svc_active; }
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
echo "=== [$INIT_MODE] Init system identity ==="
if [ "$INIT_MODE" = "systemd" ]; then
    __check "PID 1 is systemd" test "$(cat /proc/1/comm)" = "systemd"
else
    __check "OpenRC is running" test -d /run/openrc
    __check "no systemd in this container" test ! -d /run/systemd/system
fi

echo "=== Version Check ==="
${PROJECT_NAME} --version

echo "=== Help Check ==="
${PROJECT_NAME} --help

echo "=== Binary Info ==="
ls -lh /usr/local/bin/${PROJECT_NAME}
file /usr/local/bin/${PROJECT_NAME}
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"

echo "=== [$INIT_MODE] Service install (--service --install also enables and starts) ==="
${PROJECT_NAME} --service --install
__check "service file installed at ${UNIT_FILE}" test -f "$UNIT_FILE"
mkdir -p "${CONF_ROOT}/server.d"
printf 'server:\n  tor:\n    expose: true\n  i2p:\n    expose: true\n' > "${CONF_ROOT}/server.d/40-test-overlays.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/40-test-overlays.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/40-test-overlays.yml"
${PROJECT_NAME} --service restart
if [ "$INIT_MODE" = "openrc" ]; then
    __check "init script starts with #!/sbin/openrc-run" sh -c "head -1 '$UNIT_FILE' | grep -- '^#!/sbin/openrc-run' >/dev/null"
    __check "init script is executable" test -x "$UNIT_FILE"
    __check_not "init script is not a SysV script" grep -q -- 'BEGIN INIT INFO' "$UNIT_FILE"
fi
__check "service enabled at boot" __svc_enabled
__check "service active after install" __wait_for 30 __svc_active
__check "health endpoint answers after install" __wait_for 60 __healthz_up
__check "service account exists" getent passwd "$INTERNAL_NAME"
__check "server runs as the service account after the privilege drop" test "$(stat -c %U /proc/$(__svc_pid))" = "$INTERNAL_NAME"

echo "=== [$INIT_MODE] Service restart ==="
OLD_PID=$(__svc_pid)
${PROJECT_NAME} --service restart
__check "service active after restart" __wait_for 30 __svc_active
__check "health endpoint answers after restart" __wait_for 60 __healthz_up
__check "restart replaced the process" test "$(__svc_pid)" != "$OLD_PID"

echo "=== [$INIT_MODE] Service stop and start ==="
${PROJECT_NAME} --service stop
__check "service stopped" __wait_for 30 __svc_stopped
__check_not "health endpoint is down while stopped" curl -q -LSsf --max-time 3 "$(__api)"
${PROJECT_NAME} --service start
__check "service active after start" __wait_for 30 __svc_active
__check "health endpoint answers after start" __wait_for 60 __healthz_up

echo "=== API Endpoint Tests ==="
# JSON response (default)
curl -q -LSsf "http://localhost:$(__port)/api/v1/server/healthz" || __fail "/api/v1/server/healthz"
# .txt extension (plain text)
curl -q -LSsf "http://localhost:$(__port)/api/v1/server/healthz.txt" || __fail "/api/v1/server/healthz.txt"
# Accept: application/json
curl -q -LSsf -H 'Accept: application/json' http://localhost:$(__port)/server/healthz || __fail "Accept JSON"
# Accept: text/plain
curl -q -LSsf -H 'Accept: text/plain' http://localhost:$(__port)/server/healthz || __fail "Accept text/plain"

echo "=== Project-Specific Endpoint Tests ==="

echo "=== Open API Smoke Test ==="
# No token needed for the public endpoints; MCP, metrics and token routes are checked separately (a missing token answers 401)
if curl -q -LSsf -H 'Accept: application/json' "http://localhost:$(__port)/server/healthz" | grep -- '"status"' >/dev/null; then
  __pass "Health endpoint works"
else
  __fail "Health endpoint"
fi

echo "=== Binary Rename Tests ==="
# Binaries show the ACTUAL name in --help/--version (not hardcoded)
cp /usr/local/bin/${PROJECT_NAME} /tmp/renamed-server
chmod +x /tmp/renamed-server
if /tmp/renamed-server --help 2>&1 | grep -- 'renamed-server' >/dev/null; then
  __pass "Server binary rename works (--help shows actual name)"
else
  __fail "Server --help does not show renamed binary name"
fi

echo "=== Client Tests (if exists) ==="
if [ -f /usr/local/bin/${PROJECT_NAME}-cli ]; then
    ${PROJECT_NAME}-cli --version || __fail "CLI --version"
    ${PROJECT_NAME}-cli --help || __fail "CLI --help"

    cp /usr/local/bin/${PROJECT_NAME}-cli /tmp/renamed-cli
    chmod +x /tmp/renamed-cli
    if /tmp/renamed-cli --help 2>&1 | grep -- 'renamed-cli' >/dev/null; then
      __pass "CLI binary rename works"
    else
      __fail "CLI --help does not show renamed binary name"
    fi

    echo '--- CLI Full Functionality Tests ---'
    if [ -n "${API_TOKEN:-}" ]; then
        ${PROJECT_NAME}-cli --server http://localhost:$(__port) --token "$API_TOKEN" status || __fail "CLI status"
        # Project-specific CLI commands go here (IDEA.md)
    else
        ${PROJECT_NAME}-cli --server http://localhost:$(__port) status || echo 'CLI status (no token) failed or not applicable'
    fi
else
    echo 'client not installed - skipping'
fi

echo "=== Agent Tests (if exists) ==="

echo "=== [$INIT_MODE] Tor hidden service (tor is installed in this container) ==="
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
__check "tor binary is installed" command -v tor
__check "features.tor.enabled is true" test "$(__overlay tor enabled)" = "true"
case "$(__overlay tor status)" in
    disabled|starting|healthy|unavailable) __pass "features.tor.status is one of the four contract words" ;;
    *) __fail "features.tor.status is not one of the four contract words" ;;
esac
# Bootstrap needs outbound network. REQUIRE_OVERLAY=1 makes a missing network a failure instead of a SKIP.
for _ in $(seq 1 "${TOR_WAIT:-300}"); do [ "$(__overlay tor status)" = "healthy" ] && break; sleep 1; done
if [ "$(__overlay tor status)" = "healthy" ]; then
    if [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]]; then __pass "tor hostname is a v3 onion address"; else __fail "tor hostname is not a v3 onion address"; fi
    __check "features.tor.running is true" test "$(__overlay tor running)" = "true"
    __check "checks.tor is ok" test "$(__healthz | jq -r '.checks.tor')" = "ok"
    __check "onion hostname file persisted" test -s "${DATA_ROOT}/tor/site/hostname"
    for d in "${CONF_ROOT}/tor" "${DATA_ROOT}/tor" "${DATA_ROOT}/tor/site"; do
        __check "$d is mode 700" test "$(stat -c %a "$d")" = "700"
    done
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "Tor did not become healthy within ${TOR_WAIT:-300}s"
else
    echo "SKIP: Tor did not bootstrap within ${TOR_WAIT:-300}s (no outbound network?). The contract is still checked." >&2
    case "$(__overlay tor status)" in
        starting) __check "starting maps to checks.tor ok" test "$(__healthz | jq -r '.checks.tor')" = "ok" ;;
        unavailable) __check "unavailable maps to checks.tor degraded" test "$(__healthz | jq -r '.checks.tor')" = "degraded" ;;
        *) __fail "Tor is neither starting nor unavailable while not healthy" ;;
    esac
fi
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] Tor missing binary (must be disabled, never an error) ==="
TOR_BIN=$(command -v tor)
TOR_PATHS=()
for tor_path in /usr/bin/tor /usr/sbin/tor /usr/local/bin/tor "$TOR_BIN"; do
  if [ -x "$tor_path" ]; then
    mv "$tor_path" "${tor_path}.hidden"
    TOR_PATHS+=("$tor_path")
  fi
done
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without the binary" test "$(__overlay tor enabled)" = "false"
__check "running is false" test "$(__overlay tor running)" = "false"
__check "status is disabled" test "$(__overlay tor status)" = "disabled"
__check "hostname is empty" test -z "$(__overlay tor hostname)"
__check "checks.tor is omitted" test "$(__healthz | jq '(.checks | has("tor"))')" = "false"
for tor_path in "${TOR_PATHS[@]}"; do
  mv "${tor_path}.hidden" "$tor_path"
done
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

echo "=== [$INIT_MODE] I2P (off by default in a system container, i2pd is installed) ==="
__check "i2pd binary is installed" command -v i2pd
__check "server.yml is 0600 after start" test "$(stat -c %a "${CONF_ROOT}/server.yml")" = "600"
__check "features.i2p.enabled is false by default in a system container" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled by default" test "$(__overlay i2p status)" = "disabled"
__check "checks.i2p is omitted by default" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"

echo "=== [$INIT_MODE] I2P enabled by a drop-in (opt-in, i2pd is installed) ==="
mkdir -p "${CONF_ROOT}/server.d"
printf 'server:\n  i2p:\n    enabled: true\n' > "${CONF_ROOT}/server.d/50-i2p.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/50-i2p.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "features.i2p.enabled is true after opting in" test "$(__overlay i2p enabled)" = "true"
__check "features.i2p.provider is i2pd" test "$(__overlay i2p provider)" = "i2pd"
case "$(__overlay i2p status)" in
    starting|healthy|unavailable) __pass "features.i2p.status is a contract word for an enabled network" ;;
    *) __fail "features.i2p.status is not valid for an enabled network" ;;
esac
for _ in $(seq 1 "${I2P_WAIT:-600}"); do [ "$(__overlay i2p status)" = "healthy" ] && break; sleep 1; done
if [ "$(__overlay i2p status)" = "healthy" ]; then
    if [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]; then __pass "i2p hostname is a .b32.i2p address"; else __fail "i2p hostname is not a .b32.i2p address"; fi
    __check "features.i2p.running is true" test "$(__overlay i2p running)" = "true"
    __check "checks.i2p is ok" test "$(__healthz | jq -r '.checks.i2p')" = "ok"
    __check "destination key persisted" sh -c "find '${DATA_ROOT}/i2p/site' -type f -size +0 | grep -- . >/dev/null"
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "I2P did not become healthy within ${I2P_WAIT:-600}s"
else
    echo "SKIP: I2P did not build tunnels within ${I2P_WAIT:-600}s (no outbound network?). The contract is still checked." >&2
fi
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] I2P missing provider (enabled by the drop-in, no i2pd: disabled, never an error) ==="
I2PD_BIN=$(command -v i2pd)
mv "$I2PD_BIN" "${I2PD_BIN}.hidden"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without a provider" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled" test "$(__overlay i2p status)" = "disabled"
__check "provider is none" test "$(__overlay i2p provider)" = "none"
__check "checks.i2p is omitted" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"
mv "${I2PD_BIN}.hidden" "$I2PD_BIN"
rm -- "${CONF_ROOT}/server.d/50-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] Main tests passed ==="
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== [$INIT_MODE] Boot persistence (container was restarted) ==="
__check "service still enabled after reboot" __svc_enabled
__check "service came back after reboot" __wait_for 120 __svc_active
__check "health endpoint answers after reboot" __wait_for 120 __healthz_up

echo "=== [$INIT_MODE] Service disable (keeps the service file) ==="
${PROJECT_NAME} --service --disable
__check_not "service not enabled after --disable" __svc_enabled
__check "service not active after --disable" __wait_for 30 __svc_stopped
__check "service file kept after --disable" test -f "$UNIT_FILE"

echo "=== [$INIT_MODE] Service re-install ==="
${PROJECT_NAME} --service --install
__check "service enabled again" __svc_enabled
__check "service active again" __wait_for 30 __svc_active
__check "health endpoint answers again" __wait_for 60 __healthz_up

echo "=== [$INIT_MODE] Service uninstall (confirmation prompt answered with y) ==="
if printf 'y\n' | ${PROJECT_NAME} --service --uninstall; then
  __pass "--service --uninstall succeeded"
else
  __fail "--service --uninstall failed"
fi
__check_not "service file removed" test -e "$UNIT_FILE"
__check_not "service not enabled" __svc_enabled
__check "service not active" __wait_for 30 __svc_stopped
__check_not "data directory removed" test -d "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
__check_not "service account removed" getent passwd "$INTERNAL_NAME"
__check_not "service group removed" getent group "$INTERNAL_NAME"

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] All tests passed ==="
REMOTE_AFTER_EOF
)

# Every exec step has a ceiling: __iexec SECONDS CONTAINER COMMAND...
__iexec() {
  local secs="$1" container="$2"
  shift 2
  timeout "$secs" incus exec "$container" -- "$@"
}

# Run a script inside the container with the init mode and project names
# Every script fragment is its own argument, and printf separates the fragments with newlines.
__remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$INCUS_RUN_TIMEOUT" incus exec "$container" -- env INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
    TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}

# Wait until the container accepts commands, its init system finished booting and the network is up
__wait_boot() {
  local container="$1" init="$2" state
  for _ in $(seq 1 60); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [ "$init" = "systemd" ]; then
    # "degraded" is normal in a container; only "starting" means boot is unfinished
    for _ in $(seq 1 90); do
      state=$(__iexec "$INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)
      [ -n "$state" ] && [ "$state" != "starting" ] && break
      sleep 1
    done
  else
    for _ in $(seq 1 60); do
      __iexec "$INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  for _ in $(seq 1 60); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep -- "^default" >/dev/null' 2>/dev/null && break
    sleep 1
  done
}

__run_mode() {
  local init="$1" image container
  if [ "$init" = "systemd" ]; then image="$INCUS_IMAGE_SYSTEMD"; else image="$INCUS_IMAGE_OPENRC"; fi
  container="${PROJECT_NAME}-$(__random_suffix)"
  CONTAINERS+=("$container")

  echo "=== [$init] Launching Incus container ($image) ==="
  timeout "$INCUS_OP_TIMEOUT" incus launch "$image" "$container" --network "$INCUS_NETWORK_NAME" -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM" -c limits.cpu.priority="$INCUS_CPU_PRIORITY"
  __wait_boot "$container" "$init"

  echo "=== [$init] Installing test tools, tor and i2pd ==="
  if [ "$init" = "systemd" ]; then
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd' >/dev/null
    # The distro tor/i2pd services are NOT what is tested: the server runs its own dedicated, isolated instances (PART 31)
    __iexec "$INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi

  echo "=== [$init] Copying binaries to container ==="
  __iexec "$INCUS_OP_TIMEOUT" "$container" mkdir -p /opt/tests
  incus file push "${BIN_DIR}/${PROJECT_NAME}" "$container/usr/local/bin/"
  __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}"
  incus file push "$project_dir/tests/suite.sh" "$container/opt/tests/suite.sh"
  incus file push "$project_dir/tests/assert.sh" "$container/opt/tests/assert.sh"
  __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x /opt/tests/suite.sh
  if [ -f "${BIN_DIR}/${PROJECT_NAME}-cli" ]; then
    incus file push "${BIN_DIR}/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi

  echo "=== [$init] Running native service tests in Incus ==="
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"

  echo "=== [$init] Restarting the container (boot persistence) ==="
  incus restart "$container"
  __wait_boot "$container" "$init"
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"

  echo "=== [$init] Running full application suite in Incus ==="
  __iexec "$INCUS_RUN_TIMEOUT" "$container" env \
    SUITE_BIN="/usr/local/bin/${PROJECT_NAME}" \
    SUITE_CLI="/usr/local/bin/${PROJECT_NAME}-cli" \
    SUITE_ROOT="/opt/${INTERNAL_NAME}-test" \
    SUITE_PORT="${SUITE_PORT:-64580}" \
    SUITE_NAME="$PROJECT_NAME" \
    bash /opt/tests/suite.sh

  timeout "$INCUS_OP_TIMEOUT" incus delete --force "$container"
}

# One container per init system, run one after the other (never in parallel)
__run_mode_list() {
  local init
  for init in $MODES; do
    __run_mode "$init"
  done
}
__run_mode_list

echo "Incus tests completed successfully ($MODES)"
