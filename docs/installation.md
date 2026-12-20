# Installation

`qurvynex` is distributed as a single static binary with no runtime
dependencies. There is nothing to install alongside it — no database
server, no interpreter, no shared libraries.

## Supported Platforms

Binaries are published for eight targets:

| OS | Architectures |
|----|---------------|
| Linux | `amd64`, `arm64` |
| macOS (Darwin) | `amd64`, `arm64` |
| Windows | `amd64`, `arm64` |
| FreeBSD | `amd64`, `arm64` |

All builds are `CGO_ENABLED=0` and statically linked, including the SQLite
driver (`modernc.org/sqlite`, pure Go).

## Download a Release

Releases are published on GitHub with SHA-256 and SHA-512 checksums, an
SBOM, and build provenance attestation.

```bash
curl -q -LSsf -o qurvynex \
  https://github.com/apimgr/qurvynex/releases/latest/download/qurvynex-linux-amd64
curl -q -LSsf -o sha256.txt \
  https://github.com/apimgr/qurvynex/releases/latest/download/sha256.txt
grep -- qurvynex-linux-amd64 sha256.txt | sha256sum -c -
chmod +x qurvynex
sudo mv qurvynex /usr/local/bin/qurvynex
```

Verify the checksum before running the binary. The built-in updater
(`qurvynex --update`) performs the same SHA-256 verification automatically
and refuses to install an artifact whose checksum does not match.

## First Run

```bash
qurvynex
```

On first run the binary:

1. Resolves its configuration, data, cache, log, and backup directories
   for the current OS and privilege level, and creates any that are
   missing.
2. Writes `server.yml` populated with defaults.
3. Generates the operator API token and the at-rest encryption key, then
   saves the config.
4. Opens (and creates, if needed) the SQLite database.
5. Starts the scheduler, registers its built-in tasks, and begins any
   enabled background work such as the GeoIP download.
6. Prints the startup banner and begins serving on `[::]` at the random
   `64xxx` port saved in `server.yml` (IPv4 and IPv6). If the kernel does not
   support IPv6 sockets, it binds `0.0.0.0` on that same port and logs one
   warning. An explicit `0.0.0.0` address remains IPv4-only.

On first start, the startup banner displays the generated operator token
once as `Admin token (shown once): …`. Save it securely before closing the
terminal; later starts do not display it again. The token remains in the
private `secrets.yml` file for recovery:

```bash
grep -- '^  token:' /etc/apimgr/qurvynex/secrets.yml
```

Treat that token as a root credential — it grants global authority over
every link and over the metrics endpoints.

## Filesystem Paths

Paths are resolved at runtime from the OS and whether the process is
privileged. Nothing is hardcoded at build time.

### Linux — running as root

| Purpose | Path |
|---------|------|
| Config | `/etc/apimgr/qurvynex/server.yml` |
| Data | `/var/lib/apimgr/qurvynex` |
| Database | `/var/lib/apimgr/qurvynex/db` |
| Cache | `/var/cache/apimgr/qurvynex` |
| Logs | `/var/log/apimgr/qurvynex` |
| Backups | `/mnt/Backups/apimgr/qurvynex` |
| TLS | `/etc/apimgr/qurvynex/ssl` |
| PID file | `/var/run/apimgr/qurvynex/qurvynex.pid` |

### Linux — running as an unprivileged user

| Purpose | Path |
|---------|------|
| Config | `~/.config/apimgr/qurvynex/server.yml` |
| Data | `~/.local/share/apimgr/qurvynex` |
| Cache | `~/.cache/apimgr/qurvynex` |
| Logs | `~/.local/log/apimgr/qurvynex` |
| Backups | `~/.local/share/Backups/apimgr/qurvynex` |

### macOS

Privileged installs live under `/Library/Application Support/apimgr/qurvynex`
with logs in `/Library/Logs/apimgr/qurvynex`. Unprivileged installs use the
same layout under `~/Library`.

### FreeBSD / OpenBSD / NetBSD

Privileged: config in `/usr/local/etc/apimgr/qurvynex`, data in
`/var/db/apimgr/qurvynex`, logs in `/var/log/apimgr/qurvynex`, backups in
`/var/backups/apimgr/qurvynex`. Unprivileged installs fall back to the
Linux unprivileged layout.

### Windows

Privileged (Administrator) installs use `%ProgramData%\apimgr\qurvynex\config`
for configuration, with data, cache, logs, and SSL under their documented
`%ProgramData%\apimgr\qurvynex\` directories.
Unprivileged installs use `%AppData%\apimgr\qurvynex` for configuration
and `%LocalAppData%\apimgr\qurvynex` for data, cache, and logs.

### Containers

When the binary detects that it is running inside a container it uses a
flattened layout instead:

| Purpose | Path |
|---------|------|
| Config | `/config/qurvynex/server.yml` |
| Data | `/data/qurvynex` |
| Database | `/data/db/sqlite` |
| Logs | `/data/log/qurvynex` |
| Backups | `/data/backups/qurvynex` |

Every path can be overridden individually — see
[Configuration](configuration.md#directory-overrides).

## Docker

The published image runs `tini` as PID 1, uses `STOPSIGNAL SIGRTMIN+3`,
and has a `HEALTHCHECK` that calls `qurvynex --status`.

```bash
DEPLOY_DIR="$HOME/.local/share/apimgr/qurvynex"
mkdir -p "$DEPLOY_DIR/config" "$DEPLOY_DIR/data"
docker run -d \
  --name qurvynex \
  -p 172.17.0.1:64580:80 \
  -e PORT=80 \
  -v "$DEPLOY_DIR/config:/config:z" \
  -v "$DEPLOY_DIR/data:/data:z" \
  ghcr.io/apimgr/qurvynex:latest
```

To remove this exact container while also removing any anonymous volumes it
created, stop it and use `docker rm -v qurvynex`. Bind-mounted configuration
and data directories remain in place.

The binary — not the entrypoint script — creates directories, fixes
permissions, and drops privileges. The entrypoint sets environment
variables, execs the binary, and forwards signals; nothing more.

### Compose

Three compose files ship in `docker/`:

| File | Purpose |
|------|---------|
| `docker/docker-compose.yml` | Production |
| `docker/docker-compose.dev.yml` | Development |
| `docker/docker-compose.test.yml` | Ephemeral test runs |

Copy the production compose file into a deployment directory outside the
source checkout, then run it from that directory so relative volume mounts
stay out of the repository:

```bash
DEPLOY_DIR="$HOME/.local/share/apimgr/qurvynex"
mkdir -p "$DEPLOY_DIR"
cp docker/docker-compose.yml "$DEPLOY_DIR/docker-compose.yml"
(cd "$DEPLOY_DIR" && docker compose up -d)
```

The production compose file mounts `./volumes/config` and `./volumes/data`
under the deployment directory and publishes the container's port 80.

!!! note
    The production compose file also defines a Valkey sidecar and sets
    `CACHE_URL`. On first run, the server saves that connection in
    `server.yml` and uses Valkey for shared rate-limit counters. If Valkey
    is unavailable, the server logs a warning and falls back to in-memory
    rate limiting.

## Installing as a System Service

The binary installs and manages its own service. It detects the init
system, renders the correct unit or script, enables the service, and starts
it. On system-service installation, the binary first creates or reuses the
service account and prepares runtime directories; normal startup repeats the
same idempotent account and directory routine, binds any privileged ports,
then drops to the service account. The systemd unit creates its required
writable directories before applying the `ProtectSystem=true` sandbox.

```bash
sudo qurvynex --service --install
```

An unprivileged install uses a user-level service when the platform provides
one: `systemd --user`, a macOS LaunchAgent, or a Windows Task Scheduler task
that starts at logon. On OpenRC, runit, s6, SysVinit, and BSD rc.d, a normal
user receives manual `--daemon` guidance and no service files are changed.
Use an elevated install for a system service on those platforms.

Supported system init integrations:

| Init system | Installed to |
|-------------|--------------|
| systemd | `/etc/systemd/system/qurvynex.service` |
| OpenRC | `/etc/init.d/qurvynex` |
| SysVinit | `/etc/init.d/qurvynex` |
| runit | `/etc/sv/qurvynex/run` and `/etc/sv/qurvynex/log/run` |
| s6 | `/etc/s6/sv/qurvynex/run` and `/etc/s6/sv/qurvynex/log/run` |
| rc.d (BSD) | `/usr/local/etc/rc.d/qurvynex` |
| launchd (macOS) | `/Library/LaunchDaemons/` |
| Windows SCM | Registered as a service under a Virtual Service Account |

Linux detection follows the running machine's init system: `/run/systemd/system`, then
`/sbin/openrc-run` together with `/run/openrc`, then `/etc/runit` or `sv`,
then `s6-svc` with a running `s6-svscan`, and finally SysVinit when
`/etc/init.d` and a working `update-rc.d` or `chkconfig` are present. An
installed but inactive `systemctl` does not count as running systemd.

### The service account

A dedicated `qurvynex` user and group are created with a matching UID and
GID, chosen by walking down from the top of the OS-safe range and skipping
reserved IDs. The account gets a no-login shell and no password, and its
home directory is the data directory. An existing same-name system account
is reused without changing its IDs, shell, or home; an existing human
account is rejected. A `.service-account` marker records that this binary
created the account, so uninstall only removes an account it created.

Runtime config, database, backup, cache, log, PID, and binary-update paths
are included in the systemd unit's writable-path allowances. The binary
starts with the privilege needed for setup and drops to its service identity
after privileged port binding. Windows services explicitly use
`NT SERVICE\qurvynex`; their managed data paths grant access to that virtual
service account.

### Managing the service

```bash
sudo qurvynex --service start
sudo qurvynex --service stop
sudo qurvynex --service restart
sudo qurvynex --service reload
sudo qurvynex --service status
```

`reload` asks the service manager to re-read the installed service definition
where that operation exists. It never signals or restarts the running server.
Managers without a definition-reload operation report that no action is needed
and that the changed definition applies at the next start.

### Disabling and uninstalling

```bash
sudo qurvynex --service --disable
```

Stops and disables the service but leaves the service file, the
configuration, the data, and the system user in place. The command prints
how to re-enable it.

```bash
sudo qurvynex --service --uninstall
```

This is destructive. It prompts before touching anything:

```
This will delete ALL data, configs, and the system user. Continue? [y/N]:
```

Only `y` or `yes` proceeds. The prompt runs before even the init-system
probe.

## Privilege Escalation

Service subcommands that need root will escalate on their own rather than
failing with a permissions error. The chain is per-platform:

| Platform | Order tried |
|----------|-------------|
| Linux | already root → `sudo` → `su` → `pkexec` → `doas` |
| macOS | already root → `sudo` → `osascript` prompt |
| BSD | already root → `doas` → `sudo` → `su` |
| Windows | already Administrator → UAC `runas` verb in an interactive desktop; otherwise the command-line `runas` fallback is offered only in an interactive console after you explicitly choose it |

Windows never requests elevation from a background or non-interactive process.
The command-line fallback leaves password entry to Windows; the application
never accepts or stores that password.

## Reverse Proxy

Run `qurvynex` behind a reverse proxy for TLS termination if you are not
using its built-in ACME support. Private address ranges are always trusted
as proxies; add any others under `proxy.trusted` so
that the client IP used for rate limiting, GeoIP, and click records is
resolved correctly. Click records retain the full address; public statistics
omit it.

See [Integrations](integrations.md#reverse-proxies) for a worked example.

## Upgrading

```bash
qurvynex --update check
qurvynex --update
```

The updater queries GitHub Releases for the configured channel, verifies
the downloaded artifact's SHA-256 against the release's `sha256.txt`,
replaces the binary in place, and restarts the service if one is running.
See [CLI Reference](cli.md#update) for channels and options.

## Uninstalling Manually

If you installed without `--service --install`, remove the binary and the
directories listed above. Take a backup first if the data matters:

```bash
qurvynex --maintenance backup
```
