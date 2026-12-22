# CLI Reference

This page documents both binaries: the `qurvynex` server and the
`qurvynex-cli` client. The server sections come first; the client is
documented under [Client](#client-qurvynex-cli).

## Invocation

```
qurvynex [flags] [subcommand]
```

Run with no arguments to initialize if needed and start the server. The
binary reports its actual filename in `--help` and `--version`, so it
behaves correctly if you rename it.

## General Flags

| Flag | Description |
|------|-------------|
| `--help`, `-h` | Show help and exit |
| `--version`, `-v` | Show version, short commit, build date, Go version, and OS/architecture |
| `--debug` | Enable debug diagnostics |
| `--mode {value}` | `production`, `development`, `debug`, or the `prod`, `dev`, and `devel` shortcuts |
| `--color {value}` | `auto` (default), `on`, or `off`; shared truthy/falsey values are also accepted |
| `--lang {code}` | Output language; `--lang` overrides `i18n.default_language`, then `LC_ALL`/`LANG`, then English |
| `--status` | Query local health (and Windows service state); exits `0` for healthy or restart-required, `1` for degraded, unavailable, or unhealthy |
| `--daemon` | Run in the background (ignored inside containers) |
| `--shell {value}` | Shell integration: `completions`, `init`, `help` |

The first line of `qurvynex --version` is
`qurvynex {project_version} ({short_commit})`; the remaining lines report the
build date, Go version, and OS/architecture.

## Tor maintenance

Tor operations use the authenticated maintenance namespace. Run
`qurvynex --maintenance tor --help` for the command list. Mutating actions
require root/Administrator or the configured operator token; identity-changing
actions require the documented typed confirmation.

The CLI sends Tor operations to local-only internal `/server/tor/*`
endpoints so only the server process controls its embedded Tor instance.
`tor status` and `tor validate` can inspect local state when the server is
stopped; restart, regenerate, vanity start/stop/apply, and key import require a
running server. Vanity searches run in the server as background jobs and can
be cancelled with `qurvynex --maintenance tor vanity stop`.
`tor import-keys <path>` takes a directory containing Tor's
`hs_ed25519_secret_key` file.
Destructive Tor operations prompt before changing identity; add `--yes` to
the maintenance command to confirm non-interactively.

`--color off` and the conventional `NO_COLOR` environment variable both
disable color. `--color on` forces ANSI color on an interactive terminal,
including when `TERM=dumb`; it never adds control sequences to non-terminal
output.

`qurvynex-cli --version` always prints its local version immediately without
creating configuration or opening the interactive interface. When a server is
configured or supplied with `--server`, it makes a bounded autodiscovery
request and adds the server URL and version when reachable. It warns on a
major-version difference; minor and patch differences do not trigger a
warning. The local version remains available if the server cannot be reached.

The client resolves output language in this order: `--lang`, `defaults.lang`
in `cli.yml`, `LC_ALL`, `LANG`, then English. An unsupported explicit
`--lang` value falls back silently to English. Every API request, including
client binary downloads and setup connectivity checks, sends the resolved
language in `Accept-Language` so server errors use the same locale.

## Path and Network Flags

| Flag | Description |
|------|-------------|
| `--config {dir}` | Configuration directory |
| `--data {dir}` | Data directory |
| `--cache {dir}` | Cache directory |
| `--log {dir}` | Log directory |
| `--backup {dir}` | Backup directory |
| `--pid {file}` | PID file path |
| `--address {ip}` | Listen address |
| `--port {port}` | Listen port |
| `--baseurl {path}` | URL path prefix |

Each has a matching environment variable; the flag always wins. See
[Configuration](configuration.md#directory-overrides).

## Service

```
qurvynex --service {verb}
```

| Verb | Effect |
|------|--------|
| `start` | Start the service |
| `stop` | Stop the service |
| `restart` | Restart the service |
| `reload` | Ask the service manager to reload its service definition; never signals or restarts the running server |
| `status` | Show service state and the detected init system |
| `--install` | Install the service file, enable it, and start it |
| `--disable` | Stop and disable, keeping data, config, service file, and user |
| `--uninstall` | Remove everything, after an explicit confirmation |
| `--help` | Service help |

System-service actions that need elevation request it rather than failing.
An unprivileged `--service --install` uses a per-user service where the
platform supports one: `systemd --user`, a macOS LaunchAgent, or a Windows
Task Scheduler logon task. On other platforms it prints the manual daemon
start command and exits successfully. The uninstall prompt is unconditional
and runs before anything else:

On Unix, escalation detection checks configured `sudo`/`doas` access and,
on Linux, an available PolicyKit prompt in a graphical session. It never
prompts because `su` exists; after you accept an operation's elevation prompt,
`su` may be tried last in an interactive terminal. Windows uses UAC only in
an interactive desktop. Without a desktop, the command-line `runas` fallback
is offered only in an interactive console after you choose it; Windows then
asks for the target account and credentials. Qurvynex never captures or
stores the password. If no eligible method is available, system-service
management reports the privilege requirement without prompting.

System startup creates a dedicated, no-login service account on Unix and
drops privileges after privileged port binding. Windows services use a
Virtual Service Account. User-level service installs do not create a system
account.

```
This will delete ALL data, configs, and the system user. Continue? [y/N]:
```

See [Installation](installation.md#installing-as-a-system-service) for the
supported init systems and the service account.

## Update

```
qurvynex --update [subcommand]
```

| Subcommand | Effect |
|------------|--------|
| `check` | Report whether an update is available; installs nothing |
| `yes` | Download, verify, and install |
| `branch {stable\|beta\|devel}` | Switch and persist the update channel |

A bare `--update` means `yes`. `--update --help` prints update help, and
`--maintenance update` is an alias for the same commands.

| Channel | Source |
|---------|--------|
| `stable` | Tagged GitHub releases |
| `beta` | Prerelease tags |
| `devel` | The rolling `devel` tag, rebuilt each night |

For `devel`, the candidate must be published more than one hour after the
running release's publication time, or the embedded build epoch when the
running release has no matching metadata. `defer_days` applies only to
scheduled `stable` and `beta` checks.

Stable releases use strict `MAJOR.MINOR.PATCH` tags with an optional `v` or
`V` prefix and are ordered by SemVer. Beta tags use either
`YYYYMMDDHHMMSS-beta` (ordered by UTC timestamp) or
`MAJOR.MINOR.PATCH-beta` with an optional `v` or `V` prefix (ordered by
SemVer). The beta channel compares the newest eligible stable and beta
candidate by GitHub publication time, with stable winning a tie. The devel
channel selects the newest eligible candidate by publication time.

Successful manual and scheduled checks update the singleton
`update_check_state` row in the configured database. `--status` reads this
stored result without contacting GitHub; results older than 48 hours or for a
different running version are reported as unknown. Failed checks leave the
last successful result intact.

`daily`, `rolling`, `dev`, and `development` are accepted aliases and are
saved as `devel`.

The downloaded artifact's SHA-256 is verified against the release's
`sha256.txt` before anything is replaced; a mismatch aborts the update. A
user-installed binary can be updated only by the same user who owns the
executable and writable install directory. Per-user updates never elevate.
When a user service manager exists, the updater restarts it and waits up to
90 seconds for readiness. Without a supervisor it leaves a one-shot attempt
marker for the next start. The candidate has 60 seconds to bind its configured
listeners; a later start restores the previous binary if readiness was never
recorded.

A Windows system-service update must be run from an elevated prompt. The
updater stops the service before replacing its executable, starts it through
the Service Control Manager, and waits up to 90 seconds for the ready marker.
If readiness fails, it stops the service, restores the protected sibling
`.previous` binary, starts the service again, and records the rollback. The
service account consumes a one-shot marker and never changes the protected
install directory. The renamed image still held by the elevated updater is
scheduled for cleanup after readiness has finalized the update; `.previous`
itself is never scheduled for reboot deletion while an update is pending.
Windows per-user installs use the unelevated user task manager path.

`update.defer_days` only constrains the scheduled `update_check`
task — an explicit `--update` ignores it.

## Scheduler

```
qurvynex --maintenance scheduler {verb} [task_id]
```

| Verb | Effect |
|------|--------|
| `list` | All tasks with schedule, enabled state, last and next run |
| `show {id}` | Task detail plus its five most recent runs |
| `run {id}` | Execute the task immediately and block until it finishes |
| `enable {id}` | Enable a task |
| `disable {id}` | Disable a task |
| `history {id}` | The 20 most recent runs |
| `--help` | Scheduler help |

The built-in task IDs and their defaults, including conditional Tor and I2P
tasks, are listed in
[Configuration](configuration.md#scheduler).

## Email

```
qurvynex email {verb} [argument]
qurvynex --maintenance email {verb} [argument]
```

| Verb | Effect |
|------|--------|
| `test [address]` | Send a test message; defaults to the configured reply-to address |
| `list` | List every template, marking custom overrides against embedded defaults |
| `preview {template}` | Render a template with sample data |
| `validate [template]` | Validate one template, or all of them |
| `reset {template}` | Delete the custom override and fall back to the embedded default |
| `--help` | Email help |

Validation reports errors and warnings, and suggests a correction for an
unknown variable ("Did you mean `{x}`?").

Custom templates live in `{config_dir}/template/email/{event}.tmpl` and
take precedence over the embedded defaults. They are picked up live —
deleting one is how you reset it, which is exactly what `reset` does.

Embedded subjects and bodies use the `email.{event}.subject` and
`email.{event}.body` translation keys. Operator notifications use
`i18n.default_language`; missing translations fall back to English.
Custom templates may use `{{t:key}}` to resolve a catalog entry, or literal
text that is sent as written.

The template inventory includes `startup`, `shutdown`, `backup_complete`,
`backup_failed`, `ssl_expiring`, `ssl_renewed`, `ssl_renewal_failed`,
`security_alert`, `security_report_status`, `scheduler_error`, `disk_low`,
`database_error`, `database_recovered`, `maintenance_recovered`,
`update_available`, `update_installed`, `update_failed`, `update_staged`, and
`test`. Database outage alert cadence is controlled by
`notify.database_error`.

Each delivery is a separate RFC 5322 message with one recipient, a generated
Message-ID, and `Auto-Submitted: auto-generated`. Message bodies use
multipart/alternative with plain text before HTML; configured header values
containing CR, LF, or NUL are rejected.

If no SMTP server is configured or auto-detected, email is off — nothing
is queued and nothing is retried. See
[Integrations](integrations.md#email-and-smtp).

## Backup and Restore

```
qurvynex --maintenance backup [file]
qurvynex --maintenance backup list
qurvynex --maintenance backup test [file]
qurvynex --maintenance backup delete {filename}
qurvynex --maintenance restore [file]
qurvynex --maintenance security export TRACKING_ID [--output FILE]
```

Security report export writes the encrypted report message to
`{tracking_id}.asc` with mode `0600` by default. `--output -` writes the
ciphertext to standard output; the report body is never printed in clear.

When `file` is omitted, restore selects the newest full backup by its UTC
date in the filename and requires typing `RESTORE {filename}` before it
continues. Restore verifies the archive before staging changes and rolls back
filesystem changes if applying a file fails.

| Flag | Effect |
|------|--------|
| `--include-ssl` | Include TLS certificates in the archive |
| `--include-data` | Include the data directory in the archive |

Archives are tar+gzip containing a `manifest.json`. When a password is
configured the whole archive is sealed with AES-256-GCM under a key
derived with Argon2id, and the filename gains a `.enc` suffix.

Backups include the server configuration, local database, and existing
`secrets.yml` (with `server.token` and `backup.encryption.password`
blanked in the archive copy), `app_secrets.json`, and the security PGP key
files when present, plus existing drop-ins, templates, themes, HTML, and
assets. A remote database is never included; its `app_secrets` rows are
exported separately. On restore, an existing remote database keeps its live
rows. A new empty remote database can be seeded from a SQLite backup, and
archived secrets are applied only when the remote `app_secrets` table is
empty. A key mismatch keeps the remote secrets and PGP files and reports a
warning. Referenced cache TLS files and manually configured server
certificates outside `ssl/` are included even without `--include-ssl`; those
external keys are restored with mode `0600` and the config paths are rewritten
to the restored files. `--include-ssl` adds the entire `ssl/` directory.
Restore enforces the configured archive size, expanded size, file count,
individual file size, and expansion-ratio limits.

The scheduled backup task creates a full backup and a daily incremental when a
previous full exists. Hourly incrementals are created when enabled. Each
incremental is tied to its base full and restore applies the base before the
incremental changes and deletions.

Restore and `backup test` read the archive password from
`QURVYNEX_BACKUP_PASSWORD` when set, otherwise from an interactive prompt.
Backup creation never prompts: it uses the configured password or creates an
unencrypted archive with a warning. There is no password flag, so passwords
cannot end up in shell history or a process listing.
`backup test` checks the newest full backup and its current daily/hourly
incrementals by default. Naming a file checks that archive and its base, if
it is incremental. Each archive reports `PASS` or `FAIL`; any failure makes
the command exit unsuccessfully while the remaining selected archives are
still checked.
`backup.encryption.hint` stores a non-secret reminder.

Every backup is verified immediately after creation. The checks run in
order and stop at the first failure: the file exists, it is non-empty, it
decrypts, the archive is extractable with no path-traversal entries, the
manifest parses, the checksum matches, extraction succeeds, the extracted
`server.db` passes a SQLite integrity check, and the version is
compatible. **A backup that fails any check is deleted immediately** —
there is no such thing as a half-good archive on disk.

Restore authorization depends on who is running it:

| Situation | Behavior |
|-----------|----------|
| The database is empty | Restore proceeds |
| Running as root or Administrator | Confirmation prompt |
| Running as the service user | Operator token required, compared in constant time |
| Anyone else | Denied |

The empty-database case means no account, token, organization, or project
resource rows. Server-owned rows such as schema state, generated-secret
bookkeeping, the seeded `system` owner, rate limits, scheduler state, and the
audit mirror do not block first-run restore.

!!! note
    A running service-managed server is stopped before restore and started
    afterward. When no installed service is detected, restore reports that
    fact and tells the operator to start the server manually; it never guesses
    a manager or starts an unsupported service. Stop a standalone
    server before restoring. The configured
    encryption hint is shown before the password prompt. Backup deletion
    requires operator authorization and typed confirmation.

## PGP Key Management

The `pgp` maintenance command manages the project security-report keypair:

```text
qurvynex --maintenance pgp generate
qurvynex --maintenance pgp rotate
qurvynex --maintenance pgp publish
qurvynex --maintenance pgp export public [PATH]
qurvynex --maintenance pgp export private PATH
qurvynex --maintenance pgp import FILE
qurvynex --maintenance pgp delete
```

The private key is encrypted at rest. Private-key export requires operator
authorization, writes files with mode `0600`, and is rate-limited.

## Mode, Setup, and Secret Rotation

Persist an operational mode with `--maintenance mode`. Root/Administrator
can run the command directly. The service account must enter the configured
operator token; unrelated users are denied. The server must be restarted
for a mode change to take effect.

```text
qurvynex --maintenance mode production
qurvynex --maintenance mode development
qurvynex --maintenance mode debug
qurvynex --maintenance setup
qurvynex --maintenance secret rotate installation_secret
qurvynex --maintenance secret rotate encryption_key
```

`setup` initializes an incomplete first run or gives root-only, read-only
operator-recovery guidance. It creates `server.yml` only when that file is
missing and never resets an existing configuration. Manual secret rotation requires operator
authorization and a typed `ROTATE <name>` confirmation. The installation
secret rotation re-seals the PGP private key and keeps the previous secret
for seven days to validate in-flight security links. Encryption-key rotation
re-seals stored token copies and security-report bodies and retains the old
key for the specified 30-day grace period. Neither secret value is printed.

## Data and compliance maintenance

Exports contain owner metadata, token metadata without token values or
hashes, and the owner's resources. Deletion removes the owner, tokens, and
resources transactionally after confirmation. Compliance reports contain
aggregate counts and do not include owner identifiers.

```text
qurvynex --maintenance data export --owner <prefix> [--output FILE]
qurvynex --maintenance data delete --owner <prefix> [--yes]
qurvynex --maintenance compliance report
```

Owner tokens can be listed without revealing their raw values, or revoked
by prefix:

```text
qurvynex --maintenance token list
qurvynex --maintenance token revoke <prefix>
```

## Signals

| Signal | Effect |
|--------|--------|
| `SIGTERM`, `SIGINT`, `SIGQUIT`, `SIGRTMIN+3` | Graceful shutdown |
| `SIGHUP` | Deliberately ignored |
| `SIGUSR1` | Log rotation hook (Unix only) |
| `SIGUSR2` | Status dump hook (Unix only) |

Graceful shutdown stops accepting connections, drains in-flight requests,
closes the HTTP server, stops the scheduler, sends the shutdown
notification if email is enabled, closes GeoIP and the database, flushes
logs, and removes the PID file.

`SIGHUP` is deliberately ignored. Configuration changes are applied by the
file watcher; listener, directory, database, and process-level settings that
require a restart are logged and take effect at the next start.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success, including healthy `--status` |
| `1` | General error, including degraded or unhealthy `--status` |
| `2` | Usage error |
| `65` | Invalid input data |
| `66` | Requested input or resource not found |
| `69` | Required service or capability unavailable |
| `74` | File or output I/O error |
| `75` | Temporary failure; retry or restart may help |
| `77` | Permission denied or authentication failed |
| `78` | Configuration cannot be used |

## Client (`qurvynex-cli`)

`qurvynex-cli` is the companion client. It is a single static binary with
no runtime dependencies, built from `src/client/` for the same eight
platforms as the server.

```
qurvynex-cli [flags] [command] [args]
qurvynex-cli
```

Run with no command in a terminal and the client opens its interactive
interface. Run it with no command outside a terminal (in a pipe, in cron)
and it exits with a usage error rather than hanging.

### Client Flags

| Flag | Description |
|------|-------------|
| `-h`, `--help` | Show help |
| `-v`, `--version` | Show version |
| `--shell completions [SHELL]` | Print the completion script |
| `--shell init [SHELL]` | Print the eval-ready init line |
| `--debug` | Enable debug output |
| `--color {auto,on,off}` | Color output; shared truthy/falsey values are also accepted |
| `--lang CODE` | Output language; precedence is `--lang`, `cli.yml` `defaults.lang`, `LC_ALL`/`LANG`, then English |
| `--server URL` | Server base URL |
| `--token TOKEN` | API token for ownership operations |
| `--token-file FILE` | Read the token from a file |
| `--config PATH` | Config profile or YAML file path (default `{config_dir}/cli.yml`) |
| `--output {table,json,yaml,plain,csv}` | Output format |
| `--quiet` | Suppress non-essential output |
| `--verbose` | Show additional detail |
| `--update [check\|yes]` | Check for or install a newer client |

The CLI checks the published client version on every invocation. In
interactive GUI or terminal sessions it asks before installing; in
non-interactive runs it installs silently only when `update.auto: true` is
set in `cli.yml`. `--update check` reports only, while `--update yes`
explicitly installs without prompting.

`SHELL` is optional for both `--shell` forms — it is auto-detected from
`$SHELL`. Supported shells: `bash`, `zsh`, `fish`, `sh`, `dash`, `ksh`,
`powershell`, `pwsh`.

Relative `--config` values resolve under the CLI config directory. Absolute
paths and `~/...` paths may select an existing file elsewhere; those files
are read-only, must not be group/other-writable on Unix, and are never used
to create directories. A credential-bearing file readable by group/others
produces one warning. `logging.file` may select an absolute path when its
parent already exists and is writable; otherwise the CLI warns and uses its
default log file.

The client retries idempotent requests (`GET`, `HEAD`, `PUT`, and `DELETE`)
up to `server.retry` times after the first attempt when a network error or
HTTP `408`, `429`, `502`, `503`, or `504` occurs. It uses exponential backoff
from `server.retry_delay`, with jitter and a 30-second cap; a valid
`Retry-After` value takes precedence. Other statuses are final, and
non-idempotent requests are not retried.

### Server discovery and owner tokens

Before a command connects, the client checks candidate URLs with
`GET /api/autodiscover` and accepts only a response identifying Qurvynex.
Candidates are tried in this order: `--server`, `QURVYNEX_SERVER_PRIMARY`,
`DOMAIN` with optional `PORT`, `server.primary` in `cli.yml`, then the
embedded `OfficialSite`. The last value is used only when it identifies this
Qurvynex server. Explicit flag or environment URLs that fail the check are
reported; invalid configured and embedded defaults are skipped. When none
works, an interactive client opens setup; a one-shot command reports the
URLs it tried. A checked `--server` value is saved only when `server.primary`
is empty or invalid. Environment and `OfficialSite` values are never saved
automatically.

When a link creation returns an owner token and the client did not use a
token supplied by a flag, token file, or environment variable, the client
saves it to `auth.token` in the active `cli.yml` with mode `0600`. It reports
the save path once on stderr. Later commands reuse that token so links created
from this configuration share one owner. A supplied token is persisted only
after the server confirms it; a network failure never replaces a configured
token.

### Client Commands

| Command | Description |
|---------|-------------|
| `shorten URL [--slug NAME] [--expire WHEN]` | Create a short link |
| `get SLUG` | Show one short link |
| `list [--page N] [--limit N]` | List short links |
| `update SLUG [--url URL] [--expire WHEN]` | Change destination or expiry |
| `delete SLUG [--force]` | Delete a short link |
| `stats SLUG` | Show click statistics |
| `health` | Show server health |
| `setup` | Run the configuration wizard |

Arguments are detected rather than flagged wherever possible: a bare
`http(s)` URL is shortened, a bare short code is looked up, and a URL
piped on stdin is shortened.

```bash
qurvynex-cli https://example.com/a/very/long/path
qurvynex-cli abc123
echo "https://example.com" | qurvynex-cli
```

### Client Configuration

Configuration lives at `{config_dir}/cli.yml` in the user's own
directories — never a system path. The directory is created `0700` and
the file `0600`, because it can hold an API token.

Values are resolved highest-priority first:

1. a command-line flag
2. an environment variable (`QURVYNEX_SERVER_PRIMARY`, `QURVYNEX_TOKEN`, …)
3. `cli.yml`
4. the compiled default

A flag is written back to `cli.yml` only when the stored value is empty
or invalid, so a one-off `--server` never overwrites a working
configuration. Environment overrides are session-only and are never
written back to `cli.yml`.

### Interactive Interface

The client picks its interface automatically. There is no `--tui`,
`--cli`, or `--gui` flag; only `display.mode` in `cli.yml` overrides the
detection. An SSH or Mosh session always gets the terminal interface,
even with X11 forwarding available.

| Key | Action |
|-----|--------|
| `j` / `k`, arrows | Move |
| `g` / `G` | Top / bottom |
| `n` / `p` | Next / previous page |
| `enter`, `l` | Open the selected link |
| `esc`, `h` | Back |
| `/` | Search |
| `c` | Create a link |
| `e` | Update the selected link's destination and expiration |
| `s` | Statistics |
| `H` | Server health |
| `d` | Delete (asks for confirmation) |
| `r` | Refresh |
| `?` | Help |
| `q`, `ctrl+c` | Quit |

The layout is responsive across seven terminal-size breakpoints and
redraws on resize, so a phone-sized SSH session stays usable. Terminals
without UTF-8 get an ASCII symbol set automatically.

!!! note "Optional native GUI"
    Native GUI support is built with `-tags gui` on Linux, macOS, and
    Windows using the pure-Go `gogpu/ui` toolkit. BSD builds use the TUI.
    The GUI supports setup, link creation, public link listing, lookup,
    update, deletion, click statistics, and server health. Every GUI and TUI
    function is also available through CLI commands. While `gogpu/ui` has no
    native accessibility bridge, the GUI is optional and is never the only
    way to use a feature. For screen readers, use the CLI commands; the
    full-screen TUI redraws the screen and is not accessible. Set
    `display.mode: tui` in `cli.yml` to avoid the GUI; there is no UI-mode
    flag.

The server publishes `/api/autodiscover` and serves
operator-provisioned client binaries from `{data_dir}/cli/` by default. Set
`cli.binary_download.dir` in `server.yml` or a `server.d/` drop-in to use another
directory, or `cli.binary_download.require_auth: true` to require the
operator bearer token for downloads. Place release binaries together with
`version.txt` and `sha256.txt` there; the server recomputes each checksum
and advertises only verified binaries. An empty list means there is no
downloadable client build for that platform.

### Client Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | General error |
| `2` | Usage error |
| `65` | Invalid input data, including a server `VALIDATION_FAILED` response |
| `66` | Requested resource not found |
| `69` | Server or required capability unavailable |
| `74` | Output or file I/O error |
| `75` | Temporary failure; retry or restart may help |
| `77` | Authentication or permission failure |
| `78` | Configuration cannot be used |

The top-level `--help` lists these codes. A failed stdout write reports the
I/O error on stderr and exits `74`; shell completion and init output follow
the same rule.
