# SDL

[日本語](README.ja.md)

SDL stands for **Software Defined LAN**. It connects machines across WAN, Internet, and NAT environments into an overlay LAN using a control plane plus P2P or relay data paths.

The product idea is inspired by Tailscale's simple private-network experience. SDL uses its own control plane and data-plane implementation, and started from the [vnt-dev/vnt](https://github.com/vnt-dev/vnt) codebase. It has since been substantially changed for the Middlescale control plane, service workflow, authentication model, gateway relay behavior, and the `sdl` / `sdl-service` client split.

## Planned for SDL 1.0: fewer control-plane check-ins

SDL 1.0 aims to let authorized devices communicate without a persistent connection to the control plane. During a control-plane outage, devices should be able to restart and reconnect while their authorization remains valid and they have a direct path or a reachable gateway in common.

On a stable network, the target is **2–4 check-ins per device per day** for configuration updates and authorization renewal. Network changes, retries, and urgent renewals may require more. This target applies only to control-plane contacts, not peer or gateway traffic. It is a design goal, not a measured result for the current release.

## Components

| Binary | Purpose |
| --- | --- |
| `sdl-service` | Long-running local service. It starts the SDL runtime, TUN interface, control connection, P2P, relay, and local command socket. |
| `sdl` | Local CLI frontend. It talks to `sdl-service` for status, auth, resume, suspend, gateway selection, and rename operations. |

## Security And Encryption

SDL keeps control-plane identity and data-plane traffic separate, with a stronger key lifecycle than the original static-password model:

- Each device owns a persistent local private key. The private key stays on the device and is never uploaded to the control plane.
- Registration and authentication use the device public key plus signed challenge responses, so control can verify the device without receiving its private key.
- Peer data packets are encrypted before they leave the TUN path. Incoming peer packets that should be encrypted are dropped if they arrive without the encrypted packet flag or fail decryption.
- Unlike the original VNT-style fixed-password deployment model, SDL can use control-plane state to issue and refresh data-plane encryption material dynamically.

## Quick Install

Build release binaries first:

```bash
cargo build -p sdl-cli --release
```

Install as a system service:

```bash
# Linux/macOS
sudo ./install.sh --source-dir ./target/release --user "$USER"
```

### macOS installation and upgrade

1. Download the macOS package from [Releases](https://github.com/middlescale/sdl/releases) and extract it into a **new directory**. The macOS release package targets Apple Silicon (ARM64). If replacing an earlier download of `0.9.2`, download it again: the corrected package has the same filename.
2. From the extracted directory, run the installer as your normal login user with `sudo`. Do not run `sudo ./sdl-service` from your home or Downloads directory.

   ```bash
   sudo ./install.sh
   sdl status
   ```

3. Use the same steps for an upgrade. Keep the existing installation directory; the installer replaces the binaries, restarts the launchd job, and preserves the existing device ID, key and configuration. Do not use `--overwrite-config` unless you intend to replace the configuration.

**Migrating an older user-owned `/opt/sdl` directory:** If the installer reports `uid=501` (or any nonzero UID), inspect it with `ls -ldOe /opt /opt/sdl`. Continue only if `/opt/sdl` is a normal directory you recognize from your prior installation, not a symlink, and its parents pass the installer's checks. Do not adopt an unknown directory as root.

First check `sudo launchctl print system/net.middlescale.sdl-service`. If it shows a loaded job, unload it with `sudo launchctl bootout system/net.middlescale.sdl-service` and confirm that `print` now reports the service is not found. Then, from the newly extracted package:

```bash
sudo chown root:wheel /opt/sdl &&
stat -f 'uid=%u mode=%Lp inode=%i' /opt/sdl &&
sudo ./install.sh &&
sdl status
```

The directory should show `uid=0`. A root-owned `700` install root is accepted; the corrected installer adds traversal permission on that directory for the CLI. **Do not use recursive `chown` or `chmod`**, delete `/opt/sdl`, or change the permissions of `/private/var/run`. If the owner unexpectedly changes again, compare the owner and inode before and after installation instead of retrying blindly.

If `sdl status` still fails after installation, inspect the current job and its logs:

```bash
sudo launchctl print system/net.middlescale.sdl-service
sudo tail -n 40 /opt/sdl/log/sdl-service.out.log /opt/sdl/log/sdl-service.err.log
```

### Windows installation and upgrade

Download `sdl-x86_64-pc-windows-msvc-<version>.zip` from the
[GitHub Releases](https://github.com/middlescale/sdl/releases) page and extract
it. Open **PowerShell as Administrator**, change into the extracted directory,
then install (or upgrade) with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -PreserveConfig
```

`-PreserveConfig` is the default, but specifying it for upgrades makes the
intent clear: the installer keeps `C:\Program Files\SDL\env\config.json`,
`device-id`, and `device.key`. This preserves both the device identity and its
existing control-plane configuration.

Windows commonly blocks unsigned local scripts with an error such as
"running scripts is disabled on this system." The command above uses
`-ExecutionPolicy Bypass` only for that installer process; it does not change
the machine-wide or user-wide execution-policy setting. Do not use a permanent
`Set-ExecutionPolicy` change just to install SDL.

After installation, verify the service and version:

```powershell
Get-Service sdl-service
& 'C:\Program Files\SDL\sdl.exe' version
& 'C:\Program Files\SDL\sdl.exe' status --json
```

The Windows installer installs `sdl.exe`, `sdl-service.exe`, and `wintun.dll`
under `C:\Program Files\SDL`, registers the automatic `sdl-service` Windows
service, and starts it unless `-NoStart` is supplied. Service logs are stored
at `C:\Program Files\SDL\log\sdl-service.log`.

On Linux and macOS, the installer:

- installs `sdl` and `sdl-service` under `/opt/sdl`
- links commands into `/usr/local/bin`
- preserves persistent files under `/opt/sdl/env`
- installs a Linux `systemd` service named `sdl-service`
- installs a macOS `launchd` service named `net.middlescale.sdl-service`

To replace an existing `/opt/sdl/env/config.json` with the installer copy:

```bash
sudo ./install.sh --source-dir ./target/release --user "$USER" --overwrite-config
```

## Run Manually

`sdl-service` requires administrator or root privileges because it creates and manages a virtual network interface.

```bash
sudo sdl-service \
  -g default.ms.net \
  -n my-laptop \
  -s https://control.middlescale.net/control
```

After the first successful start, the service writes its effective configuration to `env/config.json`. Later starts can run without arguments and reuse that saved configuration.

## Configuration

The service reads configuration in this order:

1. command line options
2. `-f <config.yaml>`
3. local `env/config.json`
4. built-in defaults

Minimal config example:

```yaml
config_version: 2
group: default.ms.net
device_id: my-device-id
name: my-laptop
server_address: https://control.middlescale.net/control
ports:
  - 29873
use_channel: auto
punch_model: all
p2p_heartbeat_interval_sec: 10
p2p_route_idle_timeout_sec: 30
```

Notes:

- `server_address` must use `https://host[:port]/control`.
- `ports` controls local UDP listen ports. If missing, SDL fills it with `29873`.
- `use_channel` can be `auto`, `p2p`, or `relay`.
- `group` defaults to `default.ms.net`.
- `device_id` is generated or reused from local state when not set explicitly.

## Common Commands

```bash
sdl status
sdl status --json
sdl list
sdl list --json
sdl gateway --json
sdl gateway --set auto
sdl gateway --set <gateway-name>
sdl route --json
sdl channel_change --type relay
sdl channel_change --json
sdl auth --userId <user-id> [--group default.ms.net] <ticket>
sdl rename <new-name>
sdl suspend
sdl resume
```

Command summary:

- `sdl status` shows local service, authentication, network, route, and gateway state.
- For local diagnostics, use `sdl list`, `sdl route`, `sdl gateway` and service logs. A dormant Control connection is normal in on-demand mode. Live DebugWatch streaming has been retired; an administrator can request a one-time `collectDebug` snapshot while the client is connected to Control.
- `sdl auth` submits a device auth ticket to the running local service.
- `sdl rename` updates the display name stored by control; restart `sdl-service` to apply it locally.
- `sdl suspend` pauses local traffic handling without exiting the service process.
- `sdl resume` resumes an existing runtime or recreates it from saved config.
- `sdl gateway --set auto` returns gateway selection to automatic mode.
- `sdl route --json` shows the current forwarding path.
- `sdl channel_change --type relay` switches the local runtime to relay mode.
- If a device is waiting for authentication, `sdl status --json` exposes `auth_pending` and `last_error`.

For `sdl exit-node status --json`, `client_requested` indicates that an exit
node was selected. `client_active` indicates that the selection is currently
usable according to SDL's control/peer state and local route checks; it does
not probe end-to-end forwarding. Scripts that used `client_active` to mean
"selected" should use `client_requested` instead. `client_route_status` and
`client_route_error` provide route-check details. On Linux, DNS verification
currently depends on systemd-resolved (`resolvectl`).
On Windows, bypass verification currently looks for an exact route prefix;
when only a broader route exists it reports `unknown`, rather than proving
which interface Windows would actually use.
When SDL detects an underlay network change, it disables the client exit-node
selection and attempts to remove its exit-node routes and restore DNS. Once
cleanup succeeds, traffic follows the system's normal routing; SDL does not automatically
re-enable the exit node. After connectivity returns, run `sdl exit-node use
<target>` to select it again. If cleanup fails, `sdl exit-node status` reports
`cleanup_required`; retry `sdl exit-node clear` and inspect the system routes
and DNS before continuing. This is not a kill switch: traffic may use the
ordinary network after exit-node mode is disabled.

Linux, macOS and Windows poll for IPv4 default-route changes; Linux and macOS
also inspect addresses on the default interface. Brief interruptions between
polls may be missed. Suspend/time-jump detection is best-effort.
An explicit `sdl suspend` followed by `sdl resume` retains the selection when
no underlay-change event is detected; restarting the service clears it.

Current limitations:

- Network changes may take up to the polling interval to detect; an outage
  that begins and ends between polls can be missed. IPv6-only default-route
  changes are not monitored, and platform-specific route parsing can fail.
  On macOS, a failed `route` query is treated as unknown, including when the
  command fails because no default route exists; a temporary outage followed
  by the same default route can therefore be missed.
  A down/up sequence can be detected as two changes; re-enabling the exit
  node before the later event is observed can disable it again.
- Once cleanup succeeds, traffic can leave through the local network. This
  fail-open behavior can reveal the local public IP and is unsuitable when all
  traffic must always go through the exit node.
- On Linux, bypass routes do not have reliable ownership markers. Cleanup uses
  the saved destination prefixes and can affect a same-prefix route subsequently
  installed by another VPN or administrator. Existing cleanup commands also
  suppress some route deletion errors, so `disabled` does not prove that every
  kernel route was removed. Inspect `ip route` and DNS if cleanup is uncertain.
- Active exit-node sessions still use the existing missing-bypass maintenance;
  an explicit suspend/resume may reapply the selected configuration when no
  underlay-change event is detected. Existing stale bypasses with an invalid
  next hop are not safely identified or automatically replaced.
- The status reports that the selection is disabled but does not persist a
  dedicated reason for the automatic reset. Check the service logs for the
  underlay-change message.
- After an underlay event SDL waits at most 15 seconds for exit-node cleanup
  before continuing network recovery. On timeout cleanup can still be running,
  and existing routes can temporarily interfere with reconnection; check the
  service logs and `sdl exit-node status`. Individual configuration commands
  have a 10-second timeout.

## Build

Debug build:

```bash
cargo build -p sdl-cli
```

Release build:

```bash
cargo build -p sdl-cli --release
```

Minimal build without default features:

```bash
cargo build -p sdl-cli --no-default-features
```

Windows local build helper:

```bash
./build-windows-local.sh
```

## Platform Notes

- Linux uses `systemd` when installed through `install.sh`.
- On Linux and macOS, the command socket is hosted in a root-owned directory (`/run/sdl` on Linux or `/private/var/db/sdl-ipc` on macOS). `install.sh --user` gives that user's primary group read-only CLI access (`status`, `list`, and similar commands). Use `sudo sdl` for changes such as `auth`, `switch`, `suspend`, and `exit-node use`. Manually launched services can set `SDL_IPC_QUERY_GID` to grant a group read-only access. Unix service config, profiles, and device keys are private to root; use a trusted, root-owned install directory and upgrade the service and CLI together. For a trusted custom state directory, the service can set `SDL_STATE_ROOT`; the CLI does not need it to locate the socket.
- On Linux, SDL creates its TUN interface exclusively. If `sdl-tun` (or the configured `--nic` name) already exists, SDL fails to create the TUN rather than deleting or reusing that interface. Check which service owns it, or select an unused name.
- macOS uses `launchd` when installed through `install.sh`.
- Windows uses a native SCM service when installed through `install.ps1` (run in an elevated PowerShell). Use `.\install.ps1 -NoStart` to register without starting. Authenticated local users can run read-only commands such as `sdl status`, `sdl list`, and `sdl gateway` from a normal terminal. Management commands such as `sdl auth`, `sdl switch`, `sdl down`, and `sdl exit-node use` require an elevated administrator terminal. The CLI uses a local-only command pipe and no longer reads the service's private `env` files. Upgrade the service and CLI together; a custom install directory must not be writable by ordinary users.
- Installers generate `<install_dir>/env/device-id` and `<install_dir>/env/device.key` only when missing, and never overwrite existing installed identity files. Linux and macOS preserve identity from the install directory's `env`; Windows also migrates legacy `device-id` / `device.key` from the unpacked release directory's `env` when the target files are missing. `sdl-service` uses `<install_dir>/env/device.key` through `SDL_DEVICE_KEY_PATH`, so device identity survives reinstall as long as the installed `env` directory is preserved.
- DNS profile integration is implemented for Linux, macOS, and Windows.
- `sdl-service` prints an error when privileges are insufficient; it does not prompt for sudo automatically.
- Service logs: on Linux `sdl-service` logs to stderr (captured by journald, view with `journalctl -u sdl-service`); on macOS and Windows it writes a rolling file at `<install_dir>/log/sdl-service.log` (10MB × 5 archives, level via `RUST_LOG`, default `info`). An optional `<install_dir>/env/log4rs.yaml` overrides this on every platform.
- On Unix, if you override `SDL_DEVICE_KEY_PATH`, create its private parent directory before starting SDL. The key loader will create the key file, but not the parent directory. The default service `env/` directory is prepared automatically.
