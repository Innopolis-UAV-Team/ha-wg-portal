# wgp-client on Windows: tray app and installer

Status: discontinued 2026-12-17, replaced by InnoAccess (high-availability.md, *Managed client (Windows)*). The code is
removed; this file records how it worked.

## Goal
A user downloads one file, `wgp-client-setup.exe`, runs it, adds a config and connects from the tray, without
knowing about services, `ProgramData` or WireGuard for Windows. Several configs (managed and plain) live side by
side; one is active.

## Parts
| File | Subsystem | Runs as | Job |
|---|---|---|---|
| `wgp-client.exe` | console | SYSTEM (service) or the user (CLI) | the service, as today, plus the pipe API; the CLI |
| `wgp-tray.exe` | GUI (no console window) | the logged-in user | tray icon, menu, notifications |
| `wgp-client-setup.exe` | GUI, asks for elevation | administrator | installs, upgrades and removes everything; embeds the other two |

Two runtime binaries because Windows fixes console vs. GUI per exe: a console exe started at login flashes a window.

## The service owns everything
- **Configs** in `%ProgramData%\wgp-client\configs\<name>.conf` (SYSTEM and Administrators only, as today). The
  name is the imported file's name without `.conf`; importing a name again replaces that config (an updated
  download), and the old one stays if the import fails. A config is managed (it has the `# wgp-coordinator`
  lines) or plain; `--coordinator` on import makes a plain one managed, as the CLI does now.
- **Settings** in `%ProgramData%\wgp-client\settings.json`: the active config and whether it should be connected.
  The service starts at boot (automatic, as today) and brings the tunnel up only if `connected` is true, so
  "disconnect" survives a reboot like `wgp-client stop` does, while the service stays reachable for the tray.
- **State cache** per config: `state-<name>.json`, so switching configs keeps each one's last coordinator answer.
- **Switching config:** stop the client loop (removes `wgp0`), start it with the other config. One `wgp0` at a time.
- **Upgrade from today's install** (`install --config <path>`): the service is registered as `run` only;
  `install --config` imports the file and connects it. A service registered the old way (`run --config <path>`)
  imports that file on its first start (no `settings.json` yet) and connects it.

`wgp-client stop`/`start` keep their meaning (the whole service). Everyday use goes through connect/disconnect.

## Pipe API
Named pipe `\\.\pipe\wgp-client`, JSON request and answer per line, one connection per request.

- **Who:** the pipe's security descriptor (`O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)`) allows SYSTEM
  and Administrators everything and **interactive users** (`IU`, people logged in at the machine) read and write,
  without the right to create pipe instances. A standard user logged on over the network (SSH, WinRM) has no
  access; an administrator does, for remote management. go-winio rejects remote pipe clients
  (`PIPE_REJECT_REMOTE_CLIENTS`). So the tray works without admin rights, as intended for a personal computer. Any
  interactive user can then connect, switch exits and import configs; restricting that to some users is not in
  scope.
- **Squatting:** while the service is down any user could create the pipe and collect imported configs. The
  service sets SYSTEM as the pipe's owner, which no other user can, and the CLI and tray refuse a pipe that SYSTEM
  does not own. Clients dial with anonymous impersonation level, so a server cannot act as them.
- **Requests:** `status` (service state, active config, connected, current node, exit, exit list with health and
  address, last error, bytes received and sent, last handshake), `log {offset}` (what the service's log has after
  offset, at most its last 256 KiB; the tray's Show log runs `wgp-client log -f`, which follows it), `list`, `import
  {name, content, coordinator?}`, `remove {name}`, `connect {name?}`, `disconnect`, `exit-set {exit}`, `export
  {name}`. Private keys leave the service only through `export` (the whole config file, for editing), and only to an
  administrator account, elevated or not, who could read the files anyway: the service looks up the pipe client's
  process token for the Administrators group. `list` returns names, kinds (managed or plain) and endpoints only.
- **Library:** `github.com/Microsoft/go-winio` (named pipes with a security descriptor), a new dependency.

The CLI gains `status`, `list`, `import <file> [--coordinator <url>]`, `remove <name>`, `connect [<name>]`,
`disconnect` over the pipe, so they need no admin rights either. `poll`, `exits` and `exit-set` without `--config`
use the pipe (the active config) when the service answers, else the config file as today. `exit-set` over the
pipe makes the running config poll at once.

## Tray app (`wgp-tray.exe`)
`github.com/tailscale/walk` for both the tray icon and the window: pure Go on win32, no CGO. It is Tailscale's
maintained fork of `lxn/walk` (same API; Tailscale's own Windows tray runs on it). The original `lxn/walk` has had
no commit since 2021; WireGuard for Windows uses its own fork through a `replace` directive. A new dependency. walk
needs the common controls 6 manifest (`cmd/wgp-tray/wgp-tray.manifest`), embedded as `rsrc_windows_amd64.syso`
(committed; `go generate ./cmd/wgp-tray` rebuilds it). Build with `-ldflags -H=windowsgui` (no console window).

- **Icon:** disconnected (grey), connecting or failing over (amber), connected (green). Tooltip: config, node, exit.
- **Menu** (right or left click): status lines (config, node, exit and its address, last error), *Status* submenu
  (each node with address and health, the one in use; each exit with tunnel address, the address it leaves from,
  health, default, yours), Connect / Disconnect, *Configs* submenu (checked list, plus *Add config...*, *Edit
  config* and *Remove config*), *Exit* submenu (default, each exit with address and health, none) for managed configs, *Quit
  tray* (the tunnel keeps running). No status window (the user preferred the submenu). No *Open log*: the log sits
  in the service's directory, which only SYSTEM and elevated administrators can read; the menu shows the active
  config's last error instead.
- **Add config:** a file dialog for `.conf`; if the file is plain, a field for the portal URL (optional, empty =
  plain tunnel).
- **Edit config:** `export` into `%LOCALAPPDATA%\wgp-tray\edit\<name>.conf` (the user's profile), opened with the
  default app for `.conf` (Notepad if there is none). Each save is imported again (checked by the service; the
  running config reconnects), with a *Saved* or error balloon. The copies are deleted when the tray quits or starts.
- **Notifications** (balloons): connected, disconnected, node switch, exit switch, no exit (split tunnel).
- **Polling:** the tray asks `status` every 2 s; no push channel. shortcut: 2 s lag on changes, push events when
  that becomes annoying.
- **Service missing or stopped:** the menu says so and offers *Start service* (asks for elevation).

## Installer (`wgp-client-setup.exe`)
Written in Go (`cmd/wgp-client-setup`), embeds `wgp-client.exe` and `wgp-tray.exe` from `payload/` (`go:embed`;
`make build-wgp-client-windows` builds them there first). Not elevated, it starts itself again with the `runas`
verb (a UAC prompt); no manifest, so its tests run unelevated. Message boxes only, no window of its own.

1. **WireGuard for Windows:** if `%ProgramFiles%\WireGuard\wireguard.exe` is missing, download the official
   bootstrapper `https://download.wireguard.com/windows-client/wireguard-installer.exe`, check its Authenticode
   signature (WinVerifyTrust with revocation, and the signer named by the signature is WireGuard LLC) and run it; it
   fetches and verifies the MSI itself.
2. **Files** to `%ProgramFiles%\wgp-client\`: the running service and trays hold their exes, so the old files are
   renamed to `.old` (Windows allows that for a running exe), the new ones written, the `.old` ones deleted once the
   service and the trays are stopped. The setup copies itself there too, for the uninstall entry.
3. **Service:** `wgp-client.exe uninstall`, then `install [--config ...]`, so an old registration (`run --config`,
   exe in `%ProgramData%`) becomes `run` from Program Files; the old exe in `%ProgramData%` is deleted. The configs
   and `settings.json` stay, so the service reconnects as before; a first start without `settings.json` imports
   the old registration's default config.
4. **Tray at login** for all users: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, plus a Start menu
   shortcut (written by PowerShell's `WScript.Shell`) to start it again after *Quit tray*.
5. **Apps & features** entry (`...\Uninstall\wgp-client`) whose uninstall command is
   `wgp-client-setup.exe /uninstall`.
6. **Start the tray** for the user who runs the setup, unelevated through `explorer.exe`. An upgrade stops the
   trays of all sessions (they hold `wgp-tray.exe`); run as SYSTEM (a rollout) nobody gets it back before the next
   login.

Options: `/quiet` (no questions or messages; errors to `%TEMP%\wgp-client-setup.log` and exit code 1),
`/config <file> [/coordinator <url>]` (import and connect, for rollout with a prepared config),
`/uninstall [/keep-configs]`. Running a newer setup upgrades in place; configs and settings stay.

**Uninstall** stops and deletes the service (removing `wgp0`), removes the files (a detached `cmd` deletes the
folder after the setup, which runs from it, has exited), the Run key, the shortcut and the Apps & features entry,
and, unless `/keep-configs`, `%ProgramData%\wgp-client`. WireGuard for Windows stays: other tunnels may use it.

## Releases and updates
User decisions (2026-12-15): only tags are released; the tray notifies and installs on a click.

- **CI** (`.github/workflows/wgp-client-release.yml`): a tag `vX.Y.Z` builds the setup on the self-hosted Linux
  runner (Go cross-compiles, no Windows runner), signs it and uploads `wgp-client-setup.exe` and `version.json` with
  `Innopolis-UAV-Team/upload_artifacts` to MinIO over https: `<bucket>/<tag>/windows/` and
  `<bucket>/latest/windows/`. The bucket allows anonymous download; the latest URL is the download link for users.
- **Signature:** `version.json` = version, file name, ed25519 signature over the setup (`cmd/wgp-client-sign`, the
  private key in the secret `WGP_CLIENT_SIGNING_KEY`). The public key and the download URL are built into the tray
  (`-ldflags -X`), so a changed setup or `version.json` in the bucket is refused. A lost key: a new key pair, and
  every user installs the next release by hand once.
- **Tray:** checks `version.json` a minute after the start, then daily. A newer version (semver; a local build is
  older than any release) shows a balloon once and an *Update to vX* menu item. The item downloads the setup into
  the user's temp folder, checks the signature and runs it with an administrator prompt; the setup confirms,
  upgrades and restarts the tray. Builds without the URL and key (local builds) do not check. No downgrade: an
  older tag pushed later becomes `latest` but is not offered.

## Risks and open points
- **Unsigned binaries:** SmartScreen warns "unknown publisher" on the setup. A code signing certificate removes
  that; until then users click *More info, Run anyway*.
- **WireGuard's own UI:** WireGuard for Windows starts its tray for administrators at login, so admins see two
  icons. Alternative for later: drive the WireGuard driver directly (`wireguard-nt` with `winipcfg` for addresses,
  routes and DNS), which drops the dependency and the second icon but moves tunnel setup into our code.
- **Interactive users control the VPN.** Fine on a personal machine; a shared machine needs an admin-only mode.

## Phases
Each phase passes the lab (`test/ha-vagrant`, client-win) before its commit.

1. **Service and pipe API:** configs directory, settings, config switching, the pipe with its security descriptor,
   the new CLI commands; migration of an `install --config` service. Lab: a standard (non-admin) user on client-win
   imports, connects, disconnects, switches exits over the pipe; a network logon is refused; a reboot keeps a
   disconnected state.
2. **Tray app:** icon, menu, add config, notifications. Lab: it starts in the user's session and
   follows a connect, a node failover and an exit switch (checked through the pipe and a screenshot); the user
   tries it by hand.
3. **Installer:** fresh install on a client-win without WireGuard, upgrade over phase 1 and 2 builds and over
   today's `install --config` setup, `/quiet /config`, uninstall with and without `/keep-configs`.
