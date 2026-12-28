# HA lab on Hyper-V VMs

This lab complements `test/ha-lab` (Docker, fast). It runs everything on real VMs: the real `deploy/ha` compose
files, real kernel NAT behind Docker's `FORWARD DROP` policy like a production node, InnoAccess for Linux (exits and a
managed client) and InnoAccess for Windows, all built from the checkouts next to this repository against this core.

| VM | IP | Role |
|----|----|------|
| infra | 192.168.77.50, .53, .57-.61 | fake ipify (:8080), CoreDNS for `lab.test` and `policy.test`, the echo `198.18.0.50` off the lab LAN |
| orchestrator | 192.168.77.10 | `docker-compose.ha-orchestrator.yml`; UI at http://192.168.77.10:8888 |
| node-a / node-b | 192.168.77.11 / .12 | `docker-compose.ha-node.yml`, joined with a join token |
| exit-a / exit-b | 192.168.77.20 / .21 | exit hosts: `innoaccess install --name exit` (`innoaccess@exit`), masquerade out of the lab NIC |
| client-linux | 192.168.77.100 | plain wg-quick to `vpn.lab.test` (node-a) |
| client-linux2 | 192.168.77.102 | plain wg-quick pinned to node-b, for client-to-client traffic over the mesh |
| client-linux3 | 192.168.77.103 | InnoAccess for Linux, tunnel `l3` (full tunnel): the managed client scenarios |
| client-win | 192.168.77.101 | WireGuard for Windows (tunnel `lab`), and InnoAccess for the Windows scenarios |

The provisioning still installs the re-resolve timers of the old DNS failover on client-linux and the exits; they do
nothing now.

Each VM has two NICs:

- the Hyper-V "Default Switch", which provides DHCP, internet and `vagrant ssh`;
- the internal `wg-ha-lab` switch, which carries the static lab IPs. The host is 192.168.77.1.

There are no synced folders: `run.ps1` uploads a bundle, and later VMs fetch the join token and their client
configs from the orchestrator at `:8099`.

## Requirements

- Windows host with Hyper-V enabled. It already is if you use WSL2. VirtualBox is not used.
- Vagrant 2.4
- Docker in WSL, used to build the image
- Go
- Disk space: about 25 GB with the Windows VM. The Linux VMs are differencing disks of the box.

## Usage

Once, from an elevated PowerShell, run the setup below. It adds you to "Hyper-V Administrators" and creates the
switch. Then sign out and back in.

```powershell
.\test\ha-vagrant\setup-hyperv.ps1
```

Then, as your normal user:

```powershell
.\test\ha-vagrant\run.ps1               # build, vagrant up, run the failover scenario
.\test\ha-vagrant\run.ps1 -NoWindows    # without the Windows VM
.\test\ha-vagrant\run.ps1 -SkipHa       # bootstrap and the routing scenario only
.\test\ha-vagrant\run.ps1 -Rebuild      # after code changes: rebuild and redeploy into the running VMs
.\test\ha-vagrant\run.ps1 -Destroy      # remove the VMs (setup-hyperv.ps1 -Remove deletes the switch)
.\test\ha-vagrant\run.ps1 -InnoAccess <dir> -Linux <dir>   # other client checkouts (default: next to this repository)
.\test\ha-vagrant\innoaccess-linux.ps1   # InnoAccess for Linux on its own: host, containers, exit container, arm64
.\test\ha-vagrant\direct.ps1             # direct sites, networks and programs on client-linux3 and client-win, after run.ps1
```

`run.ps1` builds the clients against this core through a Go workspace (`.cache\go.work`), so client changes and core
changes are tested together before either is pushed. The Windows MSI is not built by it: run InnoAccess's
`build.bat` and `installer\build.bat` first, with `GOWORK` pointing at a workspace of both checkouts.

For manual `vagrant` commands, set the same environment variables that `run.ps1` sets:

- `VAGRANT_CWD` to this folder;
- `VAGRANT_DEFAULT_PROVIDER=hyperv`;
- `VAGRANT_EXPERIMENTAL=typed_triggers`.

The trigger that attaches the lab NIC needs the last one.

`-Rebuild` on running VMs redeploys the new image, the compose files and the fakes in about 2 minutes (orchestrator first, then one node at a time). Changes to `provision/*.sh`, the `.env` files or the Vagrantfile need a fresh lab: `-Destroy`, then `-Rebuild`. The lab nodes reconcile every 5s (`node.override.yml`).

The admin login is `admin@wgportal.local` / `lab-admin-password-123`.

## Scenarios

`run.ps1` runs them in this order and stops at the first failure; each prints `== <NAME>` and `ok:` lines.

- **Cluster:** client API (signed poll, wrong key rejected), MariaDB restarts and a power loss at every site, all
  nodes serving, the mesh between clients on different nodes and roaming, the connections view, a blacklisted node,
  draining.
- **Exits and routing:** exits run InnoAccess; default exit, bypass and blackhole lists, a client's own exit, exit
  failover, plain clients failing closed with both exits down, a node switch with an exit.
- **Managed Linux client** (client-linux3): node failover, draining, coordinator down, split tunnel without exits,
  auto-heal, AmneziaWG, TLS, `auto` (plain blocked → awg, all UDP blocked → tls, a restart resumes tls), extra IPs
  (the node's first address blocked → its second one, not the other node), coordinator redial, the exit ladder.
- **Windows:** InnoAccess replaces the plain tunnel; failover in place, split tunnel, `auto` as the default, awg, tls;
  then back to the plain tunnel and InnoAccess uninstalled.
- **Detected default route:** a peer with `0.0.0.0/0` from before exits.

The routing endpoints are in the UI API (v0), which takes no API token. `run.ps1` and `orchestrator.sh` log in with
the admin password and send the session's CSRF token in `X-CSRF-TOKEN`.
