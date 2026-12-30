# WireGuard Portal v2

[![Build Status](https://github.com/h44z/wg-portal/actions/workflows/docker-publish.yml/badge.svg?event=push)](https://github.com/h44z/wg-portal/actions/workflows/docker-publish.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://opensource.org/licenses/MIT)
![GitHub last commit](https://img.shields.io/github/last-commit/h44z/wg-portal/master)
[![Go Report Card](https://goreportcard.com/badge/github.com/h44z/wg-portal)](https://goreportcard.com/report/github.com/h44z/wg-portal)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/h44z/wg-portal)
![GitHub code size in bytes](https://img.shields.io/github/languages/code-size/h44z/wg-portal)
[![Docker Pulls](https://img.shields.io/docker/pulls/h44z/wg-portal.svg)](https://hub.docker.com/r/wgportal/wg-portal/)

## Introduction
<!-- Text from this line # is included in docs/documentation/overview.md -->
**WireGuard Portal** is a simple, web-based configuration portal for [WireGuard](https://wireguard.com) server management.
The portal uses the WireGuard [wgctrl](https://github.com/WireGuard/wgctrl-go) library to manage existing VPN
interfaces. This allows for the seamless activation or deactivation of new users without disturbing existing VPN
connections.

The configuration portal supports using a database (SQLite, MySQL, MsSQL, or Postgres), OAuth or LDAP
(Active Directory or OpenLDAP) as a user source for authentication and profile data.

## Features

* Self-hosted - the whole application is a single binary
* Responsive multi-language web UI with dark-mode written in Vue.js
* Automatically selects IP from the network pool assigned to the client
* QR-Code for convenient mobile client configuration
* Sends email to the client with QR-code and client config
* Enable / Disable clients seamlessly
* Generation of wg-quick configuration file (`wgX.conf`) if required
* User authentication (database, OAuth, or LDAP), Passkey support
* IPv6 ready
* Docker ready
* Can be used with existing WireGuard setups
* Support for multiple WireGuard interfaces
* Supports multiple WireGuard backends (wgctrl, MikroTik, or pfSense)
* Peer Expiry Feature
* Handles route and DNS settings like wg-quick does
* Exposes Prometheus metrics for monitoring and alerting
* REST API for management and client deployment
* Webhook for custom actions on peer, interface, or user updates

<!-- Text to this line # is included in docs/documentation/overview.md -->
![Screenshot](docs/assets/images/screenshot.png)

## This fork: HA cluster, InnoAccess clients and transports

This fork runs WireGuard Portal as a cluster that keeps users connected when a server or a network path fails, with
its own clients, **InnoAccess** for Windows, Linux and Android; iPhone and Mac are in the making. Details: [high availability](docs/documentation/getting-started/high-availability.md),
[exits and routing](docs/documentation/getting-started/routing-policy.md), design notes in [docs/design](docs/design).

### Architecture

```mermaid
flowchart LR
    admin([Admin]) -- "https: UI, REST API" --> orch
    subgraph orch [Orchestrator]
        ui[Web UI, API] ~~~ capi[Client API] ~~~ probe[Health probes]
    end
    win([InnoAccess<br>Windows, Linux]) & mob([InnoAccess<br>Android, iPhone, Mac]) -- "poll every 30 s" --> capi
    win & mob == "WireGuard, AmneziaWG<br>or WebSocket over TLS" ==> a
    win & mob -. "failover" .-> b
    plain([Plain WireGuard app]) == "WireGuard" ==> a
    a[Node A] == "wgm mesh" === b[Node B]
    a & b == "wgx" ==> exit[Exit host<br>InnoAccess, exit mode] --> net((Internet))
    orch -. "Galera: database copy" .- a & b
```

- **Orchestrator** (the coordinator): web UI, REST API, the client API for InnoAccess, and health probes of every node.
  It never carries user traffic.
- **Nodes** (jumpers): two or three servers at different sites. All of them serve at the same time, with the same
  interface key, port and peers, so one config works on every node. Each one applies its copy of the database
  (MariaDB Galera) to its kernel.
- **Mesh:** one WireGuard link (`wgm<n>`) between every two nodes, so clients on different nodes reach each other.
- **Exits:** hosts running InnoAccess for Linux in exit mode. Each one links to every node (`wgx`), and a client's
  internet traffic leaves through its chosen exit. If no exit answers, the client falls back to a split tunnel.
- **Plain WireGuard clients** stay on the node their config names. **InnoAccess** asks the orchestrator every 30 s and
  picks the node itself. It pings it every 5 s and fails over after 3 missed pings: first to the node's extra IPs,
  then to the next node.

### Transports

| Transport | Port | For networks that | Clients |
|-----------|------|-------------------|---------|
| `plain` WireGuard | the interface's port, UDP | let WireGuard through | all |
| `awg` AmneziaWG | `51801-51809`, UDP | recognise and block WireGuard | InnoAccess, AmneziaWG apps |
| `tls` WebSocket over TLS | 443, TCP, behind a decoy web site | block UDP | InnoAccess |
| `auto` | | | InnoAccess: plain, then awg, then tls, the next one after every node failed while the orchestrator answered. The default everywhere but on Linux |

The admin turns `awg` and `tls` on per interface; plain WireGuard always stays on. Throughput falls from plain to
AmneziaWG to TLS.

## Manual

### Windows users

1. Install the [latest MSI](https://api.minio.innospector.ru/wgp-client/innoaccess/windows/innoaccess-amd64-latest.msi) as an administrator. It updates itself.
2. Download your config in the portal (your peer → download), then in InnoAccess choose *Import tunnel(s) from file*
   and *Activate*.
3. Choose the exit under *Exit*. Leave *Connect over* on *Automatic*: it moves to AmneziaWG or HTTPS by itself when
   the network blocks WireGuard.

The same from an administrator console: `innoaccess-cli status`, `exits`, `exit-set <exit|none|default>`,
`jumper-set <node|any>`, `transport-set <auto|plain|awg|tls>`, `connect`, `disconnect`, and `log -f` when something is wrong.

### Linux users

Install InnoAccess for Linux with the config downloaded from the portal (tunnel "office": a service, started now and at boot), then use it as root:

```sh
curl -fsSL https://api.minio.innospector.ru/wgp-client/innoaccess/linux/install.sh | sudo sh -s -- --config office.conf
innoaccess update                         # install the latest release (status says when there is one)
innoaccess status                         # node, transport, exits, handshake
innoaccess exits                          # the exits; then: innoaccess exit-set <exit|none|default>
innoaccess transport-set auto             # plain by default; awg or tls on blocking networks
innoaccess jumper-set charlie             # stay on one node (servers there talk without a hop); any: undo
innoaccess down / innoaccess up           # stop, and start again (kept over reboots)
journalctl -u innoaccess@office           # the log
```

Stop wg-quick for the same peer first: both would use the same key. In Docker, use the image
`ghcr.io/innopolis-uav-team/innoaccess-linux`.

### Android users

1. Install the [latest APK](https://api.minio.innospector.ru/wgp-client/innoaccess/android/innoaccess-latest.apk) (Android 10 or
   later, 64-bit). The app offers its updates itself.
2. Tap **+** and import the config downloaded from the portal, or scan its QR code. The QR code does not name the portal, so
   the app asks for the portal's address; with an empty address you get a plain WireGuard tunnel.
3. Switch the tunnel on. A tap on its name shows the node, *Exit*, *Connect over*, the excluded applications and *Test speed*.

### iPhone and Mac users

Not ready for users yet: the [pre-releases](https://github.com/Innopolis-UAV-Team/InnoAccess-apple/releases) are unsigned, so they
do not run as they are, and nobody has tried the app on a real device. Until then use a plain WireGuard or AmneziaWG app.

### Admins

- **Set up** the orchestrator, then each node with a join token (*High Availability* → *Create join token*):
  [high availability](docs/documentation/getting-started/high-availability.md#setup).
- **Users** get a peer on the server interface, as usual. The config they download is a managed config: it has
  `# wgp-*` comment lines for InnoAccess and still works in any WireGuard app.
- **Nodes** (*High Availability*): set the endpoint for plain configs, the TLS host and the extra IPs (a second
  interface) with the pen icons. **Drain** a node before you **Remove** it.
- **Transports:** edit the server interface → *Against blocking*: *Generate a new profile* (AmneziaWG) and *WebSocket over
  TLS*, which needs a TLS host per node. Ask users who may not reach the orchestrator to download their config again.
- **Exits and routing** (*Routing*): run InnoAccess for Linux on the exit host with the exit peer's config
  (`deploy/ha/clients/docker-compose.exit.yml` in Docker). Then add the peer as an exit candidate, and set the default
  exit and the bypass and blackhole lists: [routing policy](docs/documentation/getting-started/routing-policy.md).
- **Upgrade** one party at a time: the orchestrator first, then the nodes.
- **Test** changes in the Hyper-V lab first: [test/ha-vagrant](test/ha-vagrant/README.md).

### Repositories

The clients have their own repositories, linked here as symlinks to checkouts next to this one:

| Link | Client | Repository |
|------|--------|------------|
| `clients/innoaccess` | Windows | `Innopolis-UAV-Team/InnoAccess` |
| `clients/innoaccess-linux` | Linux, exits | `Innopolis-UAV-Team/InnoAccess-linux` |
| `clients/innoaccess-android` | Android | `Innopolis-UAV-Team/InnoAccess-android` |
| `clients/innoaccess-apple` | iPhone and Mac | `Innopolis-UAV-Team/InnoAccess-apple` |

All of them build the shared core from `pkg/wgpclient` of this repository. On Windows the links need Developer Mode and `git config core.symlinks true` before checkout; otherwise git writes them
as small text files.

## Documentation

For the complete documentation visit [wgportal.org](https://wgportal.org).

## What is out of scope

* Automatic generation or application of any `iptables` or `nftables` rules.
* Support for operating systems other than linux.
* Automatic import of private keys of an existing WireGuard setup.

## Application stack

* [wgctrl-go](https://github.com/WireGuard/wgctrl-go) and [netlink](https://github.com/vishvananda/netlink) for interface handling
* [Bootstrap](https://getbootstrap.com/), for the HTML templates
* [Vue.js](https://vuejs.org/), for the frontend

## License

* MIT License. [MIT](LICENSE.txt) or <https://opensource.org/licenses/MIT>

## Contributors and Sponsors

Thanks so much for all your contributions! They’re truly appreciated and help keep WireGuard Portal moving ahead.

<a href="https://github.com/h44z/wg-portal/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=h44z/wg-portal" />
</a>

Want to support the project? You can buy me a coffee or join as a contributor - every bit of support helps! 
[Become a sponsor!](https://github.com/sponsors/h44z)


> [!IMPORTANT]
> Since the project was accepted by the Docker-Sponsored Open Source Program, the Docker image location has moved to [wgportal/wg-portal](https://hub.docker.com/r/wgportal/wg-portal).
> Please update the Docker image from **h44z/wg-portal** to **wgportal/wg-portal**.
