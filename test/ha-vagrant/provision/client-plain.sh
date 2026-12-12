#!/bin/bash
# Plain WireGuard client (wg-quick, no wgp-client, no re-resolve): run.ps1 hands it its config, pinned to one jumper.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
command -v wg >/dev/null || { apt-get update -q; apt-get install -y -q wireguard-tools curl iputils-ping; }
# lab.test via the lab DNS (per-jumper names); not persistent across reboots, run.ps1 sets it again
iface=$(ip -o -4 addr show | awk '/192\.168\.77\.102\//{print $2}')
resolvectl dns "$iface" 192.168.77.53
resolvectl domain "$iface" '~lab.test'
