#!/bin/bash
# Bare client VM: WireGuard tools only. run.ps1 makes it a plain wg-quick client (client-linux2) or a managed
# InnoAccess client (client-linux3). usage: client-plain.sh <lab ip>
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
command -v wg >/dev/null || { apt-get update -q; apt-get install -y -q wireguard-tools curl iputils-ping; }
# lab.test via the lab DNS (per-jumper names); not persistent across reboots, run.ps1 sets it again
iface=$(ip -o -4 addr show | awk -v ip="$1/" 'index($4, ip) == 1 {print $2}')
resolvectl dns "$iface" 192.168.77.53
resolvectl domain "$iface" '~lab.test'
