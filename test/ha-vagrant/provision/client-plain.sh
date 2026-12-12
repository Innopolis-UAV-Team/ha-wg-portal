#!/bin/bash
# Plain WireGuard client (wg-quick, no wgp-client, no re-resolve): run.ps1 hands it its config, pinned to one jumper.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
command -v wg >/dev/null || { apt-get update -q; apt-get install -y -q wireguard-tools curl iputils-ping; }
