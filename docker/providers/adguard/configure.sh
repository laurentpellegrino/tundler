#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the Go provider builds the client's
# network namespace, restores the seat's session and applies the client's
# settings (SOCKS mode, no routes, no DNS change, no telemetry) itself.
echo "AdGuard VPN: nothing to configure"
