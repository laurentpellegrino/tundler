#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the Go provider applies the client's
# settings (SOCKS mode, no routes, no DNS change, no telemetry) at every
# login, and the session lives in the client's own data directory.
echo "AdGuard VPN: nothing to configure"
