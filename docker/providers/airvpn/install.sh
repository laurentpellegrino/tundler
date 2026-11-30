#!/usr/bin/env bash
set -e

# AirVPN is a WireGuard provider: tundler-tunnel fetches the account's
# device key and the server list from the vendor at login and brings the
# tunnel up with wg-quick. Nothing is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    wireguard-tools \
    ca-certificates

echo "AirVPN: wireguard-tools installed ($(wg --version 2>&1 | head -1))"
