#!/usr/bin/env bash
set -e

# Mysterium VPN is a WireGuard provider: tundler-tunnel asks the vendor's
# API for a tunnel configuration at each connect and brings it up with
# wg-quick. Nothing is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    wireguard-tools \
    ca-certificates

echo "Mysterium VPN: wireguard-tools installed ($(wg --version 2>&1 | head -1))"
