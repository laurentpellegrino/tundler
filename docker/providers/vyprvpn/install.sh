#!/usr/bin/env bash
set -e

# VyprVPN is an OpenVPN-direct provider: tundler-tunnel runs one openvpn
# child per connection. The server list, the CA and the config template
# are compiled into the binary (internal/provider/vyprvpn), so nothing
# is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates

echo "VyprVPN: openvpn installed ($(openvpn --version 2>&1 | head -1))"
