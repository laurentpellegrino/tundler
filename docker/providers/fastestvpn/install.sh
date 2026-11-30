#!/usr/bin/env bash
set -e

# FastestVPN is an OpenVPN-direct provider: tundler-tunnel runs one
# openvpn child per connection. The server list, the CA, the tls-auth
# key and the config template are compiled into the binary
# (internal/provider/fastestvpn), so nothing is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates

echo "FastestVPN: openvpn installed ($(openvpn --version 2>&1 | head -1))"
