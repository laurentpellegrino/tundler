#!/usr/bin/env bash
set -e

# TorGuard is an OpenVPN-direct provider: tundler-tunnel runs one
# openvpn child per connection. The server list, the CA, the tls-auth
# key and the config template are compiled into the binary
# (internal/provider/torguard), so nothing is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates

echo "TorGuard: openvpn installed ($(openvpn --version 2>&1 | head -1))"
