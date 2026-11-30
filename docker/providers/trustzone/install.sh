#!/usr/bin/env bash
set -e

# Trust.Zone is an OpenVPN-direct provider: tundler-tunnel runs one
# openvpn child per connection. The location list and the config
# template are compiled into the binary (internal/provider/trustzone),
# and the servers are verified against the system certificate store, so
# nothing is downloaded here.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates

test -s /etc/ssl/certs/ca-certificates.crt
echo "Trust.Zone: openvpn installed ($(openvpn --version 2>&1 | head -1))"
