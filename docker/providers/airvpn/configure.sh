#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the Go provider writes one wg-quick
# config per connection.
mkdir -p /run/airvpn
chmod 700 /run/airvpn
exit 0
