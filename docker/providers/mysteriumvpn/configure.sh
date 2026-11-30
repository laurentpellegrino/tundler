#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the Go provider writes one wg-quick
# config per connection.
mkdir -p /run/mysteriumvpn
chmod 700 /run/mysteriumvpn
exit 0
