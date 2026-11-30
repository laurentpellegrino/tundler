#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the server configs are baked into the
# image and the Go provider renders one per connection.
mkdir -p /run/privadovpn
exit 0
