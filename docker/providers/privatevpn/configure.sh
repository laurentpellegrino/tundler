#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the location configs are baked into the
# image and the Go provider renders one per connection.
mkdir -p /run/privatevpn
exit 0
