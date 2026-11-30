#!/usr/bin/env bash
set -e

# Nothing to configure at boot: the Go provider renders one config per
# connection.
mkdir -p /run/trustzone
exit 0
