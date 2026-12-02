#!/usr/bin/env bash
set -e

# Nothing to configure at boot: this runs before systemd starts the
# client's daemon, and the Go provider signs in and picks the protocol
# and the location itself once the daemon answers.
echo "X-VPN: nothing to configure"
