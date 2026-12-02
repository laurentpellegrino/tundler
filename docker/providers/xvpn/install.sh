#!/usr/bin/env bash
set -euo pipefail

# X-VPN runs through its official Linux command-line client: one static
# binary that is both the daemon (`xvpn serve`) and the command that
# talks to it. tundler-tunnel drives the command (internal/provider/xvpn).
#
# The vendor publishes the binary under a moving "latest" path only, so
# the build is PINNED by checksum: a new vendor release fails the build
# here until the provider has been checked against it (the provider reads
# the client's plain-text answers).
XVPN_SHA256="${XVPN_SHA256:-168ef0088f8c49c01008009a9e2d6358ea1967d72fc7f1746972c5f517643746}"
XVPN_URL="${XVPN_URL:-https://z3d9.com/4dzfjmwrjw/latest/xvpn_linux_amd64}"

case "$(uname -m)" in
    x86_64) ;;
    *) echo "X-VPN: the pinned checksum covers x86_64 only, not $(uname -m)" >&2; exit 1 ;;
esac

apt-get update
apt-get install -y --no-install-recommends ca-certificates curl iproute2 iptables

tmp=$(mktemp -d)
curl -fsSL --retry 3 --max-time 180 "$XVPN_URL" -o "$tmp/xvpn"
echo "${XVPN_SHA256}  $tmp/xvpn" | sha256sum -c -
install -m 0755 "$tmp/xvpn" /usr/local/bin/xvpn
rm -rf "$tmp"

# The client's own `xvpn install` writes a unit and starts it with
# systemctl, which an image build cannot do: the unit is ours, with the
# same command and working directory.
mkdir -p /var/lib/xvpn
install -m 0644 /opt/providers/xvpn/xvpn.service /etc/systemd/system/xvpn.service
echo "X-VPN: client installed ($(stat -c %s /usr/local/bin/xvpn) bytes)"
