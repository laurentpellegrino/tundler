#!/usr/bin/env bash
set -e

# AdGuard VPN is a proxy-chain provider: tundler-tunnel drives the
# vendor's official command-line client (AdguardTeam/AdGuardVPNCLI) in
# SOCKS mode, inside a network namespace of its own, and chains the
# in-process proxy through the client's port (see the package comment of
# internal/provider/adguard).
#
# The version is PINNED, checksum included: the provider reads the
# client's plain-text answers and hands it a session file written by the
# same version (scripts/adguard-seat-login.sh uses this image). Move the
# pin together with a fresh check of both.
ADGUARDVPN_VERSION="${ADGUARDVPN_VERSION:-1.8.3}"
ADGUARDVPN_SHA256="${ADGUARDVPN_SHA256:-00722863c705ba6e0dff0533bcab693561423987f3db6dcd78d16b76fff70a3c}"

apt-get update
apt-get install -y --no-install-recommends ca-certificates curl

case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    *) echo "AdGuard VPN: the pinned checksum covers x86_64 only, not $(uname -m)" >&2; exit 1 ;;
esac

asset="adguardvpn-cli-${ADGUARDVPN_VERSION}-linux-${arch}.tar.gz"
url="https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/v${ADGUARDVPN_VERSION}/${asset}"
curl -fsSL --retry 3 --max-time 180 "$url" -o "/tmp/${asset}"
echo "${ADGUARDVPN_SHA256}  /tmp/${asset}" | sha256sum -c -

mkdir -p /opt/adguardvpn_cli
tar -xzf "/tmp/${asset}" -C /opt/adguardvpn_cli --strip-components=1
rm -f "/tmp/${asset}"
ln -sf /opt/adguardvpn_cli/adguardvpn-cli /usr/local/bin/adguardvpn-cli

echo "AdGuard VPN: $(HOME=/root adguardvpn-cli --version 2>&1 | tail -1)"
# That call created the client's data directory, with a settings file
# tied to the build machine: the image must start without one.
rm -rf /root/.local/share/adguardvpn-cli
