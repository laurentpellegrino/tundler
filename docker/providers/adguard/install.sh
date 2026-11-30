#!/usr/bin/env bash
set -e

# AdGuard VPN is a proxy-chain provider: tundler-tunnel drives the
# vendor's official command-line client (AdguardTeam/AdGuardVPNCLI) in
# SOCKS mode and chains the in-process proxy through its local port.
#
# The version is PINNED, checksum included. The provider logs in with the
# account's email and password, which the client marks as deprecated in
# favour of a browser link ("will be removed in the next release"); 1.8.3
# still accepts it. Do not move the pin before checking that
# `adguardvpn-cli login --username … --password …` still works, or before
# the provider has another way to obtain a session.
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
