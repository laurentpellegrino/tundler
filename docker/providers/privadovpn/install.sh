#!/usr/bin/env bash
set -e

# PrivadoVPN is an OpenVPN-direct provider: tundler-tunnel runs one
# openvpn child per connection from the vendor's own per-server configs.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates \
    curl \
    unzip

echo "PrivadoVPN: openvpn installed ($(openvpn --version 2>&1 | head -1))"

# The vendor publishes its configs as one public archive: two files per
# server, <city>-<nnn>.default.ovpn (UDP) and .tcp-scramble.ovpn (needs
# a patched OpenVPN, not used). Only the default ones are baked. The
# image is rebuilt daily, so a changed server list is picked up within a
# day; a failed or truncated download fails the build rather than
# publishing an image with no servers.
CONFIGS_URL="${PRIVADOVPN_CONFIGS_URL:-https://privadovpn.com/apps/ovpn_configs.zip}"
CONFIG_DIR=/etc/privadovpn/configs
MIN_CONFIGS=50
TMP_ZIP="$(mktemp)"
TMP_DIR="$(mktemp -d)"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
curl -fsSL --retry 3 --max-time 120 "$CONFIGS_URL" -o "$TMP_ZIP"
unzip -oq "$TMP_ZIP" -d "$TMP_DIR"
find "$TMP_DIR" -name '*.default.ovpn' -exec cp {} "$CONFIG_DIR/" \;
rm -rf "$TMP_ZIP" "$TMP_DIR"
n=$(find "$CONFIG_DIR" -maxdepth 1 -name '*.default.ovpn' | wc -l)
if [ "$n" -lt "$MIN_CONFIGS" ]; then
    echo "PrivadoVPN: only $n server configs in $CONFIGS_URL (expected at least $MIN_CONFIGS)" >&2
    exit 1
fi
echo "PrivadoVPN: baked $n server configs from $CONFIGS_URL into image."
