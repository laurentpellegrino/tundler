#!/usr/bin/env bash
set -e

# PrivateVPN is an OpenVPN-direct provider: tundler-tunnel runs one
# openvpn child per connection from the vendor's own per-location
# configs.
apt-get update
apt-get install -y --no-install-recommends \
    openvpn \
    ca-certificates \
    curl \
    unzip

echo "PrivateVPN: openvpn installed ($(openvpn --version 2>&1 | head -1))"

# The vendor publishes its configs as one public archive with two files
# per location: UDP/…-TUN-1194.ovpn and TCP/…-TUN-443.ovpn. Only the UDP
# ones are baked, and only those whose server still has an address: the
# archive keeps files of locations the vendor has retired (a quarter of
# them on 2026-12-03), whose hostname no longer resolves. The image is
# rebuilt daily, so a changed location list is picked up within a day; a
# failed or truncated download, or a build host that resolves nothing,
# fails the build rather than publishing an image with no servers.
CONFIGS_URL="${PRIVATEVPN_CONFIGS_URL:-https://privatevpn.com/client/PrivateVPN-TUN.zip}"
CONFIG_DIR=/etc/privatevpn/configs
MIN_CONFIGS=50
TMP_ZIP="$(mktemp)"
TMP_DIR="$(mktemp -d)"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
curl -fsSL --retry 3 --max-time 120 "$CONFIGS_URL" -o "$TMP_ZIP"
unzip -oq "$TMP_ZIP" -d "$TMP_DIR"

resolves() {
    case "$1" in
        *[!0-9.]*) ;;
        *) return 0 ;; # already an address
    esac
    getent ahostsv4 "$1" >/dev/null 2>&1 || { sleep 2; getent ahostsv4 "$1" >/dev/null 2>&1; }
}

total=0
retired=0
while IFS= read -r -d '' f; do
    total=$((total + 1))
    host="$(tr -d '\r' < "$f" | awk '$1 == "remote" { print $2; exit }')"
    if [ -n "$host" ] && resolves "$host"; then
        cp "$f" "$CONFIG_DIR/"
    else
        retired=$((retired + 1))
        echo "PrivateVPN: skipping $(basename "$f"): ${host:-no remote} has no address"
    fi
done < <(find "$TMP_DIR" -name '*-TUN-1194.ovpn' -print0)
rm -rf "$TMP_ZIP" "$TMP_DIR"
n=$(find "$CONFIG_DIR" -maxdepth 1 -name '*-TUN-1194.ovpn' | wc -l)
if [ "$n" -lt "$MIN_CONFIGS" ]; then
    echo "PrivateVPN: only $n usable location configs of $total in $CONFIGS_URL (expected at least $MIN_CONFIGS)" >&2
    exit 1
fi
echo "PrivateVPN: baked $n location configs from $CONFIGS_URL into image ($retired retired ones skipped)."
