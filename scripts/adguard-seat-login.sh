#!/usr/bin/env bash
# Opens one AdGuard VPN session (a "seat") for the adguard provider.
#
# The vendor's client encrypts its session file with the hardware
# address of the default network interface, so the seat is opened in a
# local container whose address is fixed per seat number; the provider
# later presents the same address to the client inside the pod.
#
# Usage: adguard-seat-login.sh <seat number, 0-99>
#
# The client prints a link and waits only about ONE MINUTE for the
# approval, whatever lifetime it announces for the link: open it and
# approve right away. Run it again if the approval came too late.
#
# Result, under ~/.local/state/tundler-adguard/seat-<n>/ :
#   session      base64 of the client's settings file  -> account field `session`
#   mac_address  the seat's address                    -> account field `mac_address`
set -euo pipefail

seat="${1:?usage: adguard-seat-login.sh <seat number>}"
[[ "$seat" =~ ^[0-9]{1,2}$ ]] || { echo "the seat must be a number from 0 to 99" >&2; exit 1; }
image="${ADGUARD_IMAGE:-ghcr.io/laurentpellegrino/tundler-adguard:latest}"
mac="$(printf '02:ad:9a:00:00:%02x' "$seat")"
dir="$HOME/.local/state/tundler-adguard/seat-$seat"

mkdir -p "$dir/data"
chmod 700 "$dir" 2>/dev/null || {
    echo "$dir is not yours (a container created it as root): remove it and run again" >&2
    exit 1
}

client() {
    docker run --rm "${tty[@]}" --init --hostname "seat-$seat" --mac-address "$mac" \
        --security-opt label=disable \
        -v "$dir/data:/root/.local/share/adguardvpn-cli" \
        --entrypoint adguardvpn-cli "$image" "$@"
}

# The client's answer is read into a variable first: with pipefail, a
# `| grep -q` that stops reading early would make the test fail and the
# seat look signed in when it is not.
signed_in() {
    local out
    tty=()
    out="$(client status 2>&1 || true)"
    [[ "$out" == *"VPN is disconnected"* || "$out" == *"Connected to"* ]]
}

if ! signed_in; then
    echo "Seat $seat (address $mac): open the link below and approve it within one minute."
    # A real terminal is required: without one the client spins on its
    # console and gives up.
    tty=(-it)
    client login || true
fi
if ! signed_in; then
    echo "Seat $seat: NOT signed in (the approval came too late or was refused). Run the script again."
    exit 1
fi

umask 077
base64 -w0 "$dir/data/adguardvpn-cli.conf" > "$dir/session"
echo "$mac" > "$dir/mac_address"
echo "Seat $seat: signed in."
echo "  session:     $dir/session"
echo "  mac_address: $dir/mac_address ($mac)"
tty=()
plan="$(client license 2>&1 || true)"
printf '%s\n' "$plan" | sed 's/\x1b\[[0-9;]*m//g' | grep -i -E "version|devices|left" | sed 's/^/  /' || true
