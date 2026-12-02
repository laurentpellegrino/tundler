#!/usr/bin/env bash
# Opens one X-VPN session (a "seat") for the xvpn provider.
#
# An account that has a name and no email signs in only with the login
# token of the account's settings page, which lasts about a quarter of an
# hour: a pod cannot sign in by itself. The seat is opened here, in a
# local container, and the client's session files are stored as the
# account field `session`; the provider puts them back when a pod starts.
# The vendor counts each seat as one of the account's devices.
#
# Usage: XVPN_TOKEN=<login token> xvpn-seat-login.sh <seat number, 0-99>
#
# One token opens several seats while it lasts. Run again without a token
# on a seat that is already signed in, the script only stores it again.
# Never run it on a seat a pod is using: one session, one client.
#
# Result, under ~/.local/state/tundler-xvpn/seat-<n>/ :
#   session   base64 of an archive of the client's session files -> account field `session`
set -euo pipefail

seat="${1:?usage: XVPN_TOKEN=<login token> xvpn-seat-login.sh <seat number>}"
[[ "$seat" =~ ^[0-9]{1,2}$ ]] || { echo "the seat must be a number from 0 to 99" >&2; exit 1; }
image="${XVPN_IMAGE:-ghcr.io/laurentpellegrino/tundler-xvpn:latest}"
dir="$HOME/.local/state/tundler-xvpn/seat-$seat"
name="tundler-xvpn-seat-$seat"

mkdir -p "$dir/var"
chmod 700 "$dir" 2>/dev/null || {
    echo "$dir is not yours (a container created it as root): remove it and run again" >&2
    exit 1
}

# The client's daemon alone, with the directory it keeps its session in
# on this machine.
docker run --rm -d --name "$name" --hostname "seat-$seat" \
    --security-opt label=disable \
    -v "$dir/var:/usr/local/var" -w /var/lib/xvpn \
    --entrypoint xvpn "$image" serve >/dev/null
trap 'docker stop -t 5 "$name" >/dev/null 2>&1 || true' EXIT

client() { docker exec "$@" "$name" xvpn "${args[@]}"; }

# The client's answer is read into a variable first: with pipefail, a
# `| grep -q` that stops reading early would make the test lie.
account() {
    local out
    args=(account)
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        out="$(client 2>&1 || true)"
        [[ "$out" == *"Account:"* || "$out" == *"lease login"* ]] && break
        sleep 1
    done
    printf '%s' "$out"
}

state="$(account)"
if [[ "$state" != *"Account:"* ]]; then
    : "${XVPN_TOKEN:?the seat is not signed in: pass the login token of the settings page in XVPN_TOKEN}"
    args=(login --token "$XVPN_TOKEN")
    client >/dev/null 2>&1 || true
    state="$(account)"
fi
if [[ "$state" != *"Account:"* ]]; then
    echo "Seat $seat: NOT signed in (the token is used up, expired or refused). Take a new one and run the script again."
    exit 1
fi
if [[ "$state" == *"Free account"* ]]; then
    echo "Seat $seat: signed in, but to a FREE account: the client will refuse every connection."
fi

docker stop -t 5 "$name" >/dev/null 2>&1 || true
trap - EXIT

# The session without what the client fetches again: its few large files
# are lists and caches (checked on 2.0.0: without them the client is
# still signed in), and five seats must fit in one 1 MiB secret.
(cd "$dir/var" && find . \( -type d -o -type f -size -16384c \) -print0 |
    tar --null --no-recursion -T - -czf -) | base64 -w0 > "$dir/session"
chmod 600 "$dir/session"
echo "Seat $seat: signed in. Session stored in $dir/session ($(wc -c < "$dir/session") bytes): the account field \`session\`."
