#!/usr/bin/env python3
"""Open or renew a Mysterium VPN seat for the mysteriumvpn provider.

A seat is one signed-in session of the account. One seat serves every
pod of the account, up to the plan's count of devices.

  mysteriumvpn-seat.py login <dir>
      Prints a link, waits until it is approved in a browser (five
      minutes at most), and writes <dir>/access_token and
      <dir>/refresh_token (owner-only). Same steps as the vendor's own
      open-source Linux client.

  mysteriumvpn-seat.py renew <dir>
      Trades <dir>/refresh_token for a new pair and rewrites both files.
      The access token is good for about a month, so renew well before
      that, from ONE place: the refresh token is replaced at each use,
      and using an old one again makes the vendor end the session.
      Access tokens already handed out stay valid until their own expiry.

Store `access_token` as the provider's account field (pods need nothing
else) and keep `refresh_token` with it for the next renewal. Nothing
secret is printed.
"""
import json, os, sys, time, urllib.error, urllib.request, uuid

API = "https://api.mysteriumvpn.com/api/v1"
AUTHORIZE = "https://app.mysteriumvpn.com/oauth/authorize"
CLIENT_ID = "cli"


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers={
        "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "Go-http-client/2.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
        return json.loads(raw) if raw.strip() else {}


def write(directory, name, value):
    # The new file replaces the old one in one step: a renewal that is
    # interrupted never leaves half a token.
    path = os.path.join(directory, name)
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
    os.replace(path + ".new", path)


def save(directory, token):
    if not token.get("access_token") or not token.get("refresh_token"):
        sys.exit("The vendor's answer did not hold both tokens; nothing was written.")
    # The refresh token first: it is the one that cannot be had again.
    write(directory, "refresh_token", token["refresh_token"])
    write(directory, "access_token", token["access_token"])
    days = int(token.get("expires_in") or 0) // 86400
    print(f"Wrote {directory}/access_token (good for about {days} days) and {directory}/refresh_token.")


def login(directory):
    activation = str(uuid.uuid4())
    try:
        call("POST", "/auth/activation", {"id": activation})
    except urllib.error.HTTPError as e:
        sys.exit(f"The vendor refused to start a sign-in (HTTP {e.code}).")
    print("Open this link in a browser, sign in and approve (5 minutes):\n")
    print(f"  {AUTHORIZE}?response_type=activation_none&client_id={CLIENT_ID}&request_id={activation}\n")
    deadline = time.time() + 300
    while time.time() < deadline:
        time.sleep(10)
        try:
            answer = call("GET", f"/auth/activation/{activation}")
        except urllib.error.HTTPError as e:
            sys.exit(f"The vendor answered HTTP {e.code} while waiting.")
        if not answer.get("valid"):
            sys.exit("The link expired or was refused. Run the command again.")
        token = answer.get("token") or {}
        if token.get("access_token") and token.get("refresh_token"):
            save(directory, token)
            return
        print("  waiting for the approval...", flush=True)
    sys.exit("Not approved within five minutes. Run the command again.")


def renew(directory):
    try:
        with open(os.path.join(directory, "refresh_token")) as f:
            refresh = f.read().strip()
    except OSError as e:
        sys.exit(f"Cannot read {directory}/refresh_token: {e.strerror}.")
    try:
        token = call("POST", "/oauth/token", {
            "grant_type": "refresh_token", "client_id": CLIENT_ID, "refresh_token": refresh})
    except urllib.error.HTTPError as e:
        sys.exit(f"The vendor refused the renewal (HTTP {e.code}): the seat must be opened again with `login`.")
    save(directory, token)


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("login", "renew"):
        sys.exit(__doc__.strip())
    directory = sys.argv[2]
    os.makedirs(directory, mode=0o700, exist_ok=True)
    (login if sys.argv[1] == "login" else renew)(directory)


main()
