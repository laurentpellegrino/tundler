# tundler-tunnel

Single-container, single-provider VPN runtime that runs in each
per-provider tunnel pod of the VPN-hub architecture. One Go runtime
owns the VPN provider, the HTTP CONNECT proxy, the control API, and
the pod lifecycle.

## Process layout inside the pod

```
systemd (PID 1, from image entrypoint)
└─ tundler-tunnel.service              Restart=always
   └─ tundler-tunnel (single Go binary)
      ├─ goroutine: HTTP control API  (:4242 /livez /readyz /status /rotate)
      ├─ goroutine: CONNECT proxy     (:8485 — outbound HTTP CONNECT data plane)
      ├─ goroutine: watchdog          (tunnel-health poller)
      ├─ goroutine: rotator           (windowed random rotation + /rotate trigger)
      ├─ goroutine: wedge guard       (restart trigger)
      └─ provider-specific subprocesses (piactl monitor / expressvpnctl background)
```

Crawler traffic flow:

```
crawler slot  ──HTTP CONNECT──▶  tundler-tunnel pod  :8485   (Go CONNECT proxy)
   pinned to one pod via            │  bidirectional io.Copy through the VPN
   per-pod headless DNS             ▼
                              internet via tun0
```

Each crawler slot is deterministically pinned to one tunnel pod (via
the per-provider headless Service's per-pod DNS) and resolves directly
to that pod's `:8485`. There is no shared LB or aggregator in front of
the tunnel pods.

## Pod state machine

```
                  Booting
                     │  boot-login jitter
                     ▼
                 LoggingIn
                     │  provider.Login()
                     ▼
                Connecting  ◀───┐
                     │           │  watchdog reconnect
                     ▼           │
                  Ready  ────────┘
                  ▲ │
       /rotate or │ │  Disconnect()
       hourly tick│ ▼
              Draining  (proxy stops accepting new CONNECTs)
                  │
                  ▼
              Rotating  (Connect to new location, retry up to ROTATION_RETRY_MAX)
                  │
            ┌─────┴─────┐
         success      failure
            │           │
            ▼           ▼
          Ready       Failed  ◀── watchdog retries with backoff
                        │
                        └── stuck > WEDGE_GUARD_THRESHOLD ⇒ os.Exit(1)
```

## Probe semantics (k8s)

| probe     | path     | failure → action          | what it catches                                                                  |
|-----------|----------|---------------------------|----------------------------------------------------------------------------------|
| startup   | `/readyz`| container restart         | wedged-at-boot: pod never reaches `state == Ready` within ~10 min                |
| liveness  | `/livez` | container restart         | Go HTTP server actually hung (the act of serving 200 IS the signal)              |
| readiness | `/readyz`| removed from LB pool      | rotation in progress, brief Failed window, anything not `state == Ready`         |

`/livez` returns 200 unconditionally. VPN-state policy lives elsewhere:

- **Startup probe** (kubelet, `failureThreshold × periodSeconds ≈ 10 min`)
  catches *wedged-at-boot*. When the provider daemon (e.g. `expressvpnd`)
  is stuck, the binary can't reach Ready no matter how many times systemd
  respawns it — the daemon is in its own systemd unit and survives binary
  restarts. Only a fresh container rootfs reliably clears it, which is
  what kubelet's container restart does.
- **Wedge guard** (in-process, see below) catches *runtime wedges* — pod
  was Ready, then lost it for too long. Exits the binary so systemd
  respawns it inside the same container; preserves the journal and avoids
  the container-restart counter.

Keeping `/livez` trivial means the only thing that triggers a
*liveness*-driven container restart is the Go HTTP server itself hanging
— a real "process is hung" signal.

## Failure-handling layers

Two in-process layers cover transient and wedged failures. There is
no external supervisor — the pod is self-managed.

### 1. Watchdog (in-process)

Every `TUNNEL_WATCHDOG_INTERVAL_SECONDS` (default 30 s) the watchdog
checks `provider.Connected()` when state is `Ready`. If the tunnel
dropped, it reconnects via `connectTunnel`.

The watchdog goroutine stays alive across failures. A failed
reconnect sets state to `Failed`, sleeps with exponential backoff
(5 s → 10 s → 20 s → 40 s → 60 s cap), and tries again on the next
tick. It also recovers from `Failed`, not just from
`Ready`-with-tunnel-down, so recovery happens within a few backoff
cycles of the daemon becoming responsive again.

Providers whose tunnel is an openvpn child of tundler-tunnel itself
(`ipvanish`, `veepn`, `protonvpn`, `windscribe`, `fastvpn`: the
`provider.Daemonless` marker) have no daemon to wait for. When their
reconnects keep failing, the backoff keeps doubling up to 15 min, so a
pod that cannot connect anywhere spends a few logins an hour on the
account instead of one a minute.

### 2. Wedge guard (in-process)

Every 30 s, if state has been continuously not-`Ready` for longer
than `WEDGE_GUARD_THRESHOLD_SECONDS` (default 900 s = 15 min), the
guard calls `os.Exit(1)`. systemd's `Restart=always` respawns the
binary inside the same container.

Respawning via systemd (rather than via a kubelet container restart)
keeps `/var/log/journal` intact for post-mortem, leaves the
kubelet-visible restart count quiet, and avoids the cost of
image-pull and netns re-setup. A fresh process re-runs `Login()` +
`Connect()`, which clears most daemon-level wedges (piactl /
expressvpnctl IPC stuck, stale session tokens, etc.).

The 15 min threshold accommodates the watchdog's full backoff
sequence, so a flapping recovery doesn't trip it; only a
genuinely-stuck provider does.

For a `Daemonless` provider, `Failed` is not a wedge: it means the
last reconnect returned and the watchdog is backing off. A respawn
would only discard the failing-location memory and the backoff, so the
guard restarts its clock on every `Failed` sample and trips only when
a connect or rotation hangs for the whole threshold.

## Rotation

Two triggers, one path:

- **Random-window timer.** Each interval is a fresh uniform random
  pick from `[MIN_ROTATION_SECONDS, MAX_ROTATION_SECONDS]` (defaults
  7200..14400 — 2 h to 4 h). The initial boot offset is sampled from
  the same window so a fleet that boots together is spread across the
  full window from the first rotation onward — no synchronized
  stampede after one min-window elapses either. Set
  `MIN_ROTATION_SECONDS == MAX_ROTATION_SECONDS` for a fixed cadence,
  or both to `0` to disable scheduled rotation entirely (e.g. for
  debug pods); `POST /rotate` from the crawler still works in that
  mode.
- **`POST /rotate`** from the crawler slot that owns this pod. The
  slot tracks 429s and consecutive failures via its own AIMD token
  bucket; when it decides to rotate, it POSTs straight to this pod's
  `:4242/rotate` via the headless-service DNS — no aggregator hop.

Both the boot connect loop and the rotation loop remember the locations
that failed and pick a different one next time (the boot loop forgets
them once every location failed once, so a provider-wide outage keeps
cycling); with the region preference on, that moves the pod to the next
country the provider offers.

Both go through `rotateIfReady`. State transitions
Ready → Draining (proxy stops accepting new CONNECTs) →
Rotating (Disconnect + Connect with up to `ROTATION_RETRY_MAX`
location retries) → Ready / Failed.

### `/rotate` debounce

`rotateHandler` enforces a `minTimeBetweenRotations` cooldown (30 s,
hard-coded) measured from the previous rotation's completion. The
debounce is server-side, so any number of upstream clients fanning
out get collapsed into a single rotation per window.

A debounced request returns `200 OK` with a message describing the
remaining cooldown, not 429 or 409 — idempotency: the caller's
intent ("please rotate") is already on the way to being satisfied
by the recent rotation.

## HTTP control API (`:4242`)

| method | path      | response                                                                |
|--------|-----------|-------------------------------------------------------------------------|
| GET    | `/livez`  | `200` (always)                                                          |
| GET    | `/readyz` | `200` iff `state == Ready`, else `503`                                  |
| GET    | `/status` | JSON snapshot (state, current_location, current_exit_ip, current_exit_verified, reported_exit_ip, current_exit_ip6, last_rotation) |
| POST   | `/rotate` | `202` accepted, `200` debounced/idempotent, `409` problem-details; optional JSON body: `"reason"` (logged; `"banned"` refuses the exit's prefix) and `"avoid_locations"` (names to skip for this pick) |

## CONNECT proxy (`:8485`)

In-process Go HTTP/1.1 CONNECT proxy. Each accepted CONNECT:

1. parses the `CONNECT host:port HTTP/1.1` line
2. dials `host:port` from inside the pod's net namespace (so the
   dial goes through the VPN tun0)
3. writes `HTTP/1.1 200 Connection established` plus tundler
   response headers (`x-tundler-tunnel-id`, `x-tundler-exit-ip`,
   `x-tundler-node-ip`)
4. bidirectional `io.Copy` until either side closes or
   `maxTunnelDuration` (10 min) elapses

A per-process semaphore caps concurrent tunnels at 2000.
`SetExitIP(string)` is an `atomic.Value` swap so rotations update the
response-header IP without locking.

### Which address is the exit

The exit is the address a website sees. Only the post-connect egress
probe can tell: it asks a public endpoint through the tunnel, over the
path the proxied traffic takes, and its answer is checked against the
pre-VPN address. What the provider's client reports is not that for
every provider (for some it is the server the client connects to), so:

- the probe's answer is the exit, in `/status` (`current_exit_ip` with
  `current_exit_verified: true`), in the `x-tundler-exit-ip` header and
  in the exit memory, whatever the client reported;
- the address the client reported is kept beside it as
  `reported_exit_ip`, and stands in as a provisional exit
  (`current_exit_verified: false`) only while the probe has not answered.

That probe asks an IPv4-only endpoint. A tunnel that also carries IPv6
has a second address a dual-stack website sees, so each new Ready tunnel
is also looked up once through an IPv6-only endpoint (now, then 30 s and
2 min later if it did not answer). The answer is `current_exit_ip6` in
`/status` and is announced to the event sinks as an event of its own,
with that address as `exit_ip`. It is checked against what the pod
reached over IPv6 before any tunnel: the pod's own address is never
recorded (it would mean IPv6 leaves around the tunnel, which is logged),
and when the pod has an IPv6 address but the pre-VPN probe failed the
lookup stays off. A tunnel without IPv6 is left as it is.

When the probe did not answer at connect time (it timed out and the
contract soft-passed), a background lookup keeps probing (15 s, 30 s,
60 s, then every 2 min) until it gets an answer or the tunnel is
replaced. A late answer becomes the verified exit: it fills an unknown
exit or replaces a provisional one, and lands in `/status`, the header
and a `tunnel_up` event. What happens when the probes keep failing for
seven probes (9 min 45 s) depends on the tunnel: one with no exit at
all is marked `Failed` so the watchdog replaces it, and a repeat at the
same location holds it like a failed connect; one with a provisional
exit is left running and simply never announced. A probe that returns
the pre-VPN address is a leak and fails the tunnel in both cases.
Without a pre-VPN address to compare with, an answer cannot be
verified: it still fills an unknown exit, never replaces a reported one.

### Event hook

With `TUNDLER_EVENT_SINKS` set (a JSON array of `{url, token, fields}`),
the pod posts an event to each sink: `tunnel_up` once per tunnel, then
`heartbeat` every `TUNDLER_EVENT_INTERVAL_SECONDS` (300). An event is a
sighting of an exit in use, so it is sent only while the tunnel is
`Ready` and only for a verified exit. A pod that is draining, rotating
or failed still remembers the exit it no longer uses and reports
nothing; an exit only the client reported is never sent.

| field         | value                                                           |
|---------------|-----------------------------------------------------------------|
| `type`        | `tunnel_up` or `heartbeat`                                      |
| `timestamp`   | send time, UTC, RFC 3339                                        |
| `provider_id` | the provider this pod runs                                      |
| `exit_ip`     | the verified exit                                               |
| `reported_ip` | the address the provider's client reported; absent when it reports none |
| `state`       | the tunnel's state, always `Ready`                              |
| `location`    | the provider location the tunnel is on                          |
| `node_ip`     | the node the pod runs on                                        |
| `pod`         | the pod's name                                                  |

A sink's `fields` list selects which of them it receives; without one
it receives them all.

## Environment knobs

| variable                          | default | purpose                                                    |
|-----------------------------------|---------|------------------------------------------------------------|
| `TUNDLER_TUNNEL_PROVIDER`         | —       | which compiled-in provider plugin to run                   |
| `BOOT_LOGIN_JITTER_SECONDS`       | 60      | random 0..N s wait before first `Login()`                  |
| `EXCLUDED_LOCATIONS`              | —       | space-separated locations to filter out                    |
| `TUNDLER_SURVEY_LOCATIONS`       | —       | comma-separated locations to visit without serving from them (typically excluded ones): at each rotation, between the disconnect and the reconnect, the pod connects to one picked at random, looks its exit up from outside, reports it to the event sinks as a `tunnel_up` event with `survey: true`, and disconnects. Bounded to 90 s; a failed visit holds nothing and counts against nothing; paused 6 h when the provider reports the account throttled; off without a pre-tunnel baseline address |
| `TUNNEL_WATCHDOG_INTERVAL_SECONDS`| 30      | watchdog tick period                                       |
| `MIN_ROTATION_SECONDS`            | 7200    | rotation cadence: lower bound of uniform window (2 h)      |
| `MAX_ROTATION_SECONDS`            | 14400   | rotation cadence: upper bound of uniform window (4 h)      |
| `ROTATION_RETRY_MAX`              | 3       | per-rotation location-retry budget                         |
| `ROTATION_ATTEMPT_TIMEOUT_SECONDS`| 20      | per-attempt timeout in `connectWithRetry`                  |
| `WEDGE_GUARD_THRESHOLD_SECONDS`   | 900     | non-Ready window before `os.Exit(1)` + systemd respawn     |
| `TUNDLER_CLUSTER_BYPASS_CIDR`     | —       | route /16 around VPN tunnel for in-cluster traffic         |
| `TUNDLER_CLUSTER_RESOLV_CONF`     | /run/tundler/resolv.conf | saved cluster resolver; event sinks resolve through it; DNS over eth0 towards the bypass CIDR (or these nameservers without one) is kept allowed ahead of any provider firewall (`internal/clusterdns`), re-asserted after every connect |
| `POD_NAME`                        | downward| → `x-tundler-tunnel-id` header; ordinal selects the account|
| `TUNDLER_TUNNEL_NODE_IP`          | —       | → `x-tundler-node-ip` response header                      |
| `TUNDLER_ACCOUNTS_DIR`            | `/etc/tundler/accounts` | account directories (one per account, one file per field) |
| `TUNDLER_ACCOUNTS`                | —       | ordered `<id>:<slots>` CSV; authoritative partition (`0` = sole uncapped account) |
| `TUNDLER_ACCOUNT_<FIELD>`         | —       | local-dev single-account fallback (e.g. `TUNDLER_ACCOUNT_USERNAME`) |
| `TUNDLER_FLEET_SLOT_BASE`         | —       | first fleet-global region-preference slot of this StatefulSet |
| `TUNDLER_FLEET_SLOTS`             | —       | fleet-wide pod total; with SLOT_BASE enables the soft region spread |
| `TUNDLER_FLEET_REPLICAS`          | 1       | this provider's pod count: the stride each rotation advances along the offered list |
| `TUNDLER_COUNTRY_DWELL`           | 4       | rotations spent in one country before the walk advances (`0` = every rotation) |
| `TUNDLER_EXIT_MEMORY`             | 1h      | exit prefixes (/24, IPv6 /48) remembered; a rotation landing in one cools its location and country and retries elsewhere (`0` disables) |
| `TUNDLER_BLOCKED_COOLDOWN`        | 1h      | how long a spent location and country stay skipped (`0` disables) |
| `TUNDLER_FAILING_LOCATION_HOLD`   | 24h     | how long a location that rejects the credentials, or fails to connect again after the pod connected elsewhere, is skipped; doubles per repeat up to 7 days, reset by a success there (`0` disables). A location that failed since the last successful connect is also avoided by the next pick (reconnects and boot retries included) until the pod connects somewhere |

## Accounts & region preference

At boot the binary selects THIS pod's account: `accounts.Select` loads
the account pool (directory → local-dev env → legacy env shim) and maps
the pod ordinal onto the contiguous slots blocks (`main:5,backup:3` →
ordinals 0-4→main, 5-7→backup). Selection failures (Secret not mounted,
ordinal beyond `sum(slots)`) retry forever in-process, recorded as auth
failures on `/status` — a projected Secret updates in place, so fixing
it heals the pod with zero restarts and zero logins. `/status` reports
`account_id` + `account_source` (`dir`|`env`|`legacy`).

When the fleet-slot env is present, location picks prefer a country
from an epoch-shuffled shared ordering: the provider's block start
(`TUNDLER_FLEET_SLOT_BASE / TUNDLER_FLEET_SLOTS` of the ring) fixes
where the provider begins, and pod ordinal *n* takes the *n*-th country
the provider offers from there, so siblings get distinct countries
until the catalog runs out; the walk advances a pod by
`TUNDLER_FLEET_REPLICAS` offered countries (the list is truncated to a
multiple of that stride), so a pod stays on its own positions whatever
its rotation count and never meets a sibling. Any miss falls back to
the uniform-random pick — `preferred_country` is empty on `/status`
when the fallback won.

A rotation does not advance the walk by itself: the pod re-picks in
the same country (avoiding the location it just left when there is
another) for up to `TUNDLER_COUNTRY_DWELL` rotations. The walk moves
on earlier when a rotation lands in an exit prefix (/24, IPv6 /48)
this pod already used within `TUNDLER_EXIT_MEMORY` — upstream quotas
are per prefix, so a second address from the same /24 is throttled
within minutes: that location and country are cooled for
`TUNDLER_BLOCKED_COOLDOWN`, the rotation disconnects and retries in
the next country while it has attempts left (the last attempt keeps
what it got), the preferred walk skips cooled entries by moving
further along the pod's own positions, the random fallback excludes
cooled locations, and a fully cooled catalog ignores the cool-down. `POST /rotate` with `{"reason":"..."}` (or `?reason=`) is
logged only. `{"avoid_locations":["..."]}` in the same body names
locations to skip for that one pick (`advice.go`): the walk and the
fallback treat them like cooled ones, the list is dropped when a tunnel
comes up, and a fully named catalog ignores it.
