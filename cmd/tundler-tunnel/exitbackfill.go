package main

// Late exit-IP lookup.
//
// A tunnel's exit is the address a website sees, which only the egress
// probe can tell: it asks a public endpoint through the tunnel, over the
// same path as the traffic the proxy carries. What the provider's client
// reports is not that for every provider (for some it is the server the
// client connects to), so it only stands in while the probe has not
// answered: it serves the proxy's exit header and the exit memory, and
// it is never announced to the event sinks.
//
// The probe runs right after the connect. When it times out the contract
// soft-passes, and the tunnel used to keep whatever the client said, or
// nothing at all for the providers whose client says nothing, until its
// next rotation 6-8 h later: clients could not tell exits apart, and the
// event sinks never learnt that exit. Soft-passes are routine on a few
// providers (one pod logged 28 in 48 h).
//
// So when a tunnel comes up without a verified exit, a goroutine keeps
// probing in the background (15 s, 30 s, 60 s, then every 2 min) until
// it gets an answer, the tunnel is replaced, or the process stops.
//
// What happens when the probes keep failing depends on what the tunnel
// already has:
//
//   - No exit at all: such a tunnel usually carries no traffic. The
//     proxy watchdog cannot see that when the clients use another
//     listener, and one such tunnel sat Ready for 38 min until its
//     client gave up on it. So once the probes have failed for
//     backfillGiveUpAfter, the tunnel is marked Failed and the watchdog
//     replaces it.
//   - An exit its provider's client reported: the tunnel is left as it
//     is, with that provisional exit, and simply never announced.
//
// A probe that returns the pre-VPN baseline is a leak, not an exit, and
// fails the tunnel in both cases. Without a baseline to compare with, an
// answer cannot be verified: it still fills an unknown exit, as before,
// but it never replaces a reported one and is never announced.
//
// A connect without an exit is not a success at its location until the
// lookup finds one: counting it as one cleared the location's earlier
// failure, so a location whose tunnels never carried traffic was never
// held (one pod went back to the same dead location three times in 8 h).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

var exitBackfillDelays = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute}

// backfillGiveUpAfter is how long the probes may fail, counted in
// scheduled delays, before the tunnel is taken for dead: seven probes,
// the last one 9 min 45 s after the tunnel came up. Late answers do
// happen (one came at the sixth probe, 8 min 26 s in), so this stays
// above them.
const backfillGiveUpAfter = 9 * time.Minute

// probeExitForBackfill is the egress probe; tests replace it.
var probeExitForBackfill = probeContractEgressIP

// startExitIPBackfill looks the current tunnel's exit IP up in the
// background. Call it right after recording a tunnel whose exit is not
// verified.
func startExitIPBackfill(ctx context.Context, state *StateTracker, providerName, baseline string) {
	gen := state.TunnelUpCount()
	go backfillExitIP(ctx, state, gen, providerName, baseline, sleepCtx)
}

// sleepCtx waits d and reports false when ctx ended first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func backfillExitIP(ctx context.Context, state *StateTracker, gen uint64, providerName, baseline string, wait func(context.Context, time.Duration) bool) {
	start := time.Now()
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		d := exitBackfillDelays[min(attempt, len(exitBackfillDelays)-1)]
		if !wait(ctx, d) {
			return
		}
		waited += d
		if state.TunnelUpCount() != gen || state.ExitVerified() {
			return // replaced, or the exit became verified another way
		}
		provisional := state.SnapshotCurrentExitIP()
		ip, err := probeExitForBackfill(ctx)
		if err != nil || ip == "" {
			if waited >= backfillGiveUpAfter {
				if err == nil {
					err = errors.New("empty answer")
				}
				if provisional != "" {
					log.Printf("tundler-tunnel: provider=%s exit ip %s is still only what the client reported after %d probes over %s (last: %v); keeping the tunnel, not announcing it",
						providerName, provisional, attempt+1, waited, err)
					return
				}
				failDeadTunnel(state, gen, providerName,
					fmt.Sprintf("no exit ip after %d probes over %s (last: %v)", attempt+1, waited, err))
				return
			}
			continue
		}
		if state.TunnelUpCount() != gen {
			return // a rotation started while the probe ran
		}
		if baseline != "" && ip == baseline {
			failDeadTunnel(state, gen, providerName,
				fmt.Sprintf("late exit-ip lookup saw the pre-VPN baseline %s, traffic is not tunneled", ip))
			return
		}
		// Only an answer checked against the baseline is a verified exit.
		if location, ok := state.BackfillExitIP(gen, ip, baseline != ""); ok {
			failing.succeeded(location)
			exits.rememberAt(location, ip)
			switch {
			case provisional != "" && provisional != ip:
				log.Printf("tundler-tunnel: exit ip %s seen from outside %s after the tunnel came up (probe %d), in place of %s which the client reported",
					ip, time.Since(start).Round(time.Second), attempt+1, provisional)
			default:
				log.Printf("tundler-tunnel: exit ip %s found %s after the tunnel came up (probe %d)",
					ip, time.Since(start).Round(time.Second), attempt+1)
			}
		}
		return
	}
}

// failDeadTunnel hands tunnel number gen to the watchdog when it is
// still the current Ready tunnel and its exit is not verified, and counts a failure
// against its location like a connect that came up without a working
// exit.
func failDeadTunnel(state *StateTracker, gen uint64, providerName, why string) {
	location, ok := state.MarkTunnelDead(gen)
	if !ok {
		return
	}
	log.Printf("tundler-tunnel: provider=%s location=%s %s; marking the tunnel failed for the watchdog to replace",
		providerName, location, why)
	noteFailingLocation(providerName, location, "came up without a working exit again", failing.connectFailed(location))
}
