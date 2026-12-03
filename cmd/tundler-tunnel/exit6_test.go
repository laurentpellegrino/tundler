package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestParseExit6(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"2001:db8:0:0:0:0:0:1\n", "2001:db8::1", true},
		{" 2a02:6ea0:e102::5 ", "2a02:6ea0:e102::5", true},
		{"203.0.113.7", "", false},          // an IPv4 answer is not an IPv6 exit
		{"::ffff:203.0.113.7", "", false},   // nor is IPv4 in disguise
		{"fe80::1", "", false},              // link-local
		{"fd00::1", "", false},              // unique local
		{"::1", "", false},                  // loopback
		{"<html>blocked</html>", "", false}, // not an address at all
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := parseExit6(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("parseExit6(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func addrs(cidrs ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		var out []net.Addr
		for _, c := range cidrs {
			ip, ipNet, err := net.ParseCIDR(c)
			if err != nil {
				return nil, err
			}
			ipNet.IP = ip
			out = append(out, ipNet)
		}
		return out, nil
	}
}

func TestBaselineExit6(t *testing.T) {
	ctx := context.Background()
	answers := func(ip string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return ip, nil }
	}
	fails := func(context.Context) (string, error) { return "", errors.New("network is unreachable") }

	// The pod reaches the endpoint over IPv6: its address is the baseline.
	if got := baselineExit6(ctx, answers("2001:db8::10"), addrs("2001:db8::10/64")); got != (exit6Baseline{IP: "2001:db8::10", Usable: true}) {
		t.Errorf("answering probe: %+v", got)
	}
	// No IPv6 of its own (link-local and private ones do not count): any answer will be the tunnel's.
	if got := baselineExit6(ctx, fails, addrs("10.0.3.4/24", "fe80::1/64", "fd00::1/64")); got != (exit6Baseline{Usable: true}) {
		t.Errorf("no global IPv6: %+v", got)
	}
	// It has one but the probe failed: an answer could not be told from a leak.
	if got := baselineExit6(ctx, fails, addrs("10.0.3.4/24", "2001:db8::10/64")); got.Usable {
		t.Errorf("global IPv6 and a failed probe must disable the lookup: %+v", got)
	}
	// The interfaces cannot be listed: same caution.
	if got := baselineExit6(ctx, fails, func() ([]net.Addr, error) { return nil, errors.New("boom") }); got.Usable {
		t.Errorf("unknown interfaces must disable the lookup: %+v", got)
	}
}

func readyTunnel(t *testing.T) (*StateTracker, uint64) {
	t.Helper()
	state := NewStateTracker("test")
	state.RecordTunnelExit("fr", tunnelExit{IP: "203.0.113.7", Verified: true})
	state.Set(StateReady)
	return state, state.TunnelUpCount()
}

func dontWait(context.Context, time.Duration) bool { return true }

func TestLookupExit6RecordsTheAnswerOfALaterProbe(t *testing.T) {
	state, gen := readyTunnel(t)
	calls := 0
	probe := func(context.Context) (string, error) {
		calls++
		if calls < 2 {
			return "", errors.New("timeout")
		}
		return "2001:db8::5", nil
	}
	if !lookupExit6(context.Background(), state, gen, "test", exit6Baseline{Usable: true}, probe, dontWait) {
		t.Fatal("lookup reported an ended context")
	}
	if got := state.Snapshot().CurrentExitIP6; got != "2001:db8::5" || calls != 2 {
		t.Errorf("exit6 = %q after %d probes; want 2001:db8::5 after 2", got, calls)
	}
}

func TestLookupExit6LeavesATunnelWithoutIPv6Alone(t *testing.T) {
	state, gen := readyTunnel(t)
	calls := 0
	probe := func(context.Context) (string, error) { calls++; return "", errors.New("network is unreachable") }
	lookupExit6(context.Background(), state, gen, "test", exit6Baseline{Usable: true}, probe, dontWait)
	snap := state.Snapshot()
	if snap.CurrentExitIP6 != "" || snap.State != StateReady || calls != len(exit6ProbeDelays) {
		t.Errorf("exit6=%q state=%s probes=%d; want none, Ready, %d", snap.CurrentExitIP6, snap.State, calls, len(exit6ProbeDelays))
	}
}

func TestLookupExit6NeverRecordsThePodsOwnAddress(t *testing.T) {
	state, gen := readyTunnel(t)
	probe := func(context.Context) (string, error) { return "2001:db8::10", nil }
	lookupExit6(context.Background(), state, gen, "test", exit6Baseline{IP: "2001:db8::10", Usable: true}, probe, dontWait)
	if got := state.Snapshot().CurrentExitIP6; got != "" {
		t.Errorf("the pod's own IPv6 address was recorded as an exit: %q", got)
	}
}

func TestLookupExit6DropsAnAnswerForAReplacedTunnel(t *testing.T) {
	state, gen := readyTunnel(t)
	probe := func(context.Context) (string, error) {
		// A rotation lands while the probe is in flight.
		state.RecordTunnelExit("de", tunnelExit{IP: "203.0.113.9", Verified: true})
		return "2001:db8::5", nil
	}
	lookupExit6(context.Background(), state, gen, "test", exit6Baseline{Usable: true}, probe, dontWait)
	if got := state.Snapshot().CurrentExitIP6; got != "" {
		t.Errorf("the previous tunnel's IPv6 exit was recorded on the new one: %q", got)
	}
}

func TestANewTunnelForgetsThePreviousIPv6Exit(t *testing.T) {
	state, gen := readyTunnel(t)
	if !state.RecordExitIP6(gen, "2001:db8::5") {
		t.Fatal("not recorded")
	}
	state.RecordTunnelExit("de", tunnelExit{IP: "203.0.113.9", Verified: true})
	if got := state.Snapshot().CurrentExitIP6; got != "" {
		t.Errorf("exit6 = %q after a new tunnel; want none", got)
	}
}

func TestRunExit6LookupLooksEachNewReadyTunnelUpOnce(t *testing.T) {
	state, _ := readyTunnel(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probes := 0
	probe := func(context.Context) (string, error) { probes++; return "2001:db8::5", nil }
	polls := 0
	wait := func(context.Context, time.Duration) bool {
		polls++
		switch polls {
		case 3:
			state.RecordTunnelExit("de", tunnelExit{IP: "203.0.113.9", Verified: true})
		case 6:
			return false
		}
		return true
	}
	runExit6Lookup(ctx, state, "test", exit6Baseline{Usable: true}, probe, wait)
	if probes != 2 {
		t.Errorf("%d probes over two tunnels; want one each", probes)
	}

	// Without a usable baseline nothing is ever probed.
	probes = 0
	runExit6Lookup(ctx, state, "test", exit6Baseline{}, probe, func(context.Context, time.Duration) bool { return false })
	if probes != 0 {
		t.Errorf("%d probes with the lookup disabled", probes)
	}
}

func TestEventData6(t *testing.T) {
	snap := Snapshot{State: StateReady, CurrentExitIP: "203.0.113.7", CurrentExitVerified: true, CurrentExitIP6: "2001:db8::5", CurrentLocation: "fr", ReportedExitIP: "203.0.113.1"}
	data, ok := eventData6(snap, "test", "198.51.100.1", "pod-0")
	if !ok || data["exit_ip"] != "2001:db8::5" || data["provider_id"] != "test" || data["location"] != "fr" || data["node_ip"] != "198.51.100.1" || data["pod"] != "pod-0" {
		t.Errorf("event = %v, %v", data, ok)
	}
	if _, has := data["reported_ip"]; has {
		t.Errorf("the reported address is an IPv4 matter, it must not travel with the IPv6 exit: %v", data)
	}

	for name, s := range map[string]Snapshot{
		"no ipv6 exit":         {State: StateReady, CurrentExitIP: "203.0.113.7", CurrentExitVerified: true},
		"not ready":            {State: StateRotating, CurrentExitIP: "203.0.113.7", CurrentExitVerified: true, CurrentExitIP6: "2001:db8::5"},
		"ipv4 exit unverified": {State: StateReady, CurrentExitIP: "203.0.113.7", CurrentExitIP6: "2001:db8::5"},
	} {
		if _, ok := eventData6(s, "test", "198.51.100.1", "pod-0"); ok {
			t.Errorf("%s: an event was built", name)
		}
	}
}
