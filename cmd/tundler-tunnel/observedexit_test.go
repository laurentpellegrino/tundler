package main

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
)

// The exit is the address a website sees. Only the egress probe can
// tell, so its answer wins over what the provider's client reports; the
// client's address stands in while the probe has not answered.
func TestChooseExitPrefersWhatTheProbeSaw(t *testing.T) {
	cases := []struct {
		reported, observed string
		want               tunnelExit
	}{
		{"198.51.100.1", "203.0.113.9", tunnelExit{IP: "203.0.113.9", Verified: true, Reported: "198.51.100.1"}},
		{"203.0.113.9", "203.0.113.9", tunnelExit{IP: "203.0.113.9", Verified: true, Reported: "203.0.113.9"}},
		{"", "203.0.113.9", tunnelExit{IP: "203.0.113.9", Verified: true}},
		{"198.51.100.1", "", tunnelExit{IP: "198.51.100.1", Reported: "198.51.100.1"}},
		{"", "", tunnelExit{}},
	}
	for _, c := range cases {
		if got := chooseExit(c.reported, c.observed); got != c.want {
			t.Errorf("chooseExit(%q, %q) = %+v, want %+v", c.reported, c.observed, got, c.want)
		}
	}
}

func TestStatusSaysWhetherTheExitIsVerifiedAndWhatTheClientReported(t *testing.T) {
	st := NewStateTracker("fake")
	st.RecordTunnelExit("de", chooseExit("198.51.100.1", "203.0.113.9"))
	snap := st.Snapshot()
	if snap.CurrentExitIP != "203.0.113.9" || !snap.CurrentExitVerified || snap.ReportedExitIP != "198.51.100.1" {
		t.Fatalf("snapshot = %q verified=%v reported=%q; want the probe's address, verified, with the reported one beside it",
			snap.CurrentExitIP, snap.CurrentExitVerified, snap.ReportedExitIP)
	}
	st.RecordTunnelExit("fr", chooseExit("198.51.100.2", ""))
	snap = st.Snapshot()
	if snap.CurrentExitIP != "198.51.100.2" || snap.CurrentExitVerified {
		t.Fatalf("snapshot = %q verified=%v; a reported address alone is a provisional exit", snap.CurrentExitIP, snap.CurrentExitVerified)
	}
	// The legacy entry point records an exit nothing verified.
	st.RecordTunnelUp("it", "192.0.2.4")
	if st.ExitVerified() || st.Snapshot().ReportedExitIP != "" {
		t.Fatal("RecordTunnelUp must not claim a verified exit nor keep the previous tunnel's reported address")
	}
}

// One tunnel_up per tunnel, and only at the moment the exit is known to
// be what a website sees while the tunnel carries traffic.
func TestTheSightingIsAnnouncedOncePerTunnelWhenReadyAndVerified(t *testing.T) {
	st := NewStateTracker("fake")
	var announced atomic.Int32
	st.SetSightingListener(func() { announced.Add(1) })

	st.Set(StateConnecting)
	st.RecordTunnelExit("de", tunnelExit{IP: "203.0.113.9", Verified: true})
	if announced.Load() != 0 {
		t.Fatal("nothing is announced before the tunnel is Ready")
	}
	st.Set(StateReady)
	if announced.Load() != 1 {
		t.Fatalf("announced = %d, want 1 once Ready with a verified exit", announced.Load())
	}
	// Draining and back to Ready on the same tunnel: still that one sighting.
	st.Set(StateDraining)
	st.Set(StateReady)
	if announced.Load() != 1 {
		t.Fatalf("announced = %d; a tunnel is announced once", announced.Load())
	}
	// The next tunnel is announced in its turn.
	st.Set(StateRotating)
	st.RecordTunnelExit("fr", tunnelExit{IP: "203.0.113.10", Verified: true})
	st.Set(StateReady)
	if announced.Load() != 2 {
		t.Fatalf("announced = %d, want 2 after a rotation", announced.Load())
	}
	// A provisional exit is never announced.
	st.Set(StateRotating)
	st.RecordTunnelExit("it", tunnelExit{IP: "198.51.100.1", Reported: "198.51.100.1"})
	st.Set(StateReady)
	if announced.Load() != 2 {
		t.Fatalf("announced = %d; an exit only the client reported is not a sighting", announced.Load())
	}
}

func TestBackfillReplacesAReportedExitWithTheOneSeenFromOutside(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "203.0.113.9", nil })
	st := NewStateTracker("fake")
	var heard []string
	var announced atomic.Int32
	st.SetTunnelUpListener(func(ip string) { heard = append(heard, ip) })
	st.SetSightingListener(func() { announced.Add(1) })
	st.RecordTunnelExit("de", chooseExit("198.51.100.1", ""))
	st.Set(StateReady)

	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "192.0.2.200", (&noWait{}).wait)

	snap := st.Snapshot()
	if snap.CurrentExitIP != "203.0.113.9" || !snap.CurrentExitVerified || snap.ReportedExitIP != "198.51.100.1" {
		t.Fatalf("snapshot = %q verified=%v reported=%q; the probe's address must replace the reported one",
			snap.CurrentExitIP, snap.CurrentExitVerified, snap.ReportedExitIP)
	}
	if !reflect.DeepEqual(heard, []string{"198.51.100.1", "203.0.113.9"}) {
		t.Fatalf("tunnel-up listener heard %v; the proxy header must follow the exit", heard)
	}
	if announced.Load() != 1 {
		t.Fatalf("announced = %d, want 1: the sighting is the verified exit", announced.Load())
	}
	if st.Get() != StateReady {
		t.Fatalf("state = %s, want Ready", st.Get())
	}
}

func TestBackfillConfirmsAReportedExitWithoutRepeatingItToTheProxy(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "198.51.100.1", nil })
	st := NewStateTracker("fake")
	var heard []string
	var announced atomic.Int32
	st.SetTunnelUpListener(func(ip string) { heard = append(heard, ip) })
	st.SetSightingListener(func() { announced.Add(1) })
	st.RecordTunnelExit("de", chooseExit("198.51.100.1", ""))
	st.Set(StateReady)

	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "192.0.2.200", (&noWait{}).wait)

	if !st.ExitVerified() || len(heard) != 1 || announced.Load() != 1 {
		t.Fatalf("verified=%v heard=%v announced=%d; a confirmed exit is announced once and its address not repeated",
			st.ExitVerified(), heard, announced.Load())
	}
}

// A tunnel whose client reported an exit never needed the probe to
// work: probes that keep failing leave it alone, unannounced.
func TestBackfillThatGivesUpKeepsATunnelWithAReportedExit(t *testing.T) {
	var probes atomic.Int32
	withBackfillProbe(t, func(context.Context) (string, error) {
		probes.Add(1)
		return "", errors.New("context deadline exceeded")
	})
	st := NewStateTracker("fake")
	var announced atomic.Int32
	st.SetSightingListener(func() { announced.Add(1) })
	st.RecordTunnelExit("it", chooseExit("198.51.100.1", ""))
	st.Set(StateReady)

	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "192.0.2.200", (&noWait{}).wait)

	if st.Get() != StateReady || st.SnapshotCurrentExitIP() != "198.51.100.1" || st.ExitVerified() {
		t.Fatalf("state=%s exit=%q verified=%v; the tunnel keeps its reported exit, unverified",
			st.Get(), st.SnapshotCurrentExitIP(), st.ExitVerified())
	}
	if announced.Load() != 0 {
		t.Fatal("an exit the probe never saw is not announced")
	}
	if probes.Load() < 2 {
		t.Fatalf("probes = %d; the lookup must keep trying before it gives up", probes.Load())
	}
}

// The reported address said the tunnel was fine; the probe says the
// traffic leaves from the pre-VPN address.
func TestBackfillFailsATunnelWithAReportedExitThatLeaks(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "192.0.2.200", nil })
	st := NewStateTracker("fake")
	var announced atomic.Int32
	st.SetSightingListener(func() { announced.Add(1) })
	st.RecordTunnelExit("it", chooseExit("198.51.100.1", ""))
	st.Set(StateReady)

	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "192.0.2.200", (&noWait{}).wait)

	if st.Get() != StateFailed {
		t.Fatalf("state = %s, want Failed: the traffic is not tunneled", st.Get())
	}
	if announced.Load() != 0 {
		t.Fatal("a leak is not a sighting")
	}
}

// Without a pre-VPN address to compare with, an answer cannot be told
// from a leak: it fills an unknown exit as before, replaces nothing,
// and is never announced.
func TestBackfillWithoutABaselineVerifiesNothing(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "203.0.113.9", nil })
	var announced atomic.Int32

	reported := NewStateTracker("fake")
	reported.SetSightingListener(func() { announced.Add(1) })
	reported.RecordTunnelExit("de", chooseExit("198.51.100.1", ""))
	reported.Set(StateReady)
	backfillExitIP(context.Background(), reported, reported.TunnelUpCount(), "fake", "", (&noWait{}).wait)
	if reported.SnapshotCurrentExitIP() != "198.51.100.1" || reported.ExitVerified() {
		t.Fatalf("exit=%q verified=%v; an unverifiable answer must not replace the reported exit",
			reported.SnapshotCurrentExitIP(), reported.ExitVerified())
	}

	unknown := NewStateTracker("fake")
	unknown.SetSightingListener(func() { announced.Add(1) })
	unknown.RecordTunnelExit("br", chooseExit("", ""))
	unknown.Set(StateReady)
	backfillExitIP(context.Background(), unknown, unknown.TunnelUpCount(), "fake", "", (&noWait{}).wait)
	if unknown.SnapshotCurrentExitIP() != "203.0.113.9" || unknown.ExitVerified() {
		t.Fatalf("exit=%q verified=%v; an unknown exit is filled, unverified",
			unknown.SnapshotCurrentExitIP(), unknown.ExitVerified())
	}
	if announced.Load() != 0 {
		t.Fatal("nothing is announced without a verified exit")
	}
}

func TestAnEventIsSentOnlyForAVerifiedExitOfAReadyTunnel(t *testing.T) {
	st := NewStateTracker("fake")
	st.Set(StateConnecting)
	st.RecordTunnelExit("de-hosting", chooseExit("198.51.100.1", "203.0.113.9"))

	if _, ok := eventData(st.Snapshot(), "fake", "10.0.0.5", "pod-0"); ok {
		t.Fatal("no event before the tunnel is Ready")
	}
	st.Set(StateReady)
	got, ok := eventData(st.Snapshot(), "fake", "10.0.0.5", "pod-0")
	want := map[string]any{
		"provider_id": "fake",
		"exit_ip":     "203.0.113.9",
		"state":       "Ready",
		"location":    "de-hosting",
		"node_ip":     "10.0.0.5",
		"pod":         "pod-0",
		"reported_ip": "198.51.100.1",
	}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("event = %v, %v; want %v", got, ok, want)
	}

	// A pod that is draining, rotating or failed still remembers the
	// exit it no longer uses: it must not keep reporting it.
	for _, state := range []State{StateDraining, StateRotating, StateFailed} {
		st.Set(state)
		if _, ok := eventData(st.Snapshot(), "fake", "10.0.0.5", "pod-0"); ok {
			t.Fatalf("an event was sent in state %s", state)
		}
	}

	// An exit only the client reported is not what a website sees.
	st.RecordTunnelExit("fr", chooseExit("198.51.100.2", ""))
	st.Set(StateReady)
	if _, ok := eventData(st.Snapshot(), "fake", "10.0.0.5", "pod-0"); ok {
		t.Fatal("an unverified exit was sent")
	}

	// A client that reports nothing: no reported_ip field at all.
	st.RecordTunnelExit("it", chooseExit("", "203.0.113.10"))
	st.Set(StateReady)
	got, ok = eventData(st.Snapshot(), "fake", "10.0.0.5", "pod-0")
	if _, has := got["reported_ip"]; !ok || has {
		t.Fatalf("event = %v, %v; want one without reported_ip", got, ok)
	}
}
