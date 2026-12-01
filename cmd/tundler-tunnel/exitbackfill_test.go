package main

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// withBackfillProbe swaps the egress probe for one test.
func withBackfillProbe(t *testing.T, probe func(context.Context) (string, error)) {
	t.Helper()
	withHolds(t)
	prev := probeExitForBackfill
	t.Cleanup(func() { probeExitForBackfill = prev })
	probeExitForBackfill = probe
}

// noWait is a wait func that never sleeps and counts its calls.
type noWait struct{ calls atomic.Int32 }

func (w *noWait) wait(ctx context.Context, _ time.Duration) bool {
	w.calls.Add(1)
	return ctx.Err() == nil
}

func TestBackfillRecordsTheExitOnceTheProbeAnswers(t *testing.T) {
	var probes atomic.Int32
	withBackfillProbe(t, func(context.Context) (string, error) {
		if probes.Add(1) < 3 {
			return "", errors.New("context deadline exceeded")
		}
		return "198.51.100.9", nil
	})
	st := NewStateTracker("fake")
	var heard string
	st.SetTunnelUpListener(func(ip string) { heard = ip })
	st.RecordTunnelUp("br", "")
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "203.0.113.1", (&noWait{}).wait)
	if got := st.SnapshotCurrentExitIP(); got != "198.51.100.9" {
		t.Fatalf("exit = %q, want 198.51.100.9", got)
	}
	if heard != "198.51.100.9" {
		t.Fatalf("listener heard %q, want the late exit (proxy header and tunnel_up event)", heard)
	}
	if probes.Load() != 3 {
		t.Fatalf("probes = %d, want 3 (two failures, then the answer)", probes.Load())
	}
}

func TestBackfillStopsWhenTheTunnelIsReplaced(t *testing.T) {
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	gen := st.TunnelUpCount()
	withBackfillProbe(t, func(context.Context) (string, error) {
		// A rotation lands while the probe runs.
		st.RecordTunnelUp("de", "192.0.2.4")
		return "198.51.100.9", nil
	})
	backfillExitIP(context.Background(), st, gen, "fake", "", (&noWait{}).wait)
	if got := st.SnapshotCurrentExitIP(); got != "192.0.2.4" {
		t.Fatalf("exit = %q; a late answer must not overwrite the next tunnel's exit", got)
	}
}

func TestBackfillDoesNothingWhenTheExitIsAlreadyVerified(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) {
		t.Fatal("no probe when the egress probe already saw the exit")
		return "", nil
	})
	st := NewStateTracker("fake")
	st.RecordTunnelExit("de", tunnelExit{IP: "192.0.2.4", Verified: true})
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "", (&noWait{}).wait)
}

func TestBackfillTreatsTheBaselineAsALeakNotAnExit(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "203.0.113.1", nil })
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	st.Set(StateReady)
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "203.0.113.1", (&noWait{}).wait)
	if got := st.SnapshotCurrentExitIP(); got != "" {
		t.Fatalf("exit = %q; the pre-VPN address must never be recorded as the exit", got)
	}
	if st.Get() != StateFailed {
		t.Fatalf("state = %s; a tunnel leaking the pre-VPN address must be handed to the watchdog", st.Get())
	}
}

func TestBackfillStopsWithTheProcess(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "", errors.New("timeout") })
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	ctx, cancel := context.WithCancel(context.Background())
	w := &noWait{}
	done := make(chan struct{})
	go func() {
		backfillExitIP(ctx, st, st.TunnelUpCount(), "fake", "", func(c context.Context, d time.Duration) bool {
			if w.calls.Load() == 2 {
				cancel()
			}
			return w.wait(c, d)
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup must stop when the process context ends")
	}
}

func TestBackfillDelaysEndAtTwoMinutes(t *testing.T) {
	var got []time.Duration
	withBackfillProbe(t, func(context.Context) (string, error) { return "", errors.New("timeout") })
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "", func(_ context.Context, d time.Duration) bool {
		got = append(got, d)
		return true
	})
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 2 * time.Minute, 2 * time.Minute, 2 * time.Minute}
	if len(got) != len(want) {
		t.Fatalf("delays = %v, want %v (then give up)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("delays = %v, want %v", got, want)
		}
	}
}

func TestBackfillHandsATunnelWithNoExitToTheWatchdog(t *testing.T) {
	var probes atomic.Int32
	withBackfillProbe(t, func(context.Context) (string, error) {
		probes.Add(1)
		return "", errors.New("context deadline exceeded")
	})
	st := NewStateTracker("fake")
	st.RecordTunnelUp("it", "")
	st.Set(StateReady)
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "203.0.113.1", (&noWait{}).wait)
	if st.Get() != StateFailed {
		t.Fatalf("state = %s, want Failed so the watchdog replaces a tunnel that answers no probe", st.Get())
	}
	if probes.Load() != 7 {
		t.Fatalf("probes = %d, want 7 (9 min 45 s) before giving up", probes.Load())
	}
}

func TestBackfillLeavesATunnelInFlightAlone(t *testing.T) {
	withBackfillProbe(t, func(context.Context) (string, error) { return "", errors.New("timeout") })
	st := NewStateTracker("fake")
	st.RecordTunnelUp("it", "")
	st.Set(StateRotating)
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "", (&noWait{}).wait)
	if st.Get() != StateRotating {
		t.Fatalf("state = %s; a rotation in flight owns the lifecycle", st.Get())
	}
}

func TestMarkTunnelDeadOnlyFailsTheCurrentUnverifiedReadyTunnel(t *testing.T) {
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	old := st.TunnelUpCount()
	st.RecordTunnelUp("de", "")
	st.Set(StateReady)
	if _, ok := st.MarkTunnelDead(old); ok || st.Get() != StateReady {
		t.Fatal("a previous tunnel's verdict must not fail the current one")
	}
	if loc, ok := st.MarkTunnelDead(st.TunnelUpCount()); !ok || loc != "de" || st.Get() != StateFailed {
		t.Fatalf("MarkTunnelDead = %q, %v, state %s; want de, true, Failed", loc, ok, st.Get())
	}
	st.RecordTunnelExit("fr", tunnelExit{IP: "192.0.2.4", Verified: true})
	st.Set(StateReady)
	if _, ok := st.MarkTunnelDead(st.TunnelUpCount()); ok {
		t.Fatal("a tunnel whose exit the probe saw is not dead")
	}
}

func TestBackfillExitIPRejectsAStaleGeneration(t *testing.T) {
	st := NewStateTracker("fake")
	st.RecordTunnelUp("br", "")
	old := st.TunnelUpCount()
	st.RecordTunnelUp("de", "")
	if _, ok := st.BackfillExitIP(old, "198.51.100.9", true); ok {
		t.Fatal("an exit found for a previous tunnel must be dropped")
	}
	if loc, ok := st.BackfillExitIP(st.TunnelUpCount(), "198.51.100.9", true); !ok || loc != "de" || st.SnapshotCurrentExitIP() != "198.51.100.9" {
		t.Fatalf("BackfillExitIP = %q, %v; the current tunnel's exit must be recorded with its location de", loc, ok)
	}
	if _, ok := st.BackfillExitIP(st.TunnelUpCount(), "198.51.100.10", true); ok {
		t.Fatal("a verified exit must not be overwritten")
	}
}

// failAtThenSucceedElsewhere records one failed connect at location and
// a later success somewhere else, so the next failure there holds it.
func failAtThenSucceedElsewhere(c *testClock, location string) {
	failing.connectFailed(location)
	c.advance(time.Minute)
	failing.succeeded("elsewhere")
	c.advance(time.Minute)
}

func TestBackfillThatGivesUpHoldsALocationThatFailedBefore(t *testing.T) {
	c := withFailing(t)
	withBackfillProbe(t, func(context.Context) (string, error) { return "", errors.New("timeout") })
	failAtThenSucceedElsewhere(c, "th")
	st := NewStateTracker("fake")
	st.RecordTunnelUp("th", "")
	st.Set(StateReady)
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "", (&noWait{}).wait)
	if !slices.Equal(failing.held(), []string{"th"}) {
		t.Fatalf("held = %v, want [th]: a second dead tunnel there after a success elsewhere", failing.held())
	}
}

func TestBackfillThatFindsTheExitForgetsTheLocationsFailure(t *testing.T) {
	c := withFailing(t)
	withBackfillProbe(t, func(context.Context) (string, error) { return "198.51.100.9", nil })
	failAtThenSucceedElsewhere(c, "th")
	st := NewStateTracker("fake")
	st.RecordTunnelUp("th", "")
	backfillExitIP(context.Background(), st, st.TunnelUpCount(), "fake", "", (&noWait{}).wait)
	if d := failing.connectFailed("th"); d != 0 {
		t.Fatalf("hold = %s; th carried traffic, so its earlier failure is forgotten", d)
	}
}

func TestAConnectWithoutAnExitKeepsTheLocationsEarlierFailure(t *testing.T) {
	c := withFailing(t)
	failAtThenSucceedElsewhere(c, "th")
	fp := &fakeProvider{locations: []string{"th"}, connectOK: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // stops the late lookup the exit-less connect starts
	if _, err := connectTunnelAt(ctx, fp, NewStateTracker("fake"), "fake", nil, ""); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if d := failing.connectFailed("th"); d == 0 {
		t.Fatal("an exit-less connect is not a success: the next failure at th must hold it")
	}
}

func TestRotationWithoutAnExitKeepsTheLocationsEarlierFailure(t *testing.T) {
	c := withFailing(t)
	failAtThenSucceedElsewhere(c, "th")
	fp := &fakeProvider{locations: []string{"th"}, connectOK: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := connectWithRetry(ctx, fp, NewStateTracker("fake"), "fake", nil, 1, (&noSleep{}).sleep, ""); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if d := failing.connectFailed("th"); d == 0 {
		t.Fatal("an exit-less rotation is not a success: the next failure at th must hold it")
	}
}
