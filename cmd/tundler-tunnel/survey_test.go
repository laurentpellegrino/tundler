package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// surveyHarness is a survey over the given locations with its seams
// under the test's control and the reports collected.
type surveyHarness struct {
	*exitSurvey
	clock    time.Time
	reported [][2]string
}

func newSurveyHarness(locations ...string) *surveyHarness {
	h := &surveyHarness{clock: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	h.exitSurvey = newExitSurvey(locations, "198.51.100.1", func(_ context.Context, location, exitIP string) {
		h.reported = append(h.reported, [2]string{location, exitIP})
	})
	h.pick = func(int) int { return 0 }
	h.now = func() time.Time { return h.clock }
	h.verify = func(context.Context, string) (string, error) { return "203.0.113.50", nil }
	return h
}

func TestSurveyNamesNoLocationMeansNoSurvey(t *testing.T) {
	if s := newExitSurvey(nil, "198.51.100.1", nil); s != nil {
		t.Fatalf("survey = %+v; want nil when no location is named", s)
	}
	// The rotation calls visit on whatever it has: nil goes nowhere.
	var none *exitSurvey
	prov := &fakeProvider{locations: []string{"aa-one"}, connectOK: true}
	if got := none.visit(context.Background(), prov, "test"); got != "" || len(prov.calls) != 0 {
		t.Fatalf("a nil survey visited %q (%d connects)", got, len(prov.calls))
	}
}

func TestSurveyVisitReportsTheExitAndLeavesNoTunnelUp(t *testing.T) {
	h := newSurveyHarness("zz-gone", "bb-away")
	prov := &fakeProvider{locations: []string{"aa-one", "bb-away"}, connectOK: true}

	// zz-gone is no longer on offer: the first pick falls on bb-away.
	if got := h.visit(context.Background(), prov, "test"); got != "bb-away" {
		t.Fatalf("visited %q; want bb-away", got)
	}
	if len(h.reported) != 1 || h.reported[0] != [2]string{"bb-away", "203.0.113.50"} {
		t.Fatalf("reported %v; want bb-away with the exit seen from outside", h.reported)
	}
	if prov.Connected(context.Background()) || prov.disconnectCalls.Load() != 1 {
		t.Fatalf("connected=%t after %d disconnects; want the visited tunnel down", prov.Connected(context.Background()), prov.disconnectCalls.Load())
	}
}

func TestSurveyVisitsNothingWithoutABaselineOrALocationOnOffer(t *testing.T) {
	h := newSurveyHarness("bb-away")
	prov := &fakeProvider{locations: []string{"aa-one", "bb-away"}, connectOK: true}
	h.baseline = ""
	if got := h.visit(context.Background(), prov, "test"); got != "" || len(prov.calls) != 0 {
		t.Fatalf("visited %q without a pre-tunnel address to compare with", got)
	}
	h.baseline = "198.51.100.1"
	prov.locations = []string{"aa-one"}
	if got := h.visit(context.Background(), prov, "test"); got != "" || len(prov.calls) != 0 {
		t.Fatalf("visited %q, which the provider does not offer", got)
	}
}

func TestSurveyFailedVisitRecordsNothingAndCountsAgainstNothing(t *testing.T) {
	h := newSurveyHarness("bb-away")
	prov := &fakeProvider{locations: []string{"bb-away"}, authFail: true}
	prevHold, prevFailing := hold, failing
	hold = newAuthHold(time.Hour)
	failing = newFailingLocations(time.Hour)
	defer func() { hold, failing = prevHold, prevFailing }()

	for range 5 {
		h.visit(context.Background(), prov, "test")
	}
	if len(h.reported) != 0 {
		t.Fatalf("reported %v after rejected logins", h.reported)
	}
	if r := hold.remaining(); r > 0 {
		t.Fatalf("rejected logins of a visit started an account hold (%s)", r)
	}
	if len(failing.held()) != 0 {
		t.Fatal("a visit put its location on the failing-location hold")
	}
	if prov.disconnectCalls.Load() != 5 {
		t.Fatalf("%d disconnects after 5 failed visits; want one each", prov.disconnectCalls.Load())
	}

	// Connected, but the exit cannot be seen from outside: nothing either.
	prov.authFail, prov.connectOK = false, true
	h.verify = func(context.Context, string) (string, error) { return "", errors.New("probe timed out") }
	h.visit(context.Background(), prov, "test")
	if len(h.reported) != 0 || prov.Connected(context.Background()) {
		t.Fatalf("reported %v, connected=%t; want nothing recorded and the tunnel down", h.reported, prov.Connected(context.Background()))
	}
}

func TestSurveyStopsForAWhileWhenTheAccountIsThrottled(t *testing.T) {
	h := newSurveyHarness("bb-away")
	prov := &fakeProvider{locations: []string{"bb-away"}, throttled: true}

	h.visit(context.Background(), prov, "test")
	prov.throttled, prov.connectOK = false, true
	h.clock = h.clock.Add(surveyThrottlePause - time.Minute)
	if got := h.visit(context.Background(), prov, "test"); got != "" || len(prov.calls) != 1 {
		t.Fatalf("visited %q during the pause (%d connects)", got, len(prov.calls))
	}
	h.clock = h.clock.Add(2 * time.Minute)
	if got := h.visit(context.Background(), prov, "test"); got != "bb-away" || len(h.reported) != 1 {
		t.Fatalf("visited %q, reported %v after the pause; want bb-away recorded", got, h.reported)
	}
}

func TestRotationVisitsASurveyLocationBeforeItReconnects(t *testing.T) {
	h := newSurveyHarness("bb-away")
	survey = h.exitSurvey
	defer func() { survey = nil }()

	prov := &fakeProvider{locations: []string{"aa-one", "bb-away"}, connectOK: true, connectIP: "203.0.113.9"}
	state := NewStateTracker("test")
	state.RecordTunnelUp("aa-one", "203.0.113.1")
	state.Set(StateReady)

	// No baseline for the pod's own connect: its exit check stays off the network.
	rotateIfReadyWithDeps(context.Background(), prov, state, "test", []string{"bb-away"}, 1, func(time.Duration) {}, nil, "")

	if len(prov.calls) != 2 || prov.calls[0] != "bb-away" || prov.calls[1] != "aa-one" {
		t.Fatalf("connects = %v; want the survey location, then the pod's own", prov.calls)
	}
	if len(h.reported) != 1 || h.reported[0][0] != "bb-away" {
		t.Fatalf("reported %v; want the survey location's exit", h.reported)
	}
	snap := state.Snapshot()
	if snap.State != StateReady || snap.CurrentLocation != "aa-one" {
		t.Fatalf("state=%s location=%s; want Ready on the pod's own location", snap.State, snap.CurrentLocation)
	}
}

func TestSurveyEventDescribesTheVisitedTunnel(t *testing.T) {
	e := surveyEventData("test", "192.0.2.1", "pod-0", "bb-away", "203.0.113.50")
	if e["exit_ip"] != "203.0.113.50" || e["location"] != "bb-away" || e["state"] != string(StateReady) || e["survey"] != true {
		t.Fatalf("event = %v", e)
	}
}
