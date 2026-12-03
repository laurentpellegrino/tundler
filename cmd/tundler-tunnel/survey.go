package main

// Exit survey.
//
// A pod serves traffic from the locations it is allowed to pick. Some
// locations are kept out of that pick on purpose (EXCLUDED_LOCATIONS:
// a tunnel there is of no use to the pod's clients), and nobody then
// ever sees the exit addresses of those locations. Whoever keeps a
// record of a provider's exits through the event sinks wants them all
// the same.
//
// TUNDLER_SURVEY_LOCATIONS names locations to visit without serving
// from them. At each rotation, between the disconnect and the
// reconnect, the pod connects to one of them (picked at random among
// those the provider offers), looks the exit address up from outside,
// reports it to the event sinks as a tunnel_up event of its own, and
// disconnects. The pod is Rotating all along: /readyz answers 503 and
// no client is sent through the visited location.
//
// A visit is bounded (surveyTimeout) and counts against nothing: a
// location that fails here is not held, a rejected login starts no
// account hold, the exit joins no exit memory. A failed visit is
// logged and the rotation goes on. One exception: when the provider
// answers that the account is being throttled, the visits stop for
// surveyThrottlePause, a second connect per rotation being what a
// throttled account needs least.
//
// Without a pre-tunnel address to compare with, an exit cannot be told
// from the node's own address, so nothing is visited.

import (
	"context"
	"log"
	"math/rand/v2"
	"os"
	"sync"
	"time"

	"github.com/laurentpellegrino/tundler/internal/provider"
)

const (
	envSurveyLocations  = "TUNDLER_SURVEY_LOCATIONS"
	surveyTimeout       = 90 * time.Second
	surveyThrottlePause = 6 * time.Hour
)

// survey is the pod's exit survey, nil when no location is named.
var survey *exitSurvey

type exitSurvey struct {
	locations []string
	// baseline is the pod's own address before any tunnel, which an
	// exit must differ from.
	baseline string
	// report hands a visited location's exit to the event sinks while
	// the tunnel to it is still up.
	report func(ctx context.Context, location, exitIP string)

	// Seams for tests.
	pick   func(n int) int
	now    func() time.Time
	verify func(ctx context.Context, baseline string) (string, error)

	mu          sync.Mutex
	pausedUntil time.Time
}

// newExitSurveyFromEnv returns the survey TUNDLER_SURVEY_LOCATIONS asks
// for, nil when it names no location.
func newExitSurveyFromEnv(baselineEgressIP string, report func(ctx context.Context, location, exitIP string)) *exitSurvey {
	return newExitSurvey(parseExcludedLocations(os.Getenv(envSurveyLocations)), baselineEgressIP, report)
}

func newExitSurvey(locations []string, baselineEgressIP string, report func(ctx context.Context, location, exitIP string)) *exitSurvey {
	if len(locations) == 0 {
		return nil
	}
	return &exitSurvey{
		locations: locations,
		baseline:  baselineEgressIP,
		report:    report,
		pick:      rand.IntN,
		now:       time.Now,
		verify:    verifyExitIPDiffers,
	}
}

// visit connects to one survey location, reports its exit and
// disconnects. The caller has disconnected the pod's own tunnel and
// connects it again afterwards; visit leaves no tunnel up. It reports
// the location it went to, "" when it went nowhere.
func (s *exitSurvey) visit(ctx context.Context, prov provider.VPNProvider, providerName string) string {
	if s == nil || s.baseline == "" || ctx.Err() != nil {
		return ""
	}
	s.mu.Lock()
	paused := s.now().Before(s.pausedUntil)
	s.mu.Unlock()
	if paused {
		return ""
	}
	candidates := s.offered(prov.Locations(ctx))
	if len(candidates) == 0 {
		return ""
	}
	location := candidates[s.pick(len(candidates))]

	visitCtx, cancel := context.WithTimeout(ctx, surveyTimeout)
	defer cancel()
	// Whatever happens below, no tunnel is left up for the reconnect
	// that follows: a failed connect can leave one half-up.
	defer func() {
		if err := prov.Disconnect(ctx); err != nil {
			log.Printf("tundler-tunnel: survey: provider=%s location=%s disconnect failed (continuing): %v",
				providerName, location, err)
		}
	}()

	log.Printf("tundler-tunnel: survey: provider=%s visiting location=%s", providerName, location)
	status := prov.Connect(visitCtx, location)
	if !status.Connected {
		if status.Throttled {
			s.mu.Lock()
			s.pausedUntil = s.now().Add(surveyThrottlePause)
			s.mu.Unlock()
			log.Printf("tundler-tunnel: survey: provider=%s location=%s the account is being throttled; no visit for %s",
				providerName, location, surveyThrottlePause)
			return location
		}
		log.Printf("tundler-tunnel: survey: provider=%s location=%s did not connect (auth_failed=%t); nothing recorded",
			providerName, location, status.AuthFailed)
		return location
	}
	exitIP, err := s.verify(visitCtx, s.baseline)
	if err != nil || exitIP == "" {
		log.Printf("tundler-tunnel: survey: provider=%s location=%s connected without an exit seen from outside (%v); nothing recorded",
			providerName, location, err)
		return location
	}
	if s.report != nil {
		s.report(visitCtx, location, exitIP)
	}
	log.Printf("tundler-tunnel: survey: provider=%s location=%s exit_ip=%s recorded", providerName, location, exitIP)
	return location
}

// offered keeps the survey locations the provider has on offer, in the
// order they were named: a location the catalog dropped is not tried.
func (s *exitSurvey) offered(available []string) []string {
	have := make(map[string]struct{}, len(available))
	for _, l := range available {
		have[l] = struct{}{}
	}
	out := make([]string, 0, len(s.locations))
	for _, l := range s.locations {
		if _, ok := have[l]; ok {
			out = append(out, l)
		}
	}
	return out
}

// surveyEventData is the event of a visited location. Its state says
// what is true of the tunnel the event describes, up with an exit seen
// from outside, which is what Ready says of the pod's own tunnel; the
// pod itself is Rotating while it visits. "survey" tells the two apart
// for a sink that asks for the field.
func surveyEventData(providerName, nodeIP, podName, location, exitIP string) map[string]any {
	return map[string]any{
		"provider_id": providerName,
		"exit_ip":     exitIP,
		"state":       string(StateReady),
		"location":    location,
		"node_ip":     nodeIP,
		"pod":         podName,
		"survey":      true,
	}
}
