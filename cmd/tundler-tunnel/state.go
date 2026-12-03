package main

import (
	"sync"
	"time"
)

// State is the tundler-tunnel pod's lifecycle position. Drives the
// /readyz HTTP probe and the /status JSON.
type State string

const (
	StateBooting    State = "Booting"    // process started, awaiting boot-login jitter
	StateLoggingIn  State = "LoggingIn"  // calling provider.Login()
	StateConnecting State = "Connecting" // calling provider.Connect() + waiting for tunnel up
	StateReady      State = "Ready"      // tunnel up; serving traffic
	StateDraining   State = "Draining"   // rotation start: /readyz→503; proxy drain in progress
	StateRotating   State = "Rotating"   // Disconnect done; reconnecting to new location
	StateFailed     State = "Failed"     // surrendered; watchdog will retry with backoff
)

// StateTracker is the source of truth for the /status JSON and the
// probe outcomes. All mutating accessors use a write lock; the JSON
// snapshotter uses a read lock. Safe for concurrent use from the HTTP
// handlers and the main goroutine.
//
// TunnelUpListener is called from RecordTunnelUp after the tracker's
// fields are updated. Used by main to wire proxy.Server.SetExitIP so
// the in-process CONNECT proxy emits the fresh exit IP in its
// response headers. Invoked outside the tracker's lock; safe for the
// listener to call back into the tracker (no deadlock).
type TunnelUpListener func(exitIP string)

// SightingListener is called once per tunnel, when the tunnel is Ready
// and its exit is verified: the address the egress probe saw from
// outside, checked against the pre-VPN one. That moment is the only one
// at which the exit is known to be what a website sees, so it is the
// one the event hook announces (tunnel_up). Invoked outside the
// tracker's lock.
type SightingListener func()

// tunnelExit is what is known of a tunnel's exit when it comes up.
type tunnelExit struct {
	// IP is the exit to use: the address the egress probe saw when it
	// answered, else the one the provider's client reported, else "".
	IP string
	// Verified is true when IP is the probe's answer and differs from
	// the pre-VPN address. An unverified exit is provisional: it serves
	// the proxy header and the exit memory until the late lookup
	// confirms or replaces it, and it is never announced as a sighting.
	Verified bool
	// Reported is the address the provider's client reported, "" when
	// it reports none. For some providers it is the server the client
	// connects to, not the address a website sees.
	Reported string
}

// chooseExit prefers what the probe saw from outside over what the
// provider's client says. The client's address stands in only while the
// probe has not answered.
func chooseExit(reported, observed string) tunnelExit {
	if observed != "" {
		return tunnelExit{IP: observed, Verified: true, Reported: reported}
	}
	return tunnelExit{IP: reported, Reported: reported}
}

type StateTracker struct {
	mu                    sync.RWMutex
	state                 State
	provider              string
	bootLoginJitterActual time.Duration
	loggedInAt            time.Time
	currentLocation       string
	currentExitIP         string
	// exitVerified and reportedExitIP: see tunnelExit.
	exitVerified   bool
	reportedExitIP string
	// currentExitIP6 is the current tunnel's IPv6 exit, when it has one
	// and the IPv6 lookup has seen it (see exit6.go).
	currentExitIP6    string
	tunnelConnectedAt time.Time
	// tunnelUps counts RecordTunnelUp calls, so a late exit-IP lookup
	// (exitbackfill.go) only applies to the tunnel it was started for.
	tunnelUps          uint64
	rotationCountTotal int
	// connectionsTotal counts every provider connect or login attempt this
	// process made: boot login, every rotation attempt (failed ones too),
	// watchdog reconnects. The VPN provider meters these per account; the
	// crawler's connection budget reads the counter from /status and charges
	// the delta to the account.
	connectionsTotal int
	lastRotation     *RotationRecord
	tunnelUpListener TunnelUpListener
	// sightingListener and announcedTunnel: the listener fires once per
	// tunnel, announcedTunnel is the tunnelUps value it last fired for.
	sightingListener SightingListener
	announcedTunnel  uint64
	// lastReadyAt is the wall-clock time of the most recent transition
	// into StateReady. Used by /status for tunnel_age_seconds — the
	// wedge-guard goroutine owns the "stuck out of Ready" detection
	// (see runWedgeGuard in main.go), not /livez.
	lastReadyAt time.Time

	// nextRotationAt is the wall-clock time the rotator's timer is set to
	// fire. The rotator goroutine owns this — it stamps it when arming
	// the initial timer and after each Reset. Snapshot derives
	// next_rotation_in_seconds from it (clamped at 0). Zero value means
	// "rotation not yet scheduled", which /status reports as 0.
	nextRotationAt time.Time

	// authFailuresTotal counts every Login() failure observed since
	// process boot. Surfaced on /status so an aggregator (the crawler)
	// can sum across the fleet and page when a single provider's
	// counter spikes — that pattern is the canonical signature of
	// either a credentials drift (OpenBao out of sync with the
	// provider dashboard) or an account-level block (server-side
	// rejection of valid creds, e.g. the IPVanish lockout we hit on
	// 2026-05-28). Distinct from "Connect failures" because tunnel-
	// build failures are noisy (transient network), whereas auth
	// failures are nearly always operator-actionable.
	authFailuresTotal     int
	lastAuthFailureAt     time.Time
	lastAuthFailureReason string
	// authHoldUntil is when the auth-failure hold ends (zero = none).
	authHoldUntil time.Time

	// accountID/accountSource identify which provider account this pod
	// selected at boot (accounts.Select) and where it came from
	// ("dir" | "env" | "legacy"). The ID is an operator label, never a
	// secret — exposing it on /status is what lets an operator see at a
	// glance which pods ride which account mid-migration and after a
	// multi-account split.
	accountID     string
	accountSource string

	// fleetSlot is this pod's fleet-global region-preference slot
	// (nil when the preference is disabled). preferredCountry is the
	// ISO code the preference walk chose for the CURRENT tunnel (""
	// when the random fallback won); currentCountry is the best-effort
	// ISO mapping of current_location. Together they let an operator
	// check the fleet's country spread with one /status sweep.
	fleetSlot        *int
	preferredCountry string
	currentCountry   string
}

// RotationRecord is the JSON shape under `last_rotation` in /status.
// Populated by RecordRotation after a rotation completes (success or
// surrender).
type RotationRecord struct {
	CompletedAt     string `json:"completed_at"`
	DurationSeconds int    `json:"duration_seconds"`
	Outcome         string `json:"outcome"` // "success" or "failed"
	PreviousExitIP  string `json:"previous_exit_ip,omitempty"`
	NewExitIP       string `json:"new_exit_ip,omitempty"`
}

// NewStateTracker initializes a tracker in StateBooting, parking the
// per-pod provider name so the /status JSON can echo it from t=0.
func NewStateTracker(provider string) *StateTracker {
	return &StateTracker{state: StateBooting, provider: provider}
}

func (s *StateTracker) Set(state State) {
	now := time.Now().UTC()
	s.mu.Lock()
	s.state = state
	if state == StateReady {
		if s.loggedInAt.IsZero() {
			s.loggedInAt = now
		}
		s.lastReadyAt = now
	}
	sighting := s.takeSighting()
	s.mu.Unlock()

	if sighting != nil {
		sighting()
	}
}

func (s *StateTracker) Get() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state
}

// LastReadyAt is the wall-clock time the pod was last in StateReady.
// Returns the zero Time if it has never been Ready. Used by
// livezHandler to gate the "wedged for too long" check.
func (s *StateTracker) LastReadyAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastReadyAt
}

// SetAccount records the boot-selected account identity for /status.
func (s *StateTracker) SetAccount(id, source string) {
	s.mu.Lock()
	s.accountID = id
	s.accountSource = source
	s.mu.Unlock()
}

// SetFleetSlot records the region-preference fleet slot for /status.
func (s *StateTracker) SetFleetSlot(slot int) {
	s.mu.Lock()
	s.fleetSlot = &slot
	s.mu.Unlock()
}

// RecordCountry records the preference outcome for the current tunnel:
// preferred is the walk's choice ("" when the random fallback won),
// current the best-effort ISO mapping of the connected location.
func (s *StateTracker) RecordCountry(preferred, current string) {
	s.mu.Lock()
	s.preferredCountry = preferred
	s.currentCountry = current
	s.mu.Unlock()
}

// RecordBootLoginJitter records the actual random duration slept before
// the first Login() call. Exposed in /status as
// boot_login_jitter_actual_seconds so operators can verify the fleet's
// jitter spread (Decision 9: per-provider configurable boot jitter).
func (s *StateTracker) RecordBootLoginJitter(d time.Duration) {
	s.mu.Lock()
	s.bootLoginJitterActual = d
	s.mu.Unlock()
}

// takeSighting reports the sighting listener when the current tunnel is
// Ready with a verified exit and has not been announced yet, and marks
// it announced. Callers hold the write lock and invoke the listener
// after releasing it.
func (s *StateTracker) takeSighting() SightingListener {
	if s.state != StateReady || !s.exitVerified || s.currentExitIP == "" || s.announcedTunnel == s.tunnelUps {
		return nil
	}
	s.announcedTunnel = s.tunnelUps
	return s.sightingListener
}

// SetSightingListener registers the callback fired once per tunnel when
// it is Ready with a verified exit. Setting nil clears it.
func (s *StateTracker) SetSightingListener(fn SightingListener) {
	s.mu.Lock()
	s.sightingListener = fn
	s.mu.Unlock()
}

// RecordTunnelUp captures the location + exit IP of a freshly-established
// tunnel and starts the tunnel_age_seconds clock. Called once Connect()
// reports the tunnel is up (Connecting → Ready transition).
//
// If a TunnelUpListener has been registered via SetTunnelUpListener, it's
// invoked with the new exit IP AFTER the tracker's internal state is
// updated (and outside the lock so the listener can call back into the
// tracker if needed). Used to fire xDS pushes on every tunnel-up.
//
// The exit recorded this way is unverified: see RecordTunnelExit for a
// tunnel whose exit the egress probe has seen.
func (s *StateTracker) RecordTunnelUp(location, exitIP string) {
	s.RecordTunnelExit(location, tunnelExit{IP: exitIP})
}

// RecordTunnelExit is RecordTunnelUp with what is known of the exit:
// whether the egress probe verified it, and the address the provider's
// client reported.
func (s *StateTracker) RecordTunnelExit(location string, exit tunnelExit) {
	s.mu.Lock()
	s.currentLocation = location
	s.currentExitIP = exit.IP
	s.exitVerified = exit.Verified && exit.IP != ""
	s.reportedExitIP = exit.Reported
	s.currentExitIP6 = ""
	s.tunnelConnectedAt = time.Now().UTC()
	s.tunnelUps++
	listener := s.tunnelUpListener
	s.mu.Unlock()

	if listener != nil {
		listener(exit.IP)
	}
}

// ExitVerified reports whether the current tunnel's exit is the address
// the egress probe saw.
func (s *StateTracker) ExitVerified() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.exitVerified
}

// TunnelUpCount returns how many tunnels this process has brought up;
// it identifies the current one.
func (s *StateTracker) TunnelUpCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnelUps
}

// BackfillExitIP records ip, an address the egress probe saw after the
// tunnel came up, as the exit of tunnel number gen when that tunnel is
// still the current one and its exit is not verified yet. A verified ip
// (checked against the pre-VPN address) replaces a provisional exit the
// provider's client reported; an unverified one only fills an exit that
// is still unknown. The tunnel-up listener hears a changed address like
// in RecordTunnelUp (proxy header), and the sighting listener the first
// verified exit of a Ready tunnel (tunnel_up event). Reports the
// tunnel's location and whether ip was recorded.
func (s *StateTracker) BackfillExitIP(gen uint64, ip string, verified bool) (string, bool) {
	s.mu.Lock()
	if s.tunnelUps != gen || s.exitVerified || ip == "" || (s.currentExitIP != "" && !verified) {
		s.mu.Unlock()
		return "", false
	}
	changed := s.currentExitIP != ip
	s.currentExitIP = ip
	s.exitVerified = verified
	location := s.currentLocation
	listener := s.tunnelUpListener
	sighting := s.takeSighting()
	s.mu.Unlock()

	if changed && listener != nil {
		listener(ip)
	}
	if sighting != nil {
		sighting()
	}
	return location, true
}

// RecordExitIP6 records ip as the IPv6 exit of tunnel number gen when
// that tunnel is still the current one, and reports whether it did.
func (s *StateTracker) RecordExitIP6(gen uint64, ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnelUps != gen || ip == "" {
		return false
	}
	s.currentExitIP6 = ip
	return true
}

// MarkTunnelDead moves tunnel number gen from Ready to Failed when it is
// still the current tunnel and its exit is still not verified, so the
// watchdog replaces it. Reports the tunnel's location and whether the
// state changed; a rotation or reconnect in flight is left alone.
func (s *StateTracker) MarkTunnelDead(gen uint64) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnelUps != gen || s.exitVerified || s.state != StateReady {
		return "", false
	}
	s.state = StateFailed
	return s.currentLocation, true
}

// SetTunnelUpListener registers a callback fired on every RecordTunnelUp
// (initial connect, watchdog reconnect, rotation success). Production
// wires this to proxy.Server.SetExitIP so the in-process CONNECT proxy
// emits the fresh exit IP in its `x-tundler-exit-ip` response header.
//
// Safe to call concurrently with RecordTunnelUp. Setting nil clears the
// listener.
func (s *StateTracker) SetTunnelUpListener(fn TunnelUpListener) {
	s.mu.Lock()
	s.tunnelUpListener = fn
	s.mu.Unlock()
}

// SnapshotCurrentExitIP returns the exit IP recorded by the last
// RecordTunnelUp. Used by the rotator to capture previous_exit_ip
// before the new Connect overwrites it.
func (s *StateTracker) SnapshotCurrentExitIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentExitIP
}

// RecordRotation increments rotation_count_total and stamps the
// last_rotation field of the /status JSON. Called once a rotation
// completes (success or surrender). duration is the wall-clock time the
// rotation took (Draining → Ready or Failed).
func (s *StateTracker) RecordRotation(previousExitIP, newExitIP, outcome string, duration time.Duration) {
	s.mu.Lock()
	s.rotationCountTotal++
	s.lastRotation = &RotationRecord{
		CompletedAt:     time.Now().UTC().Format(time.RFC3339),
		DurationSeconds: int(duration.Round(time.Second).Seconds()),
		Outcome:         outcome,
		PreviousExitIP:  previousExitIP,
		NewExitIP:       newExitIP,
	}
	s.mu.Unlock()
}

// RecordConnectAttempt bumps connections_total. Called right before every
// provider.Connect() and provider.Login() the process makes, success or
// not, so the counter is the account's connection load as the provider
// sees it, not the number of rotations that happened to succeed.
func (s *StateTracker) RecordConnectAttempt() {
	s.mu.Lock()
	s.connectionsTotal++
	s.mu.Unlock()
}

// RecordNextRotation stamps the wall-clock time the rotator's timer is
// next set to fire. Called by the rotator goroutine when it arms the
// initial timer and after each Reset, so /status can report
// next_rotation_in_seconds.
func (s *StateTracker) RecordNextRotation(at time.Time) {
	s.mu.Lock()
	s.nextRotationAt = at
	s.mu.Unlock()
}

// Snapshot returns a copy of the tracker's state as the JSON-serializable
// shape /status emits.
func (s *StateTracker) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := Snapshot{
		State:                        s.state,
		Provider:                     s.provider,
		AccountID:                    s.accountID,
		AccountSource:                s.accountSource,
		FleetSlot:                    s.fleetSlot,
		PreferredCountry:             s.preferredCountry,
		CurrentCountry:               s.currentCountry,
		CurrentLocation:              s.currentLocation,
		CurrentExitIP:                s.currentExitIP,
		CurrentExitVerified:          s.exitVerified,
		ReportedExitIP:               s.reportedExitIP,
		CurrentExitIP6:               s.currentExitIP6,
		RotationCountTotal:           s.rotationCountTotal,
		ConnectionsTotal:             s.connectionsTotal,
		LastRotation:                 s.lastRotation,
		BootLoginJitterActualSeconds: int(s.bootLoginJitterActual.Round(time.Second).Seconds()),
		AuthFailuresTotal:            s.authFailuresTotal,
		LastAuthFailureReason:        s.lastAuthFailureReason,
	}
	if !s.loggedInAt.IsZero() {
		snap.LoggedInAt = s.loggedInAt.Format(time.RFC3339)
	}
	if !s.tunnelConnectedAt.IsZero() {
		snap.TunnelAgeSeconds = int(time.Since(s.tunnelConnectedAt).Round(time.Second).Seconds())
	}
	if !s.lastAuthFailureAt.IsZero() {
		snap.LastAuthFailureAt = s.lastAuthFailureAt.Format(time.RFC3339)
	}
	if !s.authHoldUntil.IsZero() && s.authHoldUntil.After(time.Now()) {
		snap.AuthHoldUntil = s.authHoldUntil.UTC().Format(time.RFC3339)
	}
	if !s.nextRotationAt.IsZero() {
		if remaining := time.Until(s.nextRotationAt); remaining > 0 {
			snap.NextRotationInSeconds = int(remaining.Round(time.Second).Seconds())
		}
	}
	return snap
}

// SetAuthHold records when the auth-failure hold ends (zero clears).
func (s *StateTracker) SetAuthHold(until time.Time) {
	s.mu.Lock()
	s.authHoldUntil = until
	s.mu.Unlock()
}

// RecordAuthFailure bumps the auth-failure counter and stamps a
// human-readable reason. Called from the Login-failure path; surfaces
// on /status as auth_failures_total / last_auth_failure_at /
// last_auth_failure_reason so an external aggregator can alert on
// per-provider spikes. Reason is truncated to 256 bytes to keep
// /status payloads bounded under pathological error strings.
func (s *StateTracker) RecordAuthFailure(reason string) {
	if len(reason) > 256 {
		reason = reason[:256]
	}
	s.mu.Lock()
	s.authFailuresTotal++
	s.lastAuthFailureAt = time.Now().UTC()
	s.lastAuthFailureReason = reason
	s.mu.Unlock()
}

// Snapshot is the JSON shape returned by /status. Field tags +
// omitempty rules: a slot consumer (crawler / leak detector) reads
// these to introspect the tunnel's current state.
type Snapshot struct {
	State    State  `json:"state"`
	Provider string `json:"provider"`
	// AccountID/AccountSource: which provider account this pod selected
	// at boot (an operator label, not a secret) and where the loader
	// found it ("dir" = accounts directory, "env" = local-dev env,
	// "legacy" = deprecated pre-accounts env vars).
	AccountID     string `json:"account_id,omitempty"`
	AccountSource string `json:"account_source,omitempty"`
	// FleetSlot is the region-preference slot (absent when disabled).
	// PreferredCountry is the preference walk's ISO pick for the current
	// tunnel ("" / absent when the random fallback won); CurrentCountry
	// is the best-effort ISO mapping of CurrentLocation.
	FleetSlot        *int   `json:"fleet_slot,omitempty"`
	PreferredCountry string `json:"preferred_country,omitempty"`
	CurrentCountry   string `json:"current_country,omitempty"`
	CurrentLocation  string `json:"current_location,omitempty"`
	CurrentExitIP    string `json:"current_exit_ip,omitempty"`
	// CurrentExitVerified is true when CurrentExitIP is the address the
	// egress probe saw from outside, checked against the pre-VPN one;
	// false while it is only what the provider's client reported.
	// ReportedExitIP is that reported address, absent when the client
	// reports none.
	CurrentExitVerified bool   `json:"current_exit_verified"`
	ReportedExitIP      string `json:"reported_exit_ip,omitempty"`
	// CurrentExitIP6 is the address an IPv6-only endpoint saw through
	// the tunnel, absent when the tunnel carries no IPv6.
	CurrentExitIP6        string `json:"current_exit_ip6,omitempty"`
	TunnelAgeSeconds      int    `json:"tunnel_age_seconds"`
	NextRotationInSeconds int    `json:"next_rotation_in_seconds"`
	RotationCountTotal    int    `json:"rotation_count_total"`
	// ConnectionsTotal is every connect/login attempt since boot, the unit a
	// VPN provider meters per account (see RecordConnectAttempt).
	ConnectionsTotal             int             `json:"connections_total"`
	LoggedInAt                   string          `json:"logged_in_at,omitempty"`
	BootLoginJitterActualSeconds int             `json:"boot_login_jitter_actual_seconds"`
	LastRotation                 *RotationRecord `json:"last_rotation,omitempty"`
	// AuthFailuresTotal is the count of Login() rejections observed
	// since this process started. Always present (zero-valued at
	// boot) so an aggregator can poll without conditional branches.
	AuthFailuresTotal     int    `json:"auth_failures_total"`
	LastAuthFailureAt     string `json:"last_auth_failure_at,omitempty"`
	LastAuthFailureReason string `json:"last_auth_failure_reason,omitempty"`
	// AuthHoldUntil is when the auth-failure hold on connects ends
	// (absent when no hold is active).
	AuthHoldUntil string `json:"auth_hold_until,omitempty"`
}
