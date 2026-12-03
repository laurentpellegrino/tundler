package main

// IPv6 exit lookup.
//
// The egress probe asks an IPv4-only endpoint, so the exit it verifies is
// the IPv4 one. A tunnel that also carries IPv6 has a second address a
// dual-stack website sees, and for some providers that address changes
// at every connection inside one prefix. This lookup asks an IPv6-only
// endpoint through the same path, once per tunnel, and records the
// answer beside the IPv4 exit. It never changes what a tunnel does: a
// tunnel without IPv6 is the common case and stays as it is.
//
// The answer is checked like the IPv4 one, against what the pod reaches
// before any tunnel is up:
//
//   - the pod had an IPv6 address of its own and the endpoint answered:
//     that answer is the baseline, and a tunnel that returns it is not
//     carrying IPv6 (the traffic leaves through the node), which is
//     logged and never recorded;
//   - the pod had no global IPv6 address at all: there is nothing of ours
//     an answer could be, so any answer is the tunnel's;
//   - the pod had one but the endpoint did not answer: an answer could
//     not be told from a leak, so the lookup stays off for the life of
//     the process.

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// egressCheckURL6 has no IPv4 address: whatever answers it was reached
// over IPv6. Plain text body holding the caller's address.
const egressCheckURL6 = "https://api6.ipify.org"

// exit6PollInterval is how often the lookup checks for a new tunnel, and
// exit6ProbeDelays the waits before each probe of one tunnel: a fresh
// tunnel often needs a moment before IPv6 answers.
const exit6PollInterval = 10 * time.Second

var exit6ProbeDelays = []time.Duration{0, 30 * time.Second, 2 * time.Minute}

// exit6Baseline is what the pod reaches over IPv6 before any tunnel.
type exit6Baseline struct {
	// IP is the pod's own IPv6 address as the endpoint saw it, empty
	// when the pod has none.
	IP string
	// Usable is false when an answer could not be told from a leak.
	Usable bool
}

// parseExit6 returns s as a canonical IPv6 address when it is one that
// can be an exit: a global unicast address that is not IPv4 in disguise.
func parseExit6(s string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return "", false
	}
	return addr.WithZone("").String(), true
}

// hasGlobalIPv6 reports whether one of addrs is an IPv6 address the
// outside world could see.
func hasGlobalIPv6(addrs []net.Addr) bool {
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if _, ok := parseExit6(ipNet.IP.String()); ok {
			return true
		}
	}
	return false
}

// probeEgressIP6 asks the IPv6-only endpoint directly, as the pre-VPN
// baseline must.
func probeEgressIP6(ctx context.Context) (string, error) {
	return probeEgress6Through(ctx, nil)
}

// probeContractEgressIP6 asks it through the path the proxied traffic
// takes: the proxy's upstream dialer for a proxy-chain provider, a plain
// dial otherwise.
func probeContractEgressIP6(ctx context.Context) (string, error) {
	return probeEgress6Through(ctx, contractProbeDialer)
}

func probeEgress6Through(ctx context.Context, dialer func(ctx context.Context, target string) (net.Conn, bool, error)) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, egressProbeTimeout)
	defer cancel()
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
			if dialer != nil {
				if conn, ok, err := dialer(c, addr); ok {
					return conn, err
				}
			}
			var d net.Dialer
			return d.DialContext(c, "tcp6", addr)
		},
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, egressCheckURL6, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ipv6 egress probe: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", err
	}
	ip, ok := parseExit6(string(body))
	if !ok {
		return "", fmt.Errorf("ipv6 egress probe: the answer is not an IPv6 address")
	}
	return ip, nil
}

// baselineExit6 works out the baseline before any tunnel is up.
func baselineExit6(ctx context.Context, probe func(context.Context) (string, error), addrs func() ([]net.Addr, error)) exit6Baseline {
	if ip, err := probe(ctx); err == nil {
		return exit6Baseline{IP: ip, Usable: true}
	}
	own, err := addrs()
	if err != nil || hasGlobalIPv6(own) {
		return exit6Baseline{}
	}
	return exit6Baseline{Usable: true}
}

// runExit6Lookup looks the IPv6 exit of every new Ready tunnel up until
// ctx ends.
func runExit6Lookup(ctx context.Context, state *StateTracker, providerName string, baseline exit6Baseline, probe func(context.Context) (string, error), wait func(context.Context, time.Duration) bool) {
	if !baseline.Usable {
		return
	}
	var done uint64
	for {
		if !wait(ctx, exit6PollInterval) {
			return
		}
		gen := state.TunnelUpCount()
		if gen == done || state.Get() != StateReady {
			continue
		}
		if !lookupExit6(ctx, state, gen, providerName, baseline, probe, wait) {
			return
		}
		done = gen
	}
}

// lookupExit6 probes for tunnel number gen and records what it finds.
// It reports false when ctx ended.
func lookupExit6(ctx context.Context, state *StateTracker, gen uint64, providerName string, baseline exit6Baseline, probe func(context.Context) (string, error), wait func(context.Context, time.Duration) bool) bool {
	for _, d := range exit6ProbeDelays {
		if d > 0 && !wait(ctx, d) {
			return false
		}
		if state.TunnelUpCount() != gen {
			return true // replaced: the next tunnel gets its own lookup
		}
		ip, err := probe(ctx)
		if err != nil {
			continue
		}
		if ip == baseline.IP {
			log.Printf("tundler-tunnel: provider=%s IPv6 traffic leaves through the pod's own address %s, not through the tunnel; no IPv6 exit recorded",
				providerName, ip)
			return true
		}
		if state.RecordExitIP6(gen, ip) {
			log.Printf("tundler-tunnel: provider=%s ipv6 exit ip %s seen from outside", providerName, ip)
		}
		return true
	}
	return true
}

// eventData6 is the event for the current tunnel's IPv6 exit, sent beside
// the one for its IPv4 exit and under the same conditions: a Ready tunnel
// whose IPv4 exit the egress probe verified.
func eventData6(snap Snapshot, providerName, nodeIP, podName string) (map[string]any, bool) {
	if snap.State != StateReady || !snap.CurrentExitVerified || snap.CurrentExitIP6 == "" {
		return nil, false
	}
	return map[string]any{
		"provider_id": providerName,
		"exit_ip":     snap.CurrentExitIP6,
		"state":       string(snap.State),
		"location":    snap.CurrentLocation,
		"node_ip":     nodeIP,
		"pod":         podName,
	}, true
}
