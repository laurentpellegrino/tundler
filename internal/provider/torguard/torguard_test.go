package torguard

import (
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

func TestOpenVPNConfig(t *testing.T) {
	s, ok := find("us-new-york")
	if !ok {
		t.Fatal("us-new-york not found")
	}
	for _, proto := range []string{"udp", "tcp"} {
		out, err := openVPNConfig(s, proto, "/run/torguard/x/mgmt.sock")
		if err != nil {
			t.Fatal(err)
		}
		cfg := string(out)
		for _, want := range []string{
			"proto " + proto,
			"remote us-ny.torguard.com 1195",
			"-----BEGIN CERTIFICATE-----",
			"-----BEGIN OpenVPN Static key V1-----",
			"key-direction 1",
			"data-ciphers AES-256-GCM:AES-128-GCM",
			"dev " + tunnelInterface,
			"redirect-gateway def1",
			"tun-mtu 1320",
			`management "/run/torguard/x/mgmt.sock" unix`,
		} {
			if !strings.Contains(cfg, want) {
				t.Errorf("%s config misses %q", proto, want)
			}
		}
		// The vendor's larger packet sizes must not survive next to ours.
		for _, gone := range []string{"tun-mtu 1500", "mssfix 1450", "ncp-disable", "update-resolv-conf", "script-security"} {
			if strings.Contains(cfg, gone) {
				t.Errorf("%s config kept %q", proto, gone)
			}
		}
		// Only UDP needs to tell the server that the tunnel is going away.
		if got := strings.Contains(cfg, "explicit-exit-notify"); got != (proto == "udp") {
			t.Errorf("%s config: explicit-exit-notify present = %v", proto, got)
		}
		if n := strings.Count(cfg, "auth-user-pass"); n != 1 {
			t.Errorf("auth-user-pass appears %d times, want 1", n)
		}
	}
	if _, err := openVPNConfig(s, "sctp", "/run/torguard/x/mgmt.sock"); err == nil {
		t.Error("an unknown transport was accepted")
	}
	if len(tunnelInterface) > 15 {
		t.Errorf("interface name %q is longer than the kernel allows", tunnelInterface)
	}
}

// Every location must resolve back to its server and map to a country
// for the region walk.
func TestLocations(t *testing.T) {
	locations := TorGuard{}.Locations(t.Context())
	if len(locations) != len(servers) {
		t.Fatalf("%d locations for %d servers", len(locations), len(servers))
	}
	seen := map[string]bool{}
	for _, l := range locations {
		if seen[l] {
			t.Errorf("location %q listed twice", l)
		}
		seen[l] = true
		if s, ok := find(l); !ok || s.location() != l {
			t.Errorf("find(%q) = %+v, %v", l, s, ok)
		}
		if _, ok := geo.GuessAlpha2(l); !ok {
			t.Errorf("location %q maps to no country", l)
		}
	}
	if code, _ := geo.GuessAlpha2("gb-london"); code != "GB" {
		t.Errorf("gb-london maps to %q, want GB", code)
	}
	if _, ok := find("zz-nowhere"); ok {
		t.Error("an unknown location was found")
	}
}
