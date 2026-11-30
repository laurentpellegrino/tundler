package vyprvpn

import (
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

func TestOpenVPNConfig(t *testing.T) {
	s, ok := find("us-us1")
	if !ok {
		t.Fatal("us-us1 not found")
	}
	out, err := openVPNConfig(s, "/run/vyprvpn/x/mgmt.sock")
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(out)
	for _, want := range []string{
		"remote us1.vyprvpn.com 443",
		"verify-x509-name us1.vyprvpn.com name",
		"cipher AES-256-GCM",
		"-----BEGIN CERTIFICATE-----",
		"dev " + tunnelInterface,
		"redirect-gateway def1",
		`management "/run/vyprvpn/x/mgmt.sock" unix`,
		"tun-mtu 1320",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config misses %q", want)
		}
	}
	if n := strings.Count(cfg, "auth-user-pass"); n != 1 {
		t.Errorf("auth-user-pass appears %d times, want 1", n)
	}
	if _, err := openVPNConfig(s, "bad\"socket"); err == nil {
		t.Error("an unusable socket path was accepted")
	}
}

// Every location must resolve back to its server and map to a country
// for the region walk.
func TestLocations(t *testing.T) {
	locations := VyprVPN{}.Locations(t.Context())
	if len(locations) != len(servers) {
		t.Fatalf("%d locations for %d servers", len(locations), len(servers))
	}
	seen := map[string]bool{}
	for _, l := range locations {
		if seen[l] {
			t.Errorf("location %q listed twice", l)
		}
		seen[l] = true
		s, ok := find(l)
		if !ok || s.location() != l {
			t.Errorf("find(%q) = %+v, %v", l, s, ok)
		}
		// The Marshall Islands are not in the region walk's country
		// table: that location stays connectable, never preferred.
		if _, ok := geo.GuessAlpha2(l); !ok && l != "mh-mh1" {
			t.Errorf("location %q maps to no country", l)
		}
	}
	if s, _ := find("nl-eu1"); s.Host != "eu1" {
		t.Errorf("Amsterdam is %+v, want eu1", s)
	}
	if code, _ := geo.GuessAlpha2("uk-uk1"); code != "GB" {
		t.Errorf("uk-uk1 maps to %q, want GB", code)
	}
	if _, ok := find("zz-zz9"); ok {
		t.Error("an unknown location was found")
	}
}
