package trustzone

import (
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

func TestOpenVPNConfig(t *testing.T) {
	s, ok := find("us-east")
	if !ok {
		t.Fatal("us-east not found")
	}
	for _, proto := range []string{"udp", "tcp"} {
		out, err := openVPNConfig(s, proto, "/run/trustzone/x/mgmt.sock")
		if err != nil {
			t.Fatal(err)
		}
		cfg := string(out)
		for _, want := range []string{
			"proto " + proto,
			"remote us-east.trust.zone 443",
			`verify-x509-name "*.trust.zone" name`,
			"ca /etc/ssl/certs/ca-certificates.crt",
			"data-ciphers-fallback AES-256-CBC",
			"auth SHA512",
			"dev " + tunnelInterface,
			"redirect-gateway def1",
			`management "/run/trustzone/x/mgmt.sock" unix`,
		} {
			if !strings.Contains(cfg, want) {
				t.Errorf("%s config misses %q", proto, want)
			}
		}
		if n := strings.Count(cfg, "auth-user-pass"); n != 1 {
			t.Errorf("auth-user-pass appears %d times, want 1", n)
		}
	}
	if _, err := openVPNConfig(s, "sctp", "/run/trustzone/x/mgmt.sock"); err == nil {
		t.Error("an unknown transport was accepted")
	}
	if len(tunnelInterface) > 15 {
		t.Errorf("interface name %q is longer than the kernel allows", tunnelInterface)
	}
}

// Every location must resolve back to its server and map to a country
// for the region walk.
func TestLocations(t *testing.T) {
	locations := TrustZone{}.Locations(t.Context())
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
	if code, _ := geo.GuessAlpha2("uk-man"); code != "GB" {
		t.Errorf("uk-man maps to %q, want GB", code)
	}
	if _, ok := find("zz"); ok {
		t.Error("an unknown location was found")
	}
}
