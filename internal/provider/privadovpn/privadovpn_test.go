package privadovpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

const vendorConfig = `client
dev tun
proto udp
remote ams-030.vpn.privado.io 1194
resolv-retry infinite
nobind
persist-key
persist-tun
persist-remote-ip

tls-client

#block-outside-dns
route-ipv6 ::/0
route 0.0.0.0 0.0.0.0 vpn_gateway
route-delay 3

auth SHA256
cipher AES-256-CBC
tls-cipher TLS-DHE-RSA-WITH-AES-256-CBC-SHA

remote-cert-tls server
auth-user-pass
verb 3

<ca>
-----BEGIN CERTIFICATE-----
route should stay inside the block
-----END CERTIFICATE-----
</ca>
`

func TestOpenVPNConfig(t *testing.T) {
	out, err := openVPNConfig([]byte(vendorConfig), "/run/privadovpn/x/mgmt.sock")
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(out)
	for _, kept := range []string{
		"remote ams-030.vpn.privado.io 1194",
		"proto udp",
		"cipher AES-256-CBC",
		"remote-cert-tls server",
		"route should stay inside the block",
	} {
		if !strings.Contains(cfg, kept) {
			t.Errorf("config lost %q", kept)
		}
	}
	for _, line := range strings.Split(cfg, "\n") {
		for _, dropped := range []string{"route-ipv6 ::/0", "route 0.0.0.0", "route-delay", "verb 3", "dev tun"} {
			if strings.TrimSpace(line) == dropped || strings.HasPrefix(strings.TrimSpace(line), dropped+" ") {
				// "dev tun" must not survive, "dev tun-privado" is ours.
				if dropped == "dev tun" && strings.HasPrefix(strings.TrimSpace(line), "dev "+tunnelInterface) {
					continue
				}
				t.Errorf("config kept the vendor directive %q", line)
			}
		}
	}
	for _, ours := range []string{
		"dev " + tunnelInterface,
		"redirect-gateway def1",
		"data-ciphers-fallback AES-256-CBC",
		`management "/run/privadovpn/x/mgmt.sock" unix`,
		"tun-mtu 1320",
	} {
		if !strings.Contains(cfg, ours) {
			t.Errorf("config misses %q", ours)
		}
	}
	// The vendor's auth-user-pass is replaced by the runner's own.
	if n := strings.Count(cfg, "auth-user-pass"); n != 1 {
		t.Errorf("auth-user-pass appears %d times, want 1", n)
	}
	if _, err := openVPNConfig([]byte("client\n"), "/run/privadovpn/x/mgmt.sock"); err == nil {
		t.Error("a config without a remote was accepted")
	}
}

func TestLocationsAndCandidates(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{
		"ams-030.default.ovpn", "ams-031.default.ovpn", "ams-032.default.ovpn",
		"ams-030.tcp-scramble.ovpn", // needs a patched OpenVPN: ignored
		"lax-001.default.ovpn",
		"xyz-001.default.ovpn", // a city the table does not know
		"README.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(vendorConfig), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configDir = dir
	serverCache = nil

	got := PrivadoVPN{}.Locations(t.Context())
	want := []string{"nl-ams", "us-lax", "xyz"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Locations = %v, want %v", got, want)
	}

	servers, err := loadServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 5 {
		t.Fatalf("loaded %d servers, want 5 (the scramble variant and the README are skipped)", len(servers))
	}
	ams := candidates(servers, "nl-ams")
	if len(ams) != serversPerConnect {
		t.Errorf("nl-ams gave %d candidates, want %d", len(ams), serversPerConnect)
	}
	for _, s := range ams {
		if s.City != "ams" {
			t.Errorf("candidate of another city: %+v", s)
		}
	}
	if c := candidates(servers, "xyz"); len(c) != 1 || c[0].City != "xyz" {
		t.Errorf("bare city code not resolved: %+v", c)
	}
	if c := candidates(servers, "fr-cdg"); len(c) != 0 {
		t.Errorf("a city without config gave candidates: %+v", c)
	}
}

// Every known city must map to its country for the region walk.
func TestCityCountriesAreCountries(t *testing.T) {
	for city, cc := range cityCountry {
		got, ok := geo.GuessAlpha2(locationOf(city))
		if !ok || !strings.EqualFold(got, cc) {
			t.Errorf("GuessAlpha2(%q) = %q, %v; want %q", locationOf(city), got, ok, cc)
		}
		if cityOf(locationOf(city)) != city {
			t.Errorf("cityOf(locationOf(%q)) = %q", city, cityOf(locationOf(city)))
		}
	}
}
