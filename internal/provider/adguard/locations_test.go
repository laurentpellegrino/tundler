package adguard

import (
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

const sampleList = "\x1b[1mISO   COUNTRY              CITY                           PING ESTIMATE\x1b[0m\n" +
	"DE    Germany              Frankfurt                      26        \n" +
	"FR    France               Paris                          35        \n" +
	"GB    United Kingdom       London                         58        \n" +
	"US    United States        Miami                          139       \n" +
	"US    United States        New York                       139       \n" +
	"US    United States        Washington, D.C.               152       \n" +
	"\n" +
	"You can connect to a location by running `adguardvpn-cli connect -l 'city, country or ISO code'`\n" +
	"You are using a \x1b[1mFREE\x1b[0m version. Upgrade to get more locations and higher speeds\n"

func TestParseLocations(t *testing.T) {
	locs := parseLocations(sampleList)
	want := []location{
		{"de-frankfurt", "DE", "Germany", "Frankfurt"},
		{"fr-paris", "FR", "France", "Paris"},
		{"gb-london", "GB", "United Kingdom", "London"},
		{"us-miami", "US", "United States", "Miami"},
		{"us-new-york", "US", "United States", "New York"},
		{"us-washington-d-c", "US", "United States", "Washington, D.C."},
	}
	if len(locs) != len(want) {
		t.Fatalf("got %d locations, want %d: %+v", len(locs), len(want), locs)
	}
	for i, w := range want {
		if locs[i] != w {
			t.Errorf("location %d = %+v, want %+v", i, locs[i], w)
		}
	}
}

// Every slug must map to its country for the region walk.
func TestSlugsMapToCountries(t *testing.T) {
	for _, l := range parseLocations(sampleList) {
		code, ok := geo.GuessAlpha2(l.Slug)
		if !ok || code != l.ISO {
			t.Errorf("GuessAlpha2(%q) = %q, %v; want %q", l.Slug, code, ok, l.ISO)
		}
	}
}

func TestParseLocationsIgnoresOtherOutput(t *testing.T) {
	for _, out := range []string{
		"",
		"You are not logged in\nYou can log in by running `adguardvpn-cli login`\n",
		"Failed to get locations: network error\n",
	} {
		if locs := parseLocations(out); len(locs) != 0 {
			t.Errorf("parseLocations(%q) = %+v, want none", out, locs)
		}
	}
}

func TestOutputClassification(t *testing.T) {
	if !notLoggedIn("You are not logged in\nYou can log in by running `adguardvpn-cli login`") {
		t.Error("status output of a logged-out client not recognised")
	}
	if !notLoggedIn("Before connecting to a location, you must log in by running `adguardvpn-cli login`") {
		t.Error("connect output of a logged-out client not recognised")
	}
	if notLoggedIn("VPN is disconnected") {
		t.Error("an idle client read as logged out")
	}
}

func TestDecodeSession(t *testing.T) {
	// "session" split over two lines, as a wrapped base64 would be.
	got, err := decodeSession("c2Vz\nc2lvbg==\n")
	if err != nil || string(got) != "session" {
		t.Errorf("decodeSession = %q, %v", got, err)
	}
	for _, bad := range []string{"", "  \n", "not base64!"} {
		if _, err := decodeSession(bad); err == nil {
			t.Errorf("decodeSession(%q) accepted", bad)
		}
	}
}

func TestSettingsGiveTheCredentialsBeforeTheListenAddress(t *testing.T) {
	// The client refuses a non-local SOCKS address without a password.
	pos := map[string]int{}
	for i, s := range settings() {
		pos[s[0]] = i
	}
	if !(pos["set-socks-username"] < pos["set-socks-host"] && pos["set-socks-password"] < pos["set-socks-host"]) {
		t.Errorf("settings order: %v", pos)
	}
	if len(socksPassword) < 16 {
		t.Errorf("SOCKS password too short: %d characters", len(socksPassword))
	}
}
