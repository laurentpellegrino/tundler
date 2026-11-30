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
	if !isCredentialRejection("User not found or credentials are invalid") {
		t.Error("a refused login not recognised")
	}
	if isCredentialRejection("Failed to log in: could not resolve host") {
		t.Error("a network fault read as a refused login")
	}
}

func TestRedact(t *testing.T) {
	got := redact("Logged in as someone@example.com", "someone@example.com")
	if got != "Logged in as <account>" {
		t.Errorf("redact = %q", got)
	}
}
