package mysteriumvpn

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

const serverKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const vendorConfig = `[Interface]
PrivateKey = %private_key%
Address = 10.181.0.7, fd00::7/128
DNS = 10.181.0.1
MTU = 1280
PostUp = touch /tmp/owned

[Peer]
PublicKey = ` + serverKey + `
AllowedIPs = 16.0.0.0/4, 8.0.0.0/5, ::/1, 8000::/1
Endpoint = gw.example.net:51820
`

func TestWGConfigKeepsOnlyWhatATunnelNeeds(t *testing.T) {
	out, err := wgConfig(vendorConfig, "the-private-key")
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{
		"PrivateKey = the-private-key",
		"Address = 10.181.0.7/32\n",
		"MTU = 1280",
		"PublicKey = " + serverKey,
		"AllowedIPs = 0.0.0.0/0\n",
		"Endpoint = gw.example.net:51820",
		"PersistentKeepalive = 15",
	} {
		if !strings.Contains(out, kept) {
			t.Errorf("config misses %q:\n%s", kept, out)
		}
	}
	for _, dropped := range []string{"PostUp", "DNS", "fd00", "::/1", "16.0.0.0/4", privateKeyPlaceholder} {
		if strings.Contains(out, dropped) {
			t.Errorf("config kept %q:\n%s", dropped, out)
		}
	}
}

func TestWGConfigRefusesWhatItCannotCheck(t *testing.T) {
	for label, config := range map[string]string{
		"no placeholder":   strings.ReplaceAll(vendorConfig, privateKeyPlaceholder, "x"),
		"no peer key":      strings.ReplaceAll(vendorConfig, "PublicKey = "+serverKey, "PublicKey = short"),
		"endpoint command": strings.ReplaceAll(vendorConfig, "gw.example.net:51820", "gw.example.net:51820; id"),
		"no IPv4 address":  strings.ReplaceAll(vendorConfig, "10.181.0.7, ", ""),
	} {
		if out, err := wgConfig(config, "k"); err == nil {
			t.Errorf("%s: accepted:\n%s", label, out)
		}
	}
}

func TestDeriveKeyIsStablePerPod(t *testing.T) {
	a, err := deriveKey("stored-token", "tunnel-0")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := deriveKey("stored-token", "tunnel-0")
	other, _ := deriveKey("stored-token", "tunnel-1")
	if a != again {
		t.Error("the same pod got two keys")
	}
	if a.Public == other.Public || a.Private == other.Private {
		t.Error("two pods got the same key")
	}
	if !isKey(a.Private) || !isKey(a.Public) || a.Private == a.Public {
		t.Errorf("not a WireGuard key pair: %d and %d characters", len(a.Private), len(a.Public))
	}
}

func TestLocationsNameCountryAndKind(t *testing.T) {
	for location, want := range map[string][2]string{
		"de":         {"de", kindResidential},
		"US-hosting": {"us", kindHosting},
	} {
		country, kind, ok := parseLocation(location)
		if !ok || country != want[0] || kind != want[1] {
			t.Errorf("parseLocation(%q) = %q, %q, %v", location, country, kind, ok)
		}
		if got := locationOf(country, kind); got != strings.ToLower(location) {
			t.Errorf("locationOf(%q, %q) = %q", country, kind, got)
		}
		// The region walk reads the country from the location's name.
		if cc, ok := geo.GuessAlpha2(strings.ToLower(location)); !ok || !strings.EqualFold(cc, want[0]) {
			t.Errorf("GuessAlpha2(%q) = %q, %v", location, cc, ok)
		}
	}
	for _, bad := range []string{"", "deu", "d1", "hosting", "de-berlin"} {
		if _, _, ok := parseLocation(bad); ok {
			t.Errorf("parseLocation(%q) accepted", bad)
		}
	}
}

// fakeVendor stands in for the vendor's API: it accepts one access
// token.
type fakeVendor struct {
	t      *testing.T
	access string
	limit  bool
	status int // forced status for /connection/connect, if set
	got    map[string]any
}

func (f *fakeVendor) server() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+f.access {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/connection/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"countries": []string{"US", "DE", "bad"}})
		case "/connection/connect":
			if f.status != 0 {
				w.WriteHeader(f.status)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&f.got)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "c1", "wg_config": vendorConfig, "exit_ip": "192.0.2.7", "limit_exceeded": f.limit, "country": "DE", "city": "berlin"})
		case "/connection/disconnect":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestAPIReadsTheStoredTokenAgainWhenRefused(t *testing.T) {
	f := &fakeVendor{t: t, access: "access-2"}
	ts := f.server()
	defer ts.Close()
	reloads := 0
	a := newAPI("access-1", func() (string, bool) { reloads++; return "access-2", true })
	a.base = ts.URL
	ctx := t.Context()

	// The seat was renewed since the pod started: the stored token is
	// newer than the one in use.
	countries, err := a.countries(ctx, kindResidential)
	if err != nil || strings.Join(countries, ",") != "de,us" || reloads != 1 {
		t.Fatalf("countries = %v, %v, %d reloads", countries, err, reloads)
	}
	conn, err := a.connect(ctx, "pub", "de", kindHosting, "Test OS")
	if err != nil || conn.ExitIP != "192.0.2.7" || reloads != 1 {
		t.Fatalf("connect = %+v, %v, %d reloads", conn, err, reloads)
	}
	if f.got["country"] != "DE" || f.got["ip_type"] != kindHosting || f.got["public_key"] != "pub" || f.got["os_type"] != clientOSType || f.got["reset_connection"] != true {
		t.Errorf("connect request: %v", f.got)
	}
	if err := a.disconnect(ctx, "pub"); err != nil {
		t.Errorf("disconnect: %v", err)
	}
}

func TestAPIRefusals(t *testing.T) {
	f := &fakeVendor{t: t, access: "access-1"}
	ts := f.server()
	defer ts.Close()
	ctx := t.Context()

	// A token the vendor no longer accepts, and nothing newer stored.
	dead := newAPI("revoked", func() (string, bool) { return "revoked", true })
	dead.base = ts.URL
	if _, err := dead.countries(ctx, kindResidential); !errors.Is(err, errRejected) {
		t.Errorf("revoked token: %v", err)
	}
	a := newAPI("access-1", nil)
	a.base = ts.URL
	f.limit = true
	if _, err := a.connect(ctx, "pub", "de", kindResidential, "Test OS"); !errors.Is(err, errLimit) {
		t.Errorf("device limit: %v", err)
	}
	f.limit, f.status = false, http.StatusPaymentRequired
	if _, err := a.connect(ctx, "pub", "de", kindResidential, "Test OS"); !errors.Is(err, errRejected) {
		t.Errorf("no plan: %v", err)
	}
	f.status = http.StatusTooManyRequests
	if _, err := a.connect(ctx, "pub", "de", kindResidential, "Test OS"); err == nil || errors.Is(err, errRejected) {
		t.Errorf("throttled must fail without being a refusal: %v", err)
	}
}

func TestSeedSurvivesARenewal(t *testing.T) {
	token := func(handle, other string) string {
		claims, _ := json.Marshal(map[string]string{"sessionHandle": handle, "refreshTokenHash1": other})
		return "h." + base64.RawURLEncoding.EncodeToString(claims) + ".s"
	}
	if seedOf(token("session-a", "1")) != seedOf(token("session-a", "2")) {
		t.Error("two tokens of one session gave two seeds")
	}
	if seedOf(token("session-a", "1")) == seedOf(token("session-b", "1")) {
		t.Error("two sessions gave one seed")
	}
	if seedOf("opaque") != "opaque" {
		t.Error("a token of another shape must be its own seed")
	}
}
