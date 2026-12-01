package urnetwork

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeVendor is a stand-in for the vendor's API holding a list of
// proxies.
type fakeVendor struct {
	t       *testing.T
	proxies []map[string]any
	creates int
	// Countries with no exit to give, besides "zz" which never has one.
	dry      map[string]bool
	removes  int
	rotates  int
	rotateAs map[string]any // the `error` of the next rotate, if any
	refuse   bool
}

func (f *fakeVendor) server() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.refuse || r.Header.Get("Authorization") != "Bearer the-key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var out any
		switch r.URL.Path {
		case "/network/proxies":
			out = map[string]any{"clients": f.proxies}
		case "/network/auth-client":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			cfg, _ := in["proxy_config"].(map[string]any)
			if cfg == nil || cfg["unique_exit"] != true || cfg["unique_exit_replace"] != "manual" {
				f.t.Errorf("create did not ask for a manual unique exit: %v", in)
			}
			state, _ := cfg["initial_device_state"].(map[string]any)
			country, _ := state["country_code"].(string)
			if country == "zz" || f.dry[country] {
				out = map[string]any{"error": map[string]any{"no_unique_supply": true, "message": "nothing there"}}
				break
			}
			f.creates++
			id := fmt.Sprintf("c-%d", f.creates)
			pc := map[string]any{"https_proxy_url": "https://token" + id + ".proxy.example.net:7149", "exit": map[string]any{"exit_id": "e-" + id, "country_code": country}}
			f.proxies = append(f.proxies, map[string]any{"client_id": id, "description": in["description"], "proxy_client": pc})
			out = map[string]any{"client_id": id, "proxy_config_result": pc}
		case "/network/remove-client":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			var kept []map[string]any
			for _, p := range f.proxies {
				if p["client_id"] != in["client_id"] {
					kept = append(kept, p)
				}
			}
			f.proxies = kept
			f.removes++
			out = map[string]any{}
		case "/network/provider-locations":
			out = map[string]any{"locations": []map[string]any{
				{"location_type": "country", "country_code": "US", "provider_count": 900},
				{"location_type": "country", "country_code": "de", "provider_count": 40},
				{"location_type": "country", "country_code": "is", "provider_count": 2},
				{"location_type": "city", "country_code": "fr", "provider_count": 500},
			}}
		case "/network/proxy/rotate-exit":
			f.rotates++
			if f.rotateAs != nil {
				out = map[string]any{"error": f.rotateAs}
			} else {
				out = map[string]any{"exit": map[string]any{"exit_id": "e2", "country_code": "de", "city": "Berlin"}}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
}

func TestPlaceMakesMovesAndReplacesThePodsProxy(t *testing.T) {
	t.Setenv("POD_NAME", "tunnel-urnetwork-3")
	f := &fakeVendor{t: t, proxies: []map[string]any{
		{"client_id": "c-other", "description": "tundler tunnel-urnetwork-2", "proxy_client": map[string]any{"https_proxy_url": "https://othertoken.proxy.example.net:7149"}},
	}}
	ts := f.server()
	defer ts.Close()
	a := newAPI("the-key")
	a.base = ts.URL
	ctx := t.Context()

	if p, err := findOwn(ctx, a); err != nil || p != nil {
		t.Fatalf("a new pod found a proxy: %+v, %v", p, err)
	}
	// First connect: a proxy is made in the country.
	p, err := place(ctx, a, nil, false, "us")
	if err != nil || p.ClientID != "c-1" || f.creates != 1 {
		t.Fatalf("first place: %+v, %v, %d creates", p, err, f.creates)
	}
	// A restart of the pod finds it again, and a first connect there
	// keeps its exit.
	found, err := findOwn(ctx, a)
	if err != nil || found == nil || found.ClientID != "c-1" {
		t.Fatalf("restart: %+v, %v", found, err)
	}
	if same, err := place(ctx, a, found, false, "US"); err != nil || same.ClientID != "c-1" || f.rotates != 0 || f.creates != 1 {
		t.Errorf("reuse: %+v, %v, %d rotates, %d creates", same, err, f.rotates, f.creates)
	}
	// A rotation within the country moves the exit and keeps the proxy.
	moved, err := place(ctx, a, found, true, "us")
	if err != nil || moved.ClientID != "c-1" || moved.Exit.ID != "e2" || f.rotates != 1 {
		t.Errorf("rotation: %+v, %v, %d rotates", moved, err, f.rotates)
	}
	// A rotation to another country replaces the proxy.
	moved.Exit.Country = "us"
	other, err := place(ctx, a, moved, true, "de")
	if err != nil || other.ClientID != "c-2" || f.removes != 1 {
		t.Errorf("replace: %+v, %v, %d removes", other, err, f.removes)
	}
	// A country with nothing to give leaves the pod on the proxy it has.
	kept, err := place(ctx, a, other, true, "zz")
	if !errors.Is(err, errNoSupply) || kept.ClientID != "c-2" || f.removes != 1 {
		t.Errorf("no supply: %+v, %v, %d removes", kept, err, f.removes)
	}
	if left, _ := a.proxies(ctx); len(left) != 2 {
		t.Errorf("%d proxies left at the vendor, want this pod's and the other pod's", len(left))
	}
}

func TestSettleFindsAnExitWhenTheCountryAskedHasNone(t *testing.T) {
	t.Setenv("POD_NAME", "tunnel-urnetwork-3")
	f := &fakeVendor{t: t, dry: map[string]bool{}}
	ts := f.server()
	defer ts.Close()
	a := newAPI("the-key")
	a.base = ts.URL
	ctx := t.Context()

	// A pod with no proxy yet: one is made in the largest country.
	p, country, err := settle(ctx, a, nil, false, "zz")
	if err != nil || country != "us" || p == nil || p.ClientID != "c-1" {
		t.Fatalf("first connect: %+v in %q, %v", p, country, err)
	}
	// Its proxy is in "us" and has been used: asked for a dry country, it
	// moves to another exit where it is (the fake's rotate answers "de",
	// the country is what matters here).
	p.Exit.Country = "us"
	moved, country, err := settle(ctx, a, p, true, "zz")
	if err != nil || country != "us" || moved.ClientID != "c-1" || f.rotates != 1 || f.creates != 1 {
		t.Fatalf("move within the country: %+v in %q, %v, %d rotates, %d creates", moved, country, err, f.rotates, f.creates)
	}
	// A proxy elsewhere, and the vendor refuses to move it (asked too
	// soon): it is made anew in the largest country.
	moved.Exit.Country = "de"
	f.rotateAs = map[string]any{"rate_limited": true, "message": "once a minute"}
	anew, country, err := settle(ctx, a, moved, true, "zz")
	if err != nil || country != "us" || anew.ClientID != "c-2" || f.removes != 1 {
		t.Fatalf("made anew: %+v in %q, %v, %d removes", anew, country, err, f.removes)
	}
	// Nothing anywhere: the pod keeps the proxy it has, exit unchanged.
	anew.Exit.Country = "de"
	f.dry["us"] = true
	kept, country, err := settle(ctx, a, anew, true, "zz")
	if err != nil || country != "de" || kept.ClientID != "c-2" || f.removes != 1 || f.creates != 2 {
		t.Fatalf("kept: %+v in %q, %v, %d removes, %d creates", kept, country, err, f.removes, f.creates)
	}
	// Nothing anywhere and no proxy: the vendor's refusal comes out.
	if _, _, err := settle(ctx, a, nil, false, "zz"); !errors.Is(err, errNoSupply) {
		t.Errorf("no proxy and nothing to give: %v", err)
	}
	// A refused key is never papered over.
	f.refuse = true
	if _, _, err := settle(ctx, a, kept, true, "fr"); !errors.Is(err, errKeyRefused) {
		t.Errorf("refused key: %v", err)
	}
}

func TestCountriesKeepsThoseWithEnoughProviders(t *testing.T) {
	f := &fakeVendor{t: t}
	ts := f.server()
	defer ts.Close()
	a := newAPI("the-key")
	a.base = ts.URL
	got, err := a.countries(t.Context(), minProviders)
	if err != nil || len(got) != 2 || got[0] != "de" || got[1] != "us" {
		t.Errorf("countries = %v, %v; want de and us (lower case, cities and thin countries left out)", got, err)
	}
}

func TestRotateAndItsRefusals(t *testing.T) {
	f := &fakeVendor{t: t}
	ts := f.server()
	defer ts.Close()
	a := newAPI("the-key")
	a.base = ts.URL

	e, err := a.rotate(t.Context(), "c-new")
	if err != nil || e == nil || e.ID != "e2" {
		t.Fatalf("rotate = %+v, %v", e, err)
	}
	f.rotateAs = map[string]any{"rate_limited": true, "message": "once a minute"}
	if _, err := a.rotate(t.Context(), "c-new"); !errors.Is(err, errRateLimited) {
		t.Errorf("rate limit: %v", err)
	}
	f.rotateAs = map[string]any{"no_unique_supply": true, "message": "nothing else"}
	if _, err := a.rotate(t.Context(), "c-new"); !errors.Is(err, errNoSupply) {
		t.Errorf("no supply: %v", err)
	}
	f.refuse = true
	if _, err := a.rotate(t.Context(), "c-new"); !errors.Is(err, errKeyRefused) {
		t.Errorf("refused key: %v", err)
	}
}
