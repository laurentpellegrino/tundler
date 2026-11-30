package urnetwork

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// The vendor's public API (its definition is published with its client
// code). An API key goes in as a bearer token.
const apiBase = "https://api.bringyour.com"

var (
	// errKeyRefused is the API refusing the key.
	errKeyRefused = errors.New("the vendor's API refused the key")
	// errRateLimited is a rotation asked too soon or too often: a proxy
	// may move once a minute and a set number of times a day.
	errRateLimited = errors.New("exit rotation is rate limited")
	// errNoSupply is the vendor having no other exit to give in the
	// proxy's location right now.
	errNoSupply = errors.New("no other exit is available")
)

// api is a client of the vendor's API for one account.
type api struct {
	base string
	key  string
	http *http.Client
}

func newAPI(key string) *api {
	return &api{base: apiBase, key: key, http: &http.Client{Timeout: 40 * time.Second}}
}

// exit is where a unique-exit proxy leaves from. The address itself is
// never reported, only its place and an opaque id.
type exit struct {
	ID      string `json:"exit_id"`
	Country string `json:"country_code"`
	City    string `json:"city"`
	State   string `json:"state"`
}

// hostedProxy is one hosted proxy of the account.
type hostedProxy struct {
	ClientID    string
	Description string
	URL         string // https://<token>.<host>:<port>
	Exit        *exit
}

type apiError struct {
	Message         string `json:"message"`
	RateLimited     bool   `json:"rate_limited"`
	NoUniqueSupply  bool   `json:"no_unique_supply"`
	UpgradeRequired bool   `json:"upgrade_required"`
}

func (e *apiError) err() error {
	switch {
	case e == nil:
		return nil
	case e.RateLimited:
		return fmt.Errorf("urnetwork: %w: %s", errRateLimited, e.Message)
	case e.NoUniqueSupply:
		return fmt.Errorf("urnetwork: %w: %s", errNoSupply, e.Message)
	default:
		return errors.New("urnetwork: " + e.Message)
	}
}

// call sends one request. The vendor answers a refusal that has a
// reason with HTTP 200 and an `error` object, which the callers read; a
// 401 or 403 is the key being refused.
func (a *api) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("urnetwork: API %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("urnetwork: %w (HTTP %d on %s)", errKeyRefused, resp.StatusCode, path)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("urnetwork: API %s answered HTTP %d", path, resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("urnetwork: API %s: unreadable answer: %w", path, err)
	}
	return nil
}

// proxyClient is the credential part of a proxy, as the list and the
// create answer both carry it.
type proxyClient struct {
	HTTPSProxyURL string `json:"https_proxy_url"`
	Exit          *exit  `json:"exit"`
}

// proxies lists the account's hosted proxies.
func (a *api) proxies(ctx context.Context) ([]hostedProxy, error) {
	var out struct {
		Clients []struct {
			ClientID    string      `json:"client_id"`
			Description string      `json:"description"`
			ProxyClient proxyClient `json:"proxy_client"`
			Exit        *exit       `json:"exit"`
		} `json:"clients"`
	}
	if err := a.call(ctx, http.MethodGet, "/network/proxies", nil, &out); err != nil {
		return nil, err
	}
	list := make([]hostedProxy, 0, len(out.Clients))
	for _, c := range out.Clients {
		e := c.Exit
		if e == nil {
			e = c.ProxyClient.Exit
		}
		list = append(list, hostedProxy{ClientID: c.ClientID, Description: c.Description, URL: c.ProxyClient.HTTPSProxyURL, Exit: e})
	}
	return list, nil
}

// create makes a hosted proxy with an exit of its own in a country
// (two letters). The exit is kept until rotate moves it ("manual"): it
// must not change behind the runtime's back.
func (a *api) create(ctx context.Context, description, country string) (hostedProxy, error) {
	in := map[string]any{
		"description": description,
		"device_spec": "tundler",
		"proxy_config": map[string]any{
			"unique_exit":          true,
			"unique_exit_replace":  "manual",
			"initial_device_state": map[string]any{"country_code": country},
		},
	}
	var out struct {
		ClientID string `json:"client_id"`
		Result   *struct {
			proxyClient
		} `json:"proxy_config_result"`
		Error *apiError `json:"error"`
	}
	if err := a.call(ctx, http.MethodPost, "/network/auth-client", in, &out); err != nil {
		return hostedProxy{}, err
	}
	if out.Error != nil {
		return hostedProxy{}, out.Error.err()
	}
	if out.Result == nil || out.Result.HTTPSProxyURL == "" || out.ClientID == "" {
		return hostedProxy{}, errors.New("urnetwork: the API created a proxy without an HTTPS URL")
	}
	return hostedProxy{ClientID: out.ClientID, Description: description, URL: out.Result.HTTPSProxyURL, Exit: out.Result.Exit}, nil
}

// rotate moves a unique-exit proxy to another exit. The proxy keeps its
// URL.
func (a *api) rotate(ctx context.Context, clientID string) (*exit, error) {
	var out struct {
		Exit  *exit     `json:"exit"`
		Error *apiError `json:"error"`
	}
	if err := a.call(ctx, http.MethodPost, "/network/proxy/rotate-exit", map[string]string{"client_id": clientID}, &out); err != nil {
		return nil, err
	}
	if out.Error != nil {
		return nil, out.Error.err()
	}
	return out.Exit, nil
}

// remove deletes a hosted proxy: its URL stops working.
func (a *api) remove(ctx context.Context, clientID string) error {
	var out struct {
		Error *apiError `json:"error"`
	}
	if err := a.call(ctx, http.MethodPost, "/network/remove-client", map[string]string{"client_id": clientID}, &out); err != nil {
		return err
	}
	return out.Error.err()
}

// countries lists the countries where members provide, with at least
// min providers each.
func (a *api) countries(ctx context.Context, min int) ([]string, error) {
	var out struct {
		Locations []struct {
			Type      string `json:"location_type"`
			Country   string `json:"country_code"`
			Providers int    `json:"provider_count"`
		} `json:"locations"`
	}
	if err := a.call(ctx, http.MethodGet, "/network/provider-locations", nil, &out); err != nil {
		return nil, err
	}
	var list []string
	for _, l := range out.Locations {
		if l.Type == "country" && len(l.Country) == 2 && l.Providers >= min {
			list = append(list, strings.ToLower(l.Country))
		}
	}
	sort.Strings(list)
	return list, nil
}
