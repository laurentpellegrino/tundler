package mysteriumvpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// The vendor's API, as its own open-source Linux client speaks it.
const (
	apiBase = "https://api.mysteriumvpn.com/api/v1"
	// What the vendor's Linux client sends with a connect.
	clientOSType  = "linux-cli"
	clientVersion = "0.3.2"
)

var (
	// errRejected is the vendor refusing the seat: its access token ran
	// out or was revoked, or the account has no plan.
	errRejected = errors.New("the vendor refused the sign-in")
	// errLimit is the plan's count of simultaneous devices being
	// reached.
	errLimit = errors.New("the plan's device limit is reached")
)

// api is a client of the vendor's API for one signed-in seat.
//
// A seat is a session with two tokens: an access token good for about a
// month, and a refresh token that buys a new pair and is replaced each
// time it is used. Pods only ever hold the access token: were each to
// renew, the first renewal would leave every other pod, and the stored
// seat, with a refresh token the vendor treats as stolen. Renewing is
// done in one place outside the pods, which stores the new access token
// where they read it; an access token already handed out stays valid
// until its own expiry.
type api struct {
	base string
	http *http.Client
	// reload returns the access token as stored now. It is asked when
	// the vendor refuses the one in use: the stored one may be newer.
	reload func() (string, bool)

	mu     sync.Mutex
	access string
}

func newAPI(access string, reload func() (string, bool)) *api {
	return &api{base: apiBase, http: &http.Client{Timeout: 30 * time.Second}, access: access, reload: reload}
}

// send makes one request with the given bearer token and returns the
// status and the body.
func (a *api) send(ctx context.Context, method, path, bearer string, in any) (int, []byte, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("mysteriumvpn: API %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, raw, nil
}

// call makes a signed request. On a 401 the stored access token is read
// again, and the request sent once more if it changed.
func (a *api) call(ctx context.Context, method, path string, in, out any) error {
	for attempt := 0; ; attempt++ {
		a.mu.Lock()
		access := a.access
		a.mu.Unlock()
		status, raw, err := a.send(ctx, method, path, access, in)
		if err != nil {
			return err
		}
		if status == http.StatusUnauthorized && attempt == 0 && a.reload != nil {
			if stored, ok := a.reload(); ok && stored != access {
				a.mu.Lock()
				a.access = stored
				a.mu.Unlock()
				continue
			}
		}
		switch {
		case status == http.StatusUnauthorized || status == http.StatusPaymentRequired || status == http.StatusForbidden:
			return fmt.Errorf("mysteriumvpn: %w (HTTP %d on %s)", errRejected, status, path)
		case status < 200 || status > 299:
			return fmt.Errorf("mysteriumvpn: API %s answered HTTP %d", path, status)
		}
		if out == nil || len(bytes.TrimSpace(raw)) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("mysteriumvpn: API %s: unreadable answer: %w", path, err)
		}
		return nil
	}
}

// countries lists the countries (two letters, lower case) offered for a
// kind of exit address.
func (a *api) countries(ctx context.Context, kind string) ([]string, error) {
	var out struct {
		Countries []string `json:"countries"`
	}
	if err := a.call(ctx, http.MethodGet, "/connection/config?ip_type="+url.QueryEscape(kind), nil, &out); err != nil {
		return nil, err
	}
	list := make([]string, 0, len(out.Countries))
	for _, c := range out.Countries {
		if c = strings.ToLower(strings.TrimSpace(c)); len(c) == 2 {
			list = append(list, c)
		}
	}
	sort.Strings(list)
	return list, nil
}

// connection is the vendor's answer to a connect.
type connection struct {
	ID            string `json:"id"`
	WGConfig      string `json:"wg_config"`
	ExitIP        string `json:"exit_ip"`
	LimitExceeded bool   `json:"limit_exceeded"`
	Country       string `json:"country"`
	City          string `json:"city"`
}

// connect asks for a tunnel to a country for this device, named by its
// WireGuard public key. A device has one tunnel: asking again replaces
// it.
func (a *api) connect(ctx context.Context, publicKey, country, kind, osVersion string) (connection, error) {
	in := map[string]any{
		"public_key":       publicKey,
		"country":          strings.ToUpper(country),
		"ip_type":          kind,
		"os_type":          clientOSType,
		"cli_version":      clientVersion,
		"os_version":       osVersion,
		"reset_connection": true,
	}
	var out connection
	if err := a.call(ctx, http.MethodPost, "/connection/connect", in, &out); err != nil {
		return connection{}, err
	}
	if out.LimitExceeded {
		return connection{}, fmt.Errorf("mysteriumvpn: %w", errLimit)
	}
	if strings.TrimSpace(out.WGConfig) == "" {
		return connection{}, errors.New("mysteriumvpn: the vendor returned no WireGuard configuration")
	}
	return out, nil
}

// disconnect closes this device's tunnel at the vendor, which frees its
// place among the plan's devices.
func (a *api) disconnect(ctx context.Context, publicKey string) error {
	return a.call(ctx, http.MethodGet, "/connection/disconnect?public_key="+url.QueryEscape(publicKey), nil, nil)
}
