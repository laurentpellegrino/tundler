// Package urnetwork uses URnetwork's hosted HTTPS proxy as a proxy-chain
// provider.
//
// URnetwork is a peer network: traffic leaves through members who chose
// to provide, mostly from home connections. Its operator runs "hosted
// proxies" in front of the network: an HTTPS proxy (TLS to the proxy,
// then CONNECT) whose only credential is a token carried as the first
// label of the proxy's host name:
//
//	https://<token>.<host>:<port>
//
// Nothing runs in the pod: the in-process proxy dials through the hosted
// one, the same dialer seam as tunnelbear and psiphon.
//
// Two ways to hold a hosted proxy:
//
//   - field `api-key` (the paid plan): the pod makes its own proxy over
//     the vendor's API, one per pod, found again by its description
//     after a restart. It is a "unique exit" proxy: its exit address is
//     shared with no other proxy of the account. A location is a country
//     where members provide. A rotation within the country asks the
//     vendor to move the proxy to another exit; a rotation to another
//     country replaces the proxy by one made there (api.go). A country
//     with no exit to give does not leave the pod without a tunnel: the
//     proxy moves within its own country, or to the largest one, or
//     stays where it is (settle).
//   - field `url`: a proxy made by hand. It has the location it was
//     made with, so there is one pseudo-location ("auto"), and a
//     rotation only reconnects: such a proxy keeps its exit.
package urnetwork

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/provider"
	"github.com/laurentpellegrino/tundler/internal/proxy"
	"github.com/laurentpellegrino/tundler/internal/shared"
)

const (
	name = "urnetwork"
	// fieldAPIKey holds an API key of the account, with which the pod
	// makes its own proxy; fieldProxyURL the URL, token included, of a
	// proxy made by hand. The key wins when both are set.
	fieldAPIKey   = "api-key"
	fieldProxyURL = "url"
	// manualLocation is the only location of a proxy made by hand.
	manualLocation = "auto"
	// minProviders is how many members must provide in a country for it
	// to be offered as a location: a unique exit needs a spare one.
	minProviders = 10
	// probeTarget is reached through the hosted proxy at Connect to
	// tell that it accepts the token and has an exit.
	probeTarget = "www.cloudflare.com:443"
	dialTimeout = 20 * time.Second
)

// errRefused is the hosted proxy refusing the token.
var errRefused = errors.New("the hosted proxy refused the token")

// rootCAs replaces the system certificate store in the tests.
var rootCAs *tls.Config

var (
	srv *proxy.Server // the in-process CONNECT proxy; set via AttachProxy

	mu sync.Mutex
	// endpoint is the hosted proxy in use; active the location of the
	// current connection, empty when there is none.
	endpoint *hosted
	active   string
	// API mode only: the client of the vendor's API, the countries
	// offered, this pod's proxy, and whether that proxy has carried a
	// connection (a later Connect to its country is then a rotation and
	// asks for another exit).
	vendor    *api
	countries []string
	own       *hostedProxy
	used      bool
)

// hosted is a parsed proxy URL.
type hosted struct {
	host string // "<token>.<host>", also the TLS server name
	port string
}

type URnetwork struct{}

func init() {
	provider.Registry[name] = URnetwork{}
}

// AttachProxy wires the pod's CONNECT proxy and fails closed until the
// first Connect.
func (URnetwork) AttachProxy(s *proxy.Server) {
	srv = s
	s.SetDialer(disconnectedDialer)
}

func disconnectedDialer(context.Context, string) (net.Conn, error) {
	return nil, errors.New("urnetwork: not connected")
}

// podDescription names this pod's proxy at the vendor, so a restarted
// pod finds its own again.
func podDescription() string {
	pod := os.Getenv("POD_NAME")
	if pod == "" {
		pod, _ = os.Hostname()
	}
	return "tundler " + pod
}

// parseProxyURL reads "https://<token>.<host>:<port>". The token is the
// credential, so an error never repeats the URL.
func parseProxyURL(raw string) (*hosted, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("not an https:// proxy URL")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("the proxy URL must be https://<token>.<host>:<port> with nothing else")
	}
	if !strings.Contains(u.Hostname(), ".") {
		return nil, errors.New("the proxy URL has no token in its host name")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return &hosted{host: u.Hostname(), port: port}, nil
}

// dial opens a tunnel to target through the hosted proxy.
func (h *hosted) dial(ctx context.Context, target string) (net.Conn, error) {
	return h.dialAddr(ctx, h.host, target)
}

// dialAddr is dial with the TCP address given apart from the proxy's
// name, which stays the TLS server name (the tests reach a stand-in by
// address).
func (h *hosted) dialAddr(ctx context.Context, addr, target string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	cfg := &tls.Config{ServerName: h.host}
	if rootCAs != nil {
		cfg.RootCAs = rootCAs.RootCAs
	}
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(addr, h.port))
	if err != nil {
		// The dial error names the host, and the host carries the token.
		return nil, errors.New("urnetwork: cannot reach the hosted proxy: " + scrub(err.Error(), h.host))
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		conn.Close()
		return nil, errors.New("urnetwork: hosted proxy: " + scrub(err.Error(), h.host))
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, errors.New("urnetwork: hosted proxy: " + scrub(err.Error(), h.host))
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusProxyAuthRequired:
		conn.Close()
		return nil, fmt.Errorf("urnetwork: %w (HTTP %d)", errRefused, resp.StatusCode)
	default:
		conn.Close()
		return nil, fmt.Errorf("urnetwork: hosted proxy answered HTTP %d to CONNECT %s", resp.StatusCode, target)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// scrub removes the token-bearing host name from a message.
func scrub(msg, host string) string {
	return strings.ReplaceAll(msg, host, "<proxy>")
}

// account reads the account: the API key when there is one, else the
// URL of a proxy made by hand.
func account() (key string, h *hosted, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return "", nil, err
	}
	if key, ok := acct.Line(fieldAPIKey); ok {
		return key, nil, nil
	}
	raw, err := acct.Require(fieldProxyURL)
	if err != nil {
		return "", nil, fmt.Errorf("%w (or field %q)", err, fieldAPIKey)
	}
	h, err = parseProxyURL(raw)
	if err != nil {
		return "", nil, fmt.Errorf("account %q: field %q: %w", acct.ID, fieldProxyURL, err)
	}
	return "", h, nil
}

// findOwn returns this pod's proxy at the vendor, if it has one.
func findOwn(ctx context.Context, a *api) (*hostedProxy, error) {
	description := podDescription()
	list, err := a.proxies(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Description == description && list[i].URL != "" {
			return &list[i], nil
		}
	}
	return nil, nil
}

// place puts this pod's proxy in country: it moves the proxy to another
// exit when it is already there and has been used, and replaces it by a
// new one when it is elsewhere or does not exist yet. On an error the
// proxy the pod had is returned unchanged.
func place(ctx context.Context, a *api, p *hostedProxy, rotate bool, country string) (*hostedProxy, error) {
	if p != nil && p.Exit != nil && strings.EqualFold(p.Exit.Country, country) {
		if !rotate {
			return p, nil
		}
		e, err := a.rotate(ctx, p.ClientID)
		if err != nil {
			return p, err
		}
		if e != nil {
			p.Exit = e
		}
		return p, nil
	}
	created, err := a.create(ctx, podDescription(), country)
	if err != nil {
		return p, err
	}
	if p != nil {
		// Only once the new one exists: a pod is never left without a
		// proxy because a country had no exit to give.
		if err := a.remove(ctx, p.ClientID); err != nil {
			shared.Debugf("urnetwork: could not remove the previous proxy: %v", err)
		}
	}
	return &created, nil
}

// fallbackCountry is where a proxy is made when the country asked has no
// exit to give: by far the largest pool of providers.
const fallbackCountry = "us"

// settle is place with a way out. Many countries the vendor lists have
// no spare exit when one is asked for (or the proxy was moved less than
// a minute ago): rather than leave the pod without a tunnel, the proxy
// is then moved to another exit of the country it is in, else made anew
// in fallbackCountry, else kept as it is, its exit unchanged. It returns
// the country the proxy ends up in. A pod with no proxy yet and nowhere
// to make one gets the vendor's refusal.
func settle(ctx context.Context, a *api, p *hostedProxy, rotate bool, country string) (*hostedProxy, string, error) {
	placed, err := place(ctx, a, p, rotate, country)
	if err == nil {
		return placed, country, nil
	}
	if !errors.Is(err, errNoSupply) && !errors.Is(err, errRateLimited) {
		return placed, country, err
	}
	shared.Debugf("urnetwork: %s has nothing to give (%v)", country, err)
	current := ""
	if p != nil && p.Exit != nil {
		current = strings.ToLower(p.Exit.Country)
	}
	// Another exit where the proxy already is.
	if current != "" && current != country && rotate {
		if e, rerr := a.rotate(ctx, p.ClientID); rerr == nil {
			if e != nil {
				p.Exit = e
			}
			shared.Debugf("urnetwork: moved to another exit of %s instead", current)
			return p, current, nil
		} else if errors.Is(rerr, errKeyRefused) {
			return p, current, rerr
		} else {
			shared.Debugf("urnetwork: no other exit in %s either (%v)", current, rerr)
		}
	}
	// A proxy in the country that always has some.
	if country != fallbackCountry && current != fallbackCountry {
		if moved, perr := place(ctx, a, p, rotate, fallbackCountry); perr == nil {
			shared.Debugf("urnetwork: made a proxy in %s instead", fallbackCountry)
			return moved, fallbackCountry, nil
		} else if errors.Is(perr, errKeyRefused) {
			return p, current, perr
		} else {
			shared.Debugf("urnetwork: nothing in %s either (%v)", fallbackCountry, perr)
		}
	}
	// The proxy the pod has still works, on the exit it had.
	if p != nil && current != "" {
		shared.Debugf("urnetwork: kept the proxy in %s, exit unchanged", current)
		return p, current, nil
	}
	return p, country, err
}

// Login reads the account. With an API key it also loads the countries
// and finds the proxy this pod made before a restart, if any; with a URL
// the token is only checked by the first Connect.
func (URnetwork) Login(ctx context.Context) error {
	key, h, err := account()
	if err != nil {
		return err
	}
	var a *api
	var p *hostedProxy
	var list []string
	if key != "" {
		a = newAPI(key)
		if list, err = a.countries(ctx, minProviders); err == nil {
			p, err = findOwn(ctx, a)
		}
		if err != nil {
			if errors.Is(err, errKeyRefused) {
				return fmt.Errorf("urnetwork rejected the account: %w", err)
			}
			return err
		}
		if len(list) == 0 {
			return errors.New("urnetwork: the vendor lists no country with providers")
		}
	}
	mu.Lock()
	endpoint, active, vendor, countries, own, used = h, "", a, list, p, false
	mu.Unlock()
	return nil
}

func (URnetwork) Logout(context.Context) error {
	mu.Lock()
	endpoint, active, vendor, countries, own, used = nil, "", nil, nil, nil, false
	mu.Unlock()
	if srv != nil {
		srv.SetDialer(disconnectedDialer)
	}
	return nil
}

func (URnetwork) LoggedIn(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return endpoint != nil || vendor != nil
}

// Locations: the countries where members provide in API mode; a single
// placeholder for a proxy made by hand, whose location is its own.
func (URnetwork) Locations(context.Context) []string {
	mu.Lock()
	defer mu.Unlock()
	if vendor != nil {
		return append([]string(nil), countries...)
	}
	return []string{manualLocation}
}

func (URnetwork) Connect(ctx context.Context, want string) provider.Status {
	mu.Lock()
	h, a, p, rotate, list := endpoint, vendor, own, used, countries
	mu.Unlock()
	if srv == nil {
		return provider.Status{Provider: name, Location: want}
	}
	loc := manualLocation
	if a != nil {
		// API mode: the location is a country.
		loc = strings.ToLower(strings.TrimSpace(want))
		if loc == "" {
			if p != nil && p.Exit != nil {
				loc = strings.ToLower(p.Exit.Country)
			} else if len(list) > 0 {
				loc = list[rand.Intn(len(list))]
			}
		}
		failed := provider.Status{Provider: name, Location: loc}
		placed, country, err := settle(ctx, a, p, rotate, loc)
		mu.Lock()
		own = placed
		mu.Unlock()
		if err != nil {
			shared.Debugf("%v", err)
			if errors.Is(err, errKeyRefused) {
				failed.AuthFailed = true
			}
			return failed
		}
		// The country the pod's proxy is in, which may not be the one asked.
		loc = country
		parsed, err := parseProxyURL(placed.URL)
		if err != nil {
			shared.Debugf("urnetwork: the API returned an unusable proxy URL: %v", err)
			return failed
		}
		h = parsed
	}
	failed := provider.Status{Provider: name, Location: loc}
	if h == nil {
		return failed
	}
	conn, err := h.dial(ctx, probeTarget)
	if err != nil {
		shared.Debugf("%v", err)
		if errors.Is(err, errRefused) {
			failed.AuthFailed = true
		}
		return failed
	}
	conn.Close()
	srv.SetDialer(h.dial)
	mu.Lock()
	endpoint, active, used = h, loc, true
	mu.Unlock()
	return provider.Status{Connected: true, Provider: name, Location: loc, Region: loc}
}

func (URnetwork) Disconnect(context.Context) error {
	if srv != nil {
		srv.SetDialer(disconnectedDialer) // fail closed; no direct-dial leak
	}
	mu.Lock()
	active = ""
	mu.Unlock()
	return nil
}

func (URnetwork) Connected(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return active != "" && endpoint != nil
}

func (URnetwork) Status(context.Context) provider.Status {
	mu.Lock()
	defer mu.Unlock()
	if active == "" || endpoint == nil {
		return provider.Status{Provider: name}
	}
	return provider.Status{Connected: true, Provider: name, Location: active, Region: active}
}

func (URnetwork) ActiveLocation(context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	return active
}

func (URnetwork) Version(context.Context) (string, error) { return "hosted HTTPS proxy", nil }

// bufferedConn preserves bytes buffered past the CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }
