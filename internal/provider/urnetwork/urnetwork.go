// Package urnetwork uses URnetwork's hosted HTTPS proxy as a proxy-chain
// provider.
//
// URnetwork is a peer network: traffic leaves through members who chose
// to provide, mostly from home connections. Its operator runs "hosted
// proxies" in front of the network: an HTTPS proxy (TLS to the proxy,
// then CONNECT) whose only credential is a token carried as the first
// label of the proxy's host name. A proxy is created in the account
// area or over the vendor's API, for a location, and its URL
//
//	https://<token>.<host>:<port>
//
// is the whole account as far as this provider is concerned (field
// `proxy_url`). Nothing runs in the pod: the in-process proxy dials
// through the hosted one, the same dialer seam as tunnelbear and
// psiphon.
//
// The location belongs to the hosted proxy, not to a connect, so there
// is one pseudo-location ("auto"), and a rotation only reconnects. A
// plain hosted proxy does not promise one exit: the address a site sees
// may change between connections.
package urnetwork

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	// fieldProxyURL holds the hosted proxy's URL, token included.
	fieldProxyURL = "proxy_url"
	location      = "auto"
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

	mu       sync.Mutex
	endpoint *hosted
	up       bool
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

func account() (*hosted, error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return nil, err
	}
	raw, err := acct.Require(fieldProxyURL)
	if err != nil {
		return nil, err
	}
	h, err := parseProxyURL(raw)
	if err != nil {
		return nil, fmt.Errorf("account %q: field %q: %w", acct.ID, fieldProxyURL, err)
	}
	return h, nil
}

// Login only reads the proxy URL: the token is checked by the first
// Connect.
func (URnetwork) Login(context.Context) error {
	h, err := account()
	if err != nil {
		return err
	}
	mu.Lock()
	endpoint = h
	mu.Unlock()
	return nil
}

func (URnetwork) Logout(context.Context) error {
	mu.Lock()
	endpoint, up = nil, false
	mu.Unlock()
	if srv != nil {
		srv.SetDialer(disconnectedDialer)
	}
	return nil
}

func (URnetwork) LoggedIn(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return endpoint != nil
}

// Locations: the location is a property of the hosted proxy, so there
// is a single placeholder.
func (URnetwork) Locations(context.Context) []string { return []string{location} }

func (URnetwork) Connect(ctx context.Context, _ string) provider.Status {
	failed := provider.Status{Provider: name, Location: location}
	mu.Lock()
	h := endpoint
	mu.Unlock()
	if srv == nil || h == nil {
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
	up = true
	mu.Unlock()
	return provider.Status{Connected: true, Provider: name, Location: location, Region: location}
}

func (URnetwork) Disconnect(context.Context) error {
	if srv != nil {
		srv.SetDialer(disconnectedDialer) // fail closed; no direct-dial leak
	}
	mu.Lock()
	up = false
	mu.Unlock()
	return nil
}

func (URnetwork) Connected(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return up && endpoint != nil
}

func (u URnetwork) Status(ctx context.Context) provider.Status {
	if !u.Connected(ctx) {
		return provider.Status{Provider: name}
	}
	return provider.Status{Connected: true, Provider: name, Location: location, Region: location}
}

func (u URnetwork) ActiveLocation(ctx context.Context) string {
	if !u.Connected(ctx) {
		return ""
	}
	return location
}

func (URnetwork) Version(context.Context) (string, error) { return "hosted HTTPS proxy", nil }

// bufferedConn preserves bytes buffered past the CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }
