// Package adguard drives AdGuard VPN through its official Linux
// command-line client (github.com/AdguardTeam/AdGuardVPNCLI) as a
// proxy-chain provider.
//
// The client is run in SOCKS mode: `connect` starts its own background
// service, which speaks the vendor's protocol to the chosen location and
// listens on a local SOCKS5 port. The pod's in-process proxy dials
// through that port (the same dialer seam as tunnelbear and psiphon), so
// there is no TUN device, no route and no DNS change in the pod.
//
// Login uses the account's email and password. The client keeps the
// session in its data directory, tied to the container it was created
// in, so a pod logs in once per container start. The client marks the
// username/password login as deprecated in favour of a browser link:
// the image pins the client version (docker/providers/adguard/
// install.sh), and a later version needs another way to obtain the
// session before the pin moves.
package adguard

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	netproxy "golang.org/x/net/proxy"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/provider"
	"github.com/laurentpellegrino/tundler/internal/proxy"
	"github.com/laurentpellegrino/tundler/internal/shared"
)

const (
	name = "adguard"
	// socksAddr is where the client listens in SOCKS mode (its default
	// host, with the port set explicitly at Login).
	socksHost = "127.0.0.1"
	socksPort = "1080"
	// dataHome is the HOME the client derives its data directory from
	// when the service environment carries none.
	dataHome = "/root"

	loginTimeout   = 90 * time.Second
	commandTimeout = 30 * time.Second
	connectTimeout = 90 * time.Second
	// socksWait bounds how long Connect waits for the SOCKS port after
	// the client reported the connection.
	socksWait = 15 * time.Second
	// dialTimeout bounds one dial through the SOCKS port.
	dialTimeout = 20 * time.Second
)

// cli is the client binary (a variable for the tests).
var cli = "adguardvpn-cli"

var (
	srv *proxy.Server // the in-process CONNECT proxy; set via AttachProxy

	mu       sync.Mutex
	loggedIn bool
	catalog  []location
	active   *location
)

// AdGuard implements provider.VPNProvider.
type AdGuard struct{}

func init() {
	provider.Registry[name] = AdGuard{}
	// The client stores its session under $HOME; a systemd service has
	// none unless the unit sets it.
	if os.Getenv("HOME") == "" {
		_ = os.Setenv("HOME", dataHome)
	}
}

// AttachProxy wires the pod's CONNECT proxy and fails closed until the
// first Connect: with no location connected, dialing must error rather
// than fall back to a direct dial from the node address.
func (AdGuard) AttachProxy(s *proxy.Server) {
	srv = s
	s.SetDialer(disconnectedDialer)
}

func disconnectedDialer(context.Context, string) (net.Conn, error) {
	return nil, errors.New("adguard: not connected")
}

// socksDialer reaches target through the client's SOCKS port. The
// target host is passed as a name, so the vendor's server resolves it.
func socksDialer(ctx context.Context, target string) (net.Conn, error) {
	d, err := netproxy.SOCKS5("tcp", net.JoinHostPort(socksHost, socksPort), nil, &net.Dialer{Timeout: dialTimeout})
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return d.(netproxy.ContextDialer).DialContext(dctx, "tcp", target)
}

// run executes one client command with a deadline and returns its
// output without colour codes. The output is not logged here: `license`
// and a failed `login` can print the account email.
func run(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := shared.RunCmdSilent(cctx, cli, args...)
	return stripANSI(out), err
}

func credentials() (username, password string, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return "", "", err
	}
	if username, err = acct.Require(accounts.FieldUsername); err != nil {
		return "", "", err
	}
	if password, err = acct.Require(accounts.FieldPassword); err != nil {
		return "", "", err
	}
	return username, password, nil
}

// notLoggedIn reports whether the client's output says it holds no
// session.
func notLoggedIn(out string) bool {
	return strings.Contains(out, "not logged in") ||
		strings.Contains(out, "you must log in") ||
		strings.Contains(out, "Please log in")
}

// isCredentialRejection reports whether a login output is the vendor
// refusing the account rather than a network or server fault.
func isCredentialRejection(out string) bool {
	for _, marker := range []string{
		"Invalid credentials",
		"credentials are invalid",
		"Incorrect password",
		"account is blocked",
		"ACCOUNT_DISABLED",
		"ACCOUNT_LOCKED",
		"ACCOUNT_NOT_CONFIRMED",
		"ACCOUNT_SUSPICIOUS",
		"BAD_CREDENTIALS",
		"MFA code required",
	} {
		if strings.Contains(out, marker) {
			return true
		}
	}
	return false
}

// settings are applied at every Login. They keep the client off the
// pod's routes and resolver and stop its prompts: an unanswered prompt
// takes a default that would, for the first two, change the system.
var settings = [][]string{
	{"set-mode", "SOCKS"},
	{"set-socks-port", socksPort},
	{"set-tun-routing-mode", "none"},
	{"set-change-system-dns", "off"},
	{"set-crash-reporting", "off"},
	{"set-telemetry", "off"},
	{"set-show-hints", "off"},
}

func applySettings(ctx context.Context) error {
	for _, s := range settings {
		if out, err := run(ctx, commandTimeout, append([]string{"config"}, s...)...); err != nil {
			return fmt.Errorf("adguard: config %s: %v: %s", s[0], err, firstLine(out))
		}
	}
	return nil
}

func (AdGuard) Login(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()
	if err := applySettings(ctx); err != nil {
		return err
	}
	// A connection left by an earlier tundler-tunnel process in the same
	// container is the runtime's to replace.
	stop(ctx)
	if out, err := run(ctx, commandTimeout, "status"); err == nil && !notLoggedIn(out) {
		loggedIn = true
		return nil
	}
	username, password, err := credentials()
	if err != nil {
		return err
	}
	out, err := run(ctx, loginTimeout, "login", "--username", username, "--password", password)
	if isCredentialRejection(out) {
		return fmt.Errorf("adguard rejected the account login: %s", redact(lastLine(out), username))
	}
	if err != nil || !strings.Contains(out, "Successfully Logged in") {
		return fmt.Errorf("adguard login failed: %v: %s", err, redact(lastLine(out), username))
	}
	loggedIn = true
	return nil
}

func (AdGuard) Logout(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()
	stop(ctx)
	_, _ = run(ctx, commandTimeout, "logout")
	loggedIn = false
	catalog = nil
	return nil
}

func (AdGuard) LoggedIn(ctx context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return loggedIn
}

// loadCatalog lists the locations the account can use (a free account
// sees a subset). Caller holds mu.
func loadCatalog(ctx context.Context) ([]location, error) {
	out, err := run(ctx, commandTimeout, "list-locations")
	if err != nil {
		return nil, fmt.Errorf("adguard: list-locations: %v: %s", err, firstLine(out))
	}
	locs := parseLocations(out)
	if len(locs) == 0 {
		return nil, fmt.Errorf("adguard: list-locations returned no location: %s", firstLine(out))
	}
	catalog = locs
	return locs, nil
}

func (AdGuard) Locations(ctx context.Context) []string {
	mu.Lock()
	defer mu.Unlock()
	locs, err := loadCatalog(ctx)
	if err != nil {
		shared.Debugf("%v", err)
		locs = catalog // the last good list, if any
	}
	out := make([]string, 0, len(locs))
	for _, l := range locs {
		out = append(out, l.Slug)
	}
	return out
}

// resolve maps a Locations() entry to a catalog row; an empty location
// picks one at random. Caller holds mu.
func resolve(ctx context.Context, want string) (location, error) {
	if len(catalog) == 0 || (want != "" && !inCatalog(want)) {
		if _, err := loadCatalog(ctx); err != nil {
			return location{}, err
		}
	}
	if want == "" {
		return catalog[rand.Intn(len(catalog))], nil
	}
	for _, l := range catalog {
		if l.Slug == want {
			return l, nil
		}
	}
	return location{}, fmt.Errorf("adguard: unknown location %q", want)
}

func inCatalog(slug string) bool {
	for _, l := range catalog {
		if l.Slug == slug {
			return true
		}
	}
	return false
}

// stop ends the client's connection, if any, and closes the dialer.
// Caller holds mu.
func stop(ctx context.Context) {
	if srv != nil {
		srv.SetDialer(disconnectedDialer) // fail closed; no direct-dial leak
	}
	active = nil
	// "Process is not running" is the idle answer and not an error here.
	_, _ = run(ctx, commandTimeout, "disconnect")
}

// socksUp reports whether the client's SOCKS port accepts connections.
func socksUp() bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(socksHost, socksPort), 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (AdGuard) Connect(ctx context.Context, want string) provider.Status {
	mu.Lock()
	defer mu.Unlock()
	if srv == nil {
		return provider.Status{Provider: name, Location: want}
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	loc, err := resolve(ctx, want)
	if err != nil {
		shared.Debugf("%v", err)
		return provider.Status{Provider: name, Location: want}
	}
	stop(ctx)

	// -y answers the client's first-run questions; the settings applied
	// at Login already fix every answer that matters.
	out, err := run(ctx, connectTimeout, "connect", "-l", loc.City, "-y", "--no-progress")
	if err != nil || !strings.Contains(out, "Successfully Connected") {
		shared.Debugf("adguard: connect to %s: %v: %s", loc.Slug, err, lastLine(out))
		if notLoggedIn(out) {
			// The session is gone: the next Login asks for a new one.
			loggedIn = false
			return provider.Status{Provider: name, Location: loc.Slug, AuthFailed: true}
		}
		return provider.Status{Provider: name, Location: loc.Slug}
	}

	deadline := time.Now().Add(socksWait)
	for !socksUp() {
		if time.Now().After(deadline) || ctx.Err() != nil {
			shared.Debugf("adguard: connected to %s but the SOCKS port %s never opened", loc.Slug, socksPort)
			stop(ctx)
			return provider.Status{Provider: name, Location: loc.Slug}
		}
		time.Sleep(250 * time.Millisecond)
	}

	srv.SetDialer(socksDialer)
	active = &loc
	return provider.Status{Connected: true, Provider: name, Location: loc.Slug, Region: loc.region()}
}

func (AdGuard) Disconnect(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()
	stop(ctx)
	return nil
}

func (AdGuard) Connected(ctx context.Context) bool {
	mu.Lock()
	up := active != nil
	mu.Unlock()
	if !up || !socksUp() {
		return false
	}
	out, err := run(ctx, commandTimeout, "status")
	return err == nil && strings.Contains(out, "Connected to")
}

func (a AdGuard) Status(ctx context.Context) provider.Status {
	if !a.Connected(ctx) {
		return provider.Status{Provider: name}
	}
	mu.Lock()
	defer mu.Unlock()
	st := provider.Status{Connected: true, Provider: name}
	if active != nil {
		st.Location = active.Slug
		st.Region = active.region()
	}
	return st
}

func (AdGuard) ActiveLocation(context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	if active == nil {
		return ""
	}
	return active.Slug
}

func (AdGuard) Version(ctx context.Context) (string, error) {
	out, err := run(ctx, commandTimeout, "--version")
	if err != nil {
		return "", err
	}
	return lastLine(out), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}

// redact removes the account email from a client message before it is
// logged.
func redact(msg, username string) string {
	if username == "" {
		return msg
	}
	return strings.ReplaceAll(msg, username, "<account>")
}
