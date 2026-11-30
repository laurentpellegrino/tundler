// Package adguard drives AdGuard VPN through its official Linux
// command-line client (github.com/AdguardTeam/AdGuardVPNCLI) as a
// proxy-chain provider.
//
// The client is run in SOCKS mode: `connect` starts its own background
// service, which speaks the vendor's protocol to the chosen location and
// listens on a SOCKS5 port. The pod's in-process proxy dials through
// that port (the same dialer seam as tunnelbear and psiphon), so the
// pod's own routes and resolver are left alone.
//
// # Sessions and the network namespace
//
// The vendor answers a password login from an unfamiliar address with a
// code sent by email, so the provider never logs in. An account is one
// SEAT: a session opened once by a person through the client's browser
// link (scripts/adguard-seat-login.sh), stored as two fields:
//
//   - session: the client's settings file, base64
//   - mac_address: the address of the default network interface of the
//     machine the session was opened on
//
// The client encrypts that file with the hardware address of the
// default interface, and a pod's address is chosen by the cluster. So
// the client runs in a network namespace of its own, whose only
// interface carries the seat's address; a veth pair and one NAT rule
// give it the pod's connectivity. The SOCKS port listens on the
// namespace side of the pair, protected by a password drawn at start.
//
// One seat serves one pod (slots: 1): two clients on one session would
// look like one device in two places.
package adguard

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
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

	// Account fields of a seat.
	fieldSession    = "session"
	fieldMACAddress = "mac_address"

	// The client's namespace and the pair that links it to the pod. The
	// inner interface is named eth0: the client reads the address of
	// the default interface, whatever its name, but a familiar name
	// keeps its logs readable.
	netns     = "adguard"
	hostLink  = "agd-host"
	nsLink    = "eth0"
	hostIP    = "172.19.77.1"
	nsIP      = "172.19.77.2"
	linkCIDR  = "172.19.77.0/30"
	socksHost = nsIP
	socksPort = "1080"
	socksUser = "tundler"
	// dataHome is the HOME the client derives its data directory from
	// when the service environment carries none.
	dataHome = "/root"

	commandTimeout = 30 * time.Second
	connectTimeout = 90 * time.Second
	// socksWait bounds how long Connect waits, after the client reported
	// the connection, for the SOCKS port to open and for traffic to pass.
	socksWait = 20 * time.Second
	// probeHost is reached through the tunnel to tell that it passes
	// traffic (a TLS handshake, nothing else).
	probeHost = "www.cloudflare.com"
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
	// socksPassword protects the SOCKS port on the namespace link; drawn
	// once per process and written to the client's settings at Login.
	socksPassword = randomPassword()
)

func randomPassword() string {
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// sessionFile is where the client keeps its settings and session.
func sessionFile() string {
	return filepath.Join(os.Getenv("HOME"), ".local", "share", "adguardvpn-cli", "adguardvpn-cli.conf")
}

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
	auth := &netproxy.Auth{User: socksUser, Password: socksPassword}
	d, err := netproxy.SOCKS5("tcp", net.JoinHostPort(socksHost, socksPort), auth, &net.Dialer{Timeout: dialTimeout})
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return d.(netproxy.ContextDialer).DialContext(dctx, "tcp", target)
}

// run executes one client command inside the client's namespace, with
// a deadline, and returns its output without colour codes. The output
// is not logged here: some commands print the account email, and the
// settings carry the SOCKS password.
func run(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := shared.RunCmdSilent(cctx, "ip", append([]string{"netns", "exec", netns, cli}, args...)...)
	return stripANSI(out), err
}

// seat returns the account's stored session and the address it was
// opened under.
func seat() (session []byte, mac net.HardwareAddr, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return nil, nil, err
	}
	encoded, err := acct.Require(fieldSession)
	if err != nil {
		return nil, nil, err
	}
	if session, err = decodeSession(encoded); err != nil {
		return nil, nil, fmt.Errorf("account %q: field %q: %w", acct.ID, fieldSession, err)
	}
	address, err := acct.Require(fieldMACAddress)
	if err != nil {
		return nil, nil, err
	}
	if mac, err = net.ParseMAC(address); err != nil || len(mac) != 6 {
		return nil, nil, fmt.Errorf("account %q: field %q is not a hardware address", acct.ID, fieldMACAddress)
	}
	return session, mac, nil
}

// decodeSession reads the base64 of the client's settings file, line
// breaks allowed.
func decodeSession(encoded string) ([]byte, error) {
	encoded = strings.Join(strings.Fields(encoded), "")
	if encoded == "" {
		return nil, errors.New("empty")
	}
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("not base64")
	}
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	return b, nil
}

// system runs one `ip` or `iptables` command and folds its output into
// the error.
func system(ctx context.Context, bin string, args ...string) error {
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := shared.RunCmdSilent(cctx, bin, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, firstLine(out))
	}
	return nil
}

// ensureNamespace builds the client's namespace, or repairs what is
// missing of it: the namespace, the pair, the seat's address on the
// inner end, the addresses, the default route and the NAT rule. Every
// step is safe to repeat, so a later Login finds it as it left it.
func ensureNamespace(ctx context.Context, mac net.HardwareAddr) error {
	in := func(args ...string) error {
		return system(ctx, "ip", append([]string{"-n", netns}, args...)...)
	}
	if _, err := os.Stat("/run/netns/" + netns); err != nil {
		if err := system(ctx, "ip", "netns", "add", netns); err != nil {
			return err
		}
	}
	if in("link", "show", nsLink) != nil {
		// A leftover outer end without its peer cannot be reused.
		_ = system(ctx, "ip", "link", "del", hostLink)
		if err := system(ctx, "ip", "link", "add", hostLink, "type", "veth", "peer", "name", nsLink, "netns", netns); err != nil {
			return err
		}
	}
	steps := [][]string{
		{"link", "set", nsLink, "down"},
		{"link", "set", nsLink, "address", mac.String()},
		{"addr", "replace", nsIP + "/30", "dev", nsLink},
		{"link", "set", nsLink, "up"},
		{"link", "set", "lo", "up"},
		{"route", "replace", "default", "via", hostIP},
	}
	for _, s := range steps {
		if err := in(s...); err != nil {
			return err
		}
	}
	if err := system(ctx, "ip", "addr", "replace", hostIP+"/30", "dev", hostLink); err != nil {
		return err
	}
	if err := system(ctx, "ip", "link", "set", hostLink, "up"); err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enable forwarding: %w", err)
	}
	rule := []string{"-t", "nat", "POSTROUTING", "-s", linkCIDR, "!", "-o", hostLink, "-j", "MASQUERADE"}
	check := append([]string{rule[0], rule[1], "-C"}, rule[2:]...)
	if system(ctx, "iptables", check...) != nil {
		add := append([]string{rule[0], rule[1], "-A"}, rule[2:]...)
		if err := system(ctx, "iptables", add...); err != nil {
			return err
		}
	}
	return nil
}

// notLoggedIn reports whether the client's output says it holds no
// session.
func notLoggedIn(out string) bool {
	return strings.Contains(out, "not logged in") ||
		strings.Contains(out, "you must log in") ||
		strings.Contains(out, "Please log in")
}

// settings are applied at every Login. They put the SOCKS port on the
// namespace link behind a password (the client refuses a non-local
// listen address without one, so the credentials come first), keep the
// client off routes and resolver, and stop its prompts.
func settings() [][]string {
	return [][]string{
		{"set-mode", "SOCKS"},
		{"set-socks-port", socksPort},
		{"set-socks-username", socksUser},
		{"set-socks-password", socksPassword},
		{"set-socks-host", socksHost},
		{"set-tun-routing-mode", "none"},
		{"set-change-system-dns", "off"},
		{"set-crash-reporting", "off"},
		{"set-telemetry", "off"},
		{"set-show-hints", "off"},
	}
}

func applySettings(ctx context.Context) error {
	for _, s := range settings() {
		if out, err := run(ctx, commandTimeout, append([]string{"config"}, s...)...); err != nil {
			return fmt.Errorf("adguard: config %s: %v: %s", s[0], err, strings.ReplaceAll(firstLine(out), socksPassword, "<password>"))
		}
	}
	return nil
}

// sessionOpen reports whether the client reads a session from its
// settings file. `status` answers from the file alone, without a call
// to the vendor.
func sessionOpen(ctx context.Context) bool {
	out, err := run(ctx, commandTimeout, "status")
	return err == nil && (strings.Contains(out, "VPN is disconnected") || strings.Contains(out, "Connected to"))
}

// Login never contacts the vendor's sign-in: it builds the namespace,
// puts the seat's stored session in place when the client holds none,
// and applies the settings.
func (AdGuard) Login(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()
	session, mac, err := seat()
	if err != nil {
		return err
	}
	if err := ensureNamespace(ctx, mac); err != nil {
		return fmt.Errorf("adguard: namespace: %w", err)
	}
	// A connection left by an earlier tundler-tunnel process in the same
	// container is the runtime's to replace.
	stop(ctx)
	if !sessionOpen(ctx) {
		// First start in this container, or the file was lost: restore
		// the seat. The client rewrites the file as it runs, so it is
		// only replaced when it no longer opens.
		path := sessionFile()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("adguard: session directory: %w", err)
		}
		if err := os.WriteFile(path, session, 0o600); err != nil {
			return fmt.Errorf("adguard: write the session: %w", err)
		}
		if !sessionOpen(ctx) {
			loggedIn = false
			return fmt.Errorf("adguard rejected the account: the stored session does not open under address %s (signed out, or opened under another address); sign the seat in again", mac)
		}
	}
	if err := applySettings(ctx); err != nil {
		return err
	}
	loggedIn = true
	return nil
}

// Logout forgets the session in this container. It does not sign the
// seat out at the vendor: the stored session must stay usable for the
// next start.
func (AdGuard) Logout(ctx context.Context) error {
	mu.Lock()
	defer mu.Unlock()
	stop(ctx)
	_ = os.Remove(sessionFile())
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

// passesTraffic completes one TLS handshake through the SOCKS port. The
// client opens the port, and even accepts connections, a moment before
// its session to the location carries data: a request sent in that gap
// is cut off.
func passesTraffic(ctx context.Context) bool {
	conn, err := socksDialer(ctx, net.JoinHostPort(probeHost, "443"))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(conn, &tls.Config{ServerName: probeHost}).HandshakeContext(ctx) == nil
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
			// The vendor no longer accepts the session: only a person
			// can open another one for the seat.
			loggedIn = false
			return provider.Status{Provider: name, Location: loc.Slug, AuthFailed: true}
		}
		return provider.Status{Provider: name, Location: loc.Slug}
	}

	deadline := time.Now().Add(socksWait)
	for !socksUp() || !passesTraffic(ctx) {
		if time.Now().After(deadline) || ctx.Err() != nil {
			shared.Debugf("adguard: connected to %s but nothing passes through the SOCKS port %s", loc.Slug, socksPort)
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
