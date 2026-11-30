// Package vyprvpn drives VyprVPN over OpenVPN directly (no provider
// daemon).
//
// The vendor's OpenVPN files are one config repeated with another
// hostname (one hostname per location, UDP 443, one CA), so nothing is
// downloaded: the server list (servers.go), the CA (ca.crt) and the
// config template live here. The account login is the account's email
// address and password; one account serves as many pods as the plan
// allows connections.
//
// One owned openvpn child per connection, supervised over a management
// socket (internal/shared/ovpn): password over the socket, AUTH_FAILED
// classified as an auth failure, a fixed tun interface, no process
// leaks.
package vyprvpn

import (
	"context"
	_ "embed"
	"errors"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/provider"
	"github.com/laurentpellegrino/tundler/internal/shared"
	"github.com/laurentpellegrino/tundler/internal/shared/ovpn"
)

const (
	name = "vyprvpn"
	// fieldEmail is the account field that holds the login: the vendor
	// logs in by email address.
	fieldEmail = "email"
	domain     = "vyprvpn.com"
	// tunnelInterface is the fixed tun name the tunnel comes up on
	// (15 characters is the kernel limit).
	tunnelInterface = "tun-vypr"
	// connectTimeout bounds one openvpn attempt: management startup,
	// TLS handshake and the CONNECTED state.
	connectTimeout = 35 * time.Second
	// routeTimeout bounds the wait for the default route to move to the
	// tunnel after CONNECTED.
	routeTimeout = 10 * time.Second
)

//go:embed ca.crt
var caCertificate string

// runDir holds the per-connection config and management socket (tmpfs
// in the image; Unix socket paths are limited to 107 bytes). A variable
// for the tests.
var runDir = "/run/vyprvpn"

var (
	activeMu sync.RWMutex
	current  *active
	loggedIn bool
)

// server is one location of the vendor.
type server struct {
	Host string // e.g. "us1"
	Name string // e.g. "USA - Los Angeles"
}

// location names a server for the runtime: "<cc>-<host>", so the region
// walk reads the country from its first two letters. The hostname
// already starts with the country code, except eu1, which is Amsterdam.
func (s server) location() string {
	cc := s.Host[:2]
	if cc == "eu" {
		cc = "nl"
	}
	return cc + "-" + s.Host
}

// active is the current connection: the owned openvpn child plus what
// it was asked to connect to.
type active struct {
	tunnel *ovpn.Tunnel
	server server
}

type VyprVPN struct{}

func init() {
	provider.Registry[name] = VyprVPN{}
}

func credentials() (email, pass string, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return "", "", err
	}
	if email, err = acct.Require(fieldEmail); err != nil {
		return "", "", err
	}
	if pass, err = acct.Require(accounts.FieldPassword); err != nil {
		return "", "", err
	}
	return email, pass, nil
}

// find resolves a Locations() entry; a bare hostname label is accepted
// too.
func find(location string) (server, bool) {
	want := strings.ToLower(strings.TrimSpace(location))
	for _, s := range servers {
		if s.location() == want || s.Host == want {
			return s, true
		}
	}
	return server{}, false
}

// openVPNConfig renders the config for one server: the vendor's
// transport and cipher directives, then ours. socket is the management
// socket path.
func openVPNConfig(s server, socket string) ([]byte, error) {
	if !ovpn.ValidSocket(socket) {
		return nil, errors.New("invalid VyprVPN management socket path")
	}
	host := s.Host + "." + domain
	// From the vendor's file, minus its credential, interface and
	// verbosity lines. `compress stub-v2` is what its servers expect
	// (no compression, the framing only).
	vendor := "client\nproto udp\nremote " + host + " 443\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\npersist-remote-ip\n" +
		"verify-x509-name " + host + " name\ncompress stub-v2\nkeepalive 10 60\nauth SHA256\ncipher AES-256-GCM\n" +
		"tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:TLS-DHE-RSA-WITH-AES-256-CBC-SHA256:TLS-DHE-RSA-WITH-AES-256-CBC-SHA\n" +
		"explicit-exit-notify 1\n<ca>\n" + strings.TrimSpace(caCertificate) + "\n</ca>\n"
	// --tun-mtu / --mssfix clamp packet size below the pod MTU, as the
	// other OpenVPN providers do: larger packets let the login and small
	// probes through while every full-size page fetch stalls. IPv6 is
	// filtered out: the runtime expects an IPv4 exit.
	ours := "\n# --- tundler ---\ndev " + tunnelInterface + "\ndev-type tun\n" + ovpn.Directives(socket) +
		"data-ciphers AES-256-GCM:AES-256-CBC\n" +
		"redirect-gateway def1\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\n" +
		"connect-retry-max 1\nconnect-timeout 15\ntun-mtu 1320\nmssfix 1280\nverb 0\n"
	return []byte(vendor + ours), nil
}

// isOpenVPNConnected reports whether the tunnel is the path packets
// take RIGHT NOW: a route lookup for a public address resolves via the
// tunnel interface.
func isOpenVPNConnected() bool {
	out, err := shared.RunCmdSilent(context.Background(), "ip", "route", "get", "8.8.8.8")
	if err != nil {
		return false
	}
	return strings.Contains(out, " dev "+tunnelInterface+" ")
}

func waitForRoute(ctx context.Context, tunnel *ovpn.Tunnel) bool {
	deadline := time.Now().Add(routeTimeout)
	for time.Now().Before(deadline) && ctx.Err() == nil && tunnel.Address() != "" {
		if isOpenVPNConnected() {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// ---- VPNProvider ------------------------------------------------------

// Login only verifies that the account fields are present: the account
// is checked by the first connect.
func (VyprVPN) Login(ctx context.Context) error {
	if _, _, err := credentials(); err != nil {
		return err
	}
	activeMu.Lock()
	loggedIn = true
	activeMu.Unlock()
	return nil
}

func (VyprVPN) Logout(context.Context) error {
	activeMu.Lock()
	loggedIn = false
	activeMu.Unlock()
	return nil
}

func (VyprVPN) LoggedIn(context.Context) bool {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return loggedIn
}

func (VyprVPN) Locations(context.Context) []string {
	locations := make([]string, 0, len(servers))
	for _, s := range servers {
		locations = append(locations, s.location())
	}
	sort.Strings(locations)
	return locations
}

func (v VyprVPN) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Connected: false, Provider: name, Location: location}
	email, pass, err := credentials()
	if err != nil {
		shared.Debugf("VyprVPN: %v", err)
		return failed
	}
	var srv server
	if location == "" {
		srv = servers[rand.Intn(len(servers))]
		failed.Location = srv.location()
	} else if s, ok := find(location); ok {
		srv = s
	} else {
		shared.Debugf("VyprVPN: unknown location %q", location)
		return failed
	}

	// One tunnel at a time: drop whatever we own before dialing.
	disconnect(ctx)

	tunnel, err := ovpn.Start(ctx, ovpn.Options{Name: "VyprVPN", RunDir: runDir, CD: runDir, User: email, Pass: pass, Timeout: connectTimeout},
		func(socket string) ([]byte, error) { return openVPNConfig(srv, socket) })
	if errors.Is(err, ovpn.ErrAuthFailed) {
		// The account was rejected: another server cannot help. Report
		// it so the runtime holds.
		shared.Debugf("VyprVPN: %s: %v", srv.Host, err)
		failed.AuthFailed = true
		return failed
	}
	if err != nil {
		shared.Debugf("VyprVPN: %s: %v", srv.Host, err)
		return failed
	}
	if !waitForRoute(ctx, tunnel) {
		shared.Debugf("VyprVPN: %s: connected but the default route never moved to %s", srv.Host, tunnelInterface)
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
		_ = tunnel.Stop(stopCtx)
		cancel()
		return failed
	}
	activeMu.Lock()
	current = &active{tunnel: tunnel, server: srv}
	activeMu.Unlock()
	return v.Status(ctx)
}

// disconnect stops the owned tunnel, if any, and forgets it.
func disconnect(ctx context.Context) {
	activeMu.Lock()
	a := current
	current = nil
	activeMu.Unlock()
	if a == nil {
		return
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
	defer cancel()
	if err := a.tunnel.Stop(stopCtx); err != nil {
		shared.Debugf("VyprVPN: %v", err)
	}
}

func (VyprVPN) Disconnect(ctx context.Context) error {
	disconnect(ctx)
	return nil
}

// Daemonless marks the tunnel as an owned openvpn child (see
// provider.Daemonless).
func (VyprVPN) Daemonless() {}

func (VyprVPN) Connected(context.Context) bool {
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return a != nil && a.tunnel.Address() != "" && isOpenVPNConnected()
}

func (v VyprVPN) Status(ctx context.Context) provider.Status {
	if !v.Connected(ctx) {
		return provider.Status{Connected: false, Provider: name}
	}
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return provider.Status{
		Connected: true,
		Provider:  name,
		Location:  a.server.location(),
		Region:    a.server.Name,
	}
}

func (VyprVPN) ActiveLocation(context.Context) string {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if current == nil {
		return ""
	}
	return current.server.location()
}

func (VyprVPN) Version(ctx context.Context) (string, error) {
	out, err := shared.RunCmd(ctx, "openvpn", "--version")
	if err != nil && out == "" {
		return "", err
	}
	first := out
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	return strings.TrimSpace(first), nil
}
