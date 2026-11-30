// Package torguard drives TorGuard over OpenVPN directly (no provider
// daemon).
//
// The vendor's OpenVPN files are one config repeated with another
// hostname (port 1195, one CA and one tls-auth key for the whole
// network, all published in its public archive), so nothing is
// downloaded: the server list (servers.go), the CA (ca.crt, valid to
// 2059), the tls-auth key (ta.key) and the config template live here.
//
// The login is the VPN service's username and password; one account
// serves as many pods as the plan allows connections.
//
// One owned openvpn child per connection, supervised over a management
// socket (internal/shared/ovpn): password over the socket, AUTH_FAILED
// classified as an auth failure, a fixed tun interface, no process
// leaks. UDP is tried first, TCP is the fallback for the same location.
package torguard

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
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
	name = "torguard"
	port = "1195"
	// tunnelInterface is the fixed tun name the tunnel comes up on
	// (15 characters is the kernel limit).
	tunnelInterface = "tun-torguard"
	// connectTimeout bounds one openvpn attempt: management startup,
	// TLS handshake and the CONNECTED state.
	connectTimeout = 35 * time.Second
	// routeTimeout bounds the wait for the default route to move to the
	// tunnel after CONNECTED.
	routeTimeout = 10 * time.Second
)

// runDir holds the per-connection config and management socket (tmpfs
// in the image; Unix socket paths are limited to 107 bytes). A variable
// for the tests.
var runDir = "/run/torguard"

//go:embed ca.crt
var caCertificate string

//go:embed ta.key
var tlsAuthKey string

var (
	activeMu sync.RWMutex
	current  *active
	loggedIn bool
)

// server is one location of the vendor.
type server struct {
	Country string // two letters
	Name    string // the city where the vendor names one, else the country
	Host    string // full hostname
}

// location names a server for the runtime: "<cc>-<name>", so the region
// walk reads the country from its first two letters.
func (s server) location() string { return s.Country + "-" + s.Name }

// active is the current connection: the owned openvpn child plus what
// it was asked to connect to.
type active struct {
	tunnel *ovpn.Tunnel
	server server
	proto  string
}

type TorGuard struct{}

func init() {
	provider.Registry[name] = TorGuard{}
}

func credentials() (user, pass string, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return "", "", err
	}
	if user, err = acct.Require(accounts.FieldUsername); err != nil {
		return "", "", err
	}
	if pass, err = acct.Require(accounts.FieldPassword); err != nil {
		return "", "", err
	}
	return user, pass, nil
}

// find resolves a Locations() entry.
func find(location string) (server, bool) {
	want := strings.ToLower(strings.TrimSpace(location))
	for _, s := range servers {
		if s.location() == want {
			return s, true
		}
	}
	return server{}, false
}

// openVPNConfig renders the config for one server over proto ("udp"
// or "tcp"): the vendor's transport and cipher directives, then ours.
// socket is the management socket path.
func openVPNConfig(s server, proto, socket string) ([]byte, error) {
	if !ovpn.ValidSocket(socket) {
		return nil, errors.New("invalid TorGuard management socket path")
	}
	if proto != "udp" && proto != "tcp" {
		return nil, fmt.Errorf("unknown transport %q", proto)
	}
	// From the vendor's file, minus its credential, interface, packet
	// size, buffer, script and verbosity lines. Its "ncp-disable" no
	// longer exists in OpenVPN 2.6, and its servers push AES-128-GCM
	// whatever the file's cipher line says (2026-11-30): both sizes are
	// accepted as data ciphers. "compress" is its framing without an
	// algorithm, which the client must be allowed to accept.
	vendor := "client\nproto " + proto + "\nremote " + s.Host + " " + port + "\nresolv-retry infinite\nnobind\npersist-key\n" +
		"remote-cert-tls server\ncompress\nallow-compression yes\nreneg-sec 0\nkeepalive 5 30\n" +
		"data-ciphers AES-256-GCM:AES-128-GCM\ndata-ciphers-fallback AES-256-GCM\nauth SHA256\n" +
		"<ca>\n" + strings.TrimSpace(caCertificate) + "\n</ca>\nkey-direction 1\n<tls-auth>\n" + strings.TrimSpace(tlsAuthKey) + "\n</tls-auth>\n"
	if proto == "udp" {
		// Tell the server when the tunnel is stopped, so a UDP session
		// does not linger there against the plan's count of connections.
		vendor += "explicit-exit-notify 2\n"
	}
	// --tun-mtu / --mssfix clamp packet size below the pod MTU, as the
	// other OpenVPN providers do: larger packets let the login and small
	// probes through while every full-size page fetch stalls. The pushed
	// resolvers and IPv6 are filtered out: the pod keeps its resolver and
	// the runtime expects an IPv4 exit.
	ours := "\n# --- tundler ---\ndev " + tunnelInterface + "\ndev-type tun\n" + ovpn.Directives(socket) +
		"redirect-gateway def1\npull-filter ignore \"redirect-gateway\"\npull-filter ignore \"dhcp-option\"\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\n" +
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
func (TorGuard) Login(ctx context.Context) error {
	if _, _, err := credentials(); err != nil {
		return err
	}
	activeMu.Lock()
	loggedIn = true
	activeMu.Unlock()
	return nil
}

func (TorGuard) Logout(context.Context) error {
	activeMu.Lock()
	loggedIn = false
	activeMu.Unlock()
	return nil
}

func (TorGuard) LoggedIn(context.Context) bool {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return loggedIn
}

func (TorGuard) Locations(context.Context) []string {
	locations := make([]string, 0, len(servers))
	for _, s := range servers {
		locations = append(locations, s.location())
	}
	sort.Strings(locations)
	return locations
}

func (v TorGuard) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Connected: false, Provider: name, Location: location}
	user, pass, err := credentials()
	if err != nil {
		shared.Debugf("TorGuard: %v", err)
		return failed
	}
	var srv server
	if location == "" {
		srv = servers[rand.Intn(len(servers))]
		failed.Location = srv.location()
	} else if s, ok := find(location); ok {
		srv = s
	} else {
		shared.Debugf("TorGuard: unknown location %q", location)
		return failed
	}

	// One tunnel at a time: drop whatever we own before dialing.
	disconnect(ctx)

	for _, proto := range []string{"udp", "tcp"} {
		if ctx.Err() != nil {
			break
		}
		tunnel, err := ovpn.Start(ctx, ovpn.Options{Name: "TorGuard", RunDir: runDir, CD: runDir, User: user, Pass: pass, Timeout: connectTimeout},
			func(socket string) ([]byte, error) { return openVPNConfig(srv, proto, socket) })
		if errors.Is(err, ovpn.ErrAuthFailed) {
			// The credential was rejected: another transport cannot
			// help. Report it so the runtime holds.
			shared.Debugf("TorGuard: %s/%s: %v", srv.Name, proto, err)
			failed.AuthFailed = true
			return failed
		}
		if err != nil {
			shared.Debugf("TorGuard: %s/%s: %v", srv.Name, proto, err)
			continue
		}
		if !waitForRoute(ctx, tunnel) {
			shared.Debugf("TorGuard: %s/%s: connected but the default route never moved to %s", srv.Name, proto, tunnelInterface)
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
			_ = tunnel.Stop(stopCtx)
			cancel()
			continue
		}
		activeMu.Lock()
		current = &active{tunnel: tunnel, server: srv, proto: proto}
		activeMu.Unlock()
		return v.Status(ctx)
	}
	return failed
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
		shared.Debugf("TorGuard: %v", err)
	}
}

func (TorGuard) Disconnect(ctx context.Context) error {
	disconnect(ctx)
	return nil
}

// Daemonless marks the tunnel as an owned openvpn child (see
// provider.Daemonless).
func (TorGuard) Daemonless() {}

func (TorGuard) Connected(context.Context) bool {
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return a != nil && a.tunnel.Address() != "" && isOpenVPNConnected()
}

func (v TorGuard) Status(ctx context.Context) provider.Status {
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
		Region:    a.server.Name + " (" + a.proto + ")",
	}
}

func (TorGuard) ActiveLocation(context.Context) string {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if current == nil {
		return ""
	}
	return current.server.location()
}

func (TorGuard) Version(ctx context.Context) (string, error) {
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
