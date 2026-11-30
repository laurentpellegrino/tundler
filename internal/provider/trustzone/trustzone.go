// Package trustzone drives Trust.Zone over OpenVPN directly (no
// provider daemon).
//
// The vendor's servers are SoftEther with its OpenVPN interface on port
// 443, one hostname per location (<code>.trust.zone). Its config files
// are one config repeated with another hostname, so nothing is
// downloaded: the location list (servers.go) and the config template
// live here. The servers present a public wildcard certificate for
// *.trust.zone, re-issued every year by whichever public authority the
// vendor uses, so the config trusts the system's certificate store and
// pins the certificate name rather than carrying a copy of an
// intermediate that expires.
//
// The login is the VPN credential pair shown in the vendor's account
// area, not the account login; one pair serves as many pods as the plan
// allows connections.
//
// One owned openvpn child per connection, supervised over a management
// socket (internal/shared/ovpn): password over the socket, AUTH_FAILED
// classified as an auth failure, a fixed tun interface, no process
// leaks. UDP is tried first, TCP is the fallback for the same location.
package trustzone

import (
	"context"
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
	name = "trustzone"
	// Account fields: the VPN credential pair, named as the vendor's
	// account area names them.
	fieldUser = "vpn-username"
	fieldPass = "vpn-password"
	domain    = "trust.zone"
	port      = "443"
	// systemCAs is the distribution's public certificate store.
	systemCAs = "/etc/ssl/certs/ca-certificates.crt"
	// tunnelInterface is the fixed tun name the tunnel comes up on
	// (15 characters is the kernel limit).
	tunnelInterface = "tun-trustzone"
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
var runDir = "/run/trustzone"

var (
	activeMu sync.RWMutex
	current  *active
	loggedIn bool
)

// server is one location of the vendor: its code is the hostname label
// and the location name alike ("fr", "us-east", "uk-man"). A code
// starts with the country code, so the region walk reads the country
// from it.
type server struct {
	Host string
}

func (s server) location() string { return s.Host }

// active is the current connection: the owned openvpn child plus what
// it was asked to connect to.
type active struct {
	tunnel *ovpn.Tunnel
	server server
	proto  string
}

type TrustZone struct{}

func init() {
	provider.Registry[name] = TrustZone{}
}

func credentials() (user, pass string, err error) {
	acct, err := accounts.Current(name)
	if err != nil {
		return "", "", err
	}
	if user, err = acct.Require(fieldUser); err != nil {
		return "", "", err
	}
	if pass, err = acct.Require(fieldPass); err != nil {
		return "", "", err
	}
	return user, pass, nil
}

// find resolves a Locations() entry.
func find(location string) (server, bool) {
	want := strings.ToLower(strings.TrimSpace(location))
	for _, s := range servers {
		if s.Host == want {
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
		return nil, errors.New("invalid Trust.Zone management socket path")
	}
	if proto != "udp" && proto != "tcp" {
		return nil, fmt.Errorf("unknown transport %q", proto)
	}
	host := s.Host + "." + domain
	// From the vendor's file, minus its credential, interface, resolver
	// and verbosity lines. The servers negotiate no cipher, so the one
	// they speak is named as the data cipher and as the fallback, or
	// OpenVPN 2.6 refuses it. The certificate is checked against the
	// system store and must be the vendor's wildcard.
	vendor := "client\nproto " + proto + "\nremote " + host + " " + port + "\nresolv-retry infinite\nnobind\npersist-key\n" +
		"cipher AES-256-CBC\ndata-ciphers AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\nauth SHA512\n" +
		"ca " + systemCAs + "\nverify-x509-name \"*." + domain + "\" name\nremote-cert-tls server\nping 3\nping-restart 10\n"
	// --tun-mtu / --mssfix clamp packet size below the pod MTU, as the
	// other OpenVPN providers do: larger packets let the login and small
	// probes through while every full-size page fetch stalls. The pushed
	// resolvers and IPv6 are filtered out: the pod keeps its resolver and
	// the runtime expects an IPv4 exit.
	ours := "\n# --- tundler ---\ndev " + tunnelInterface + "\ndev-type tun\n" + ovpn.Directives(socket) +
		"redirect-gateway def1\npull-filter ignore \"dhcp-option\"\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\n" +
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
func (TrustZone) Login(ctx context.Context) error {
	if _, _, err := credentials(); err != nil {
		return err
	}
	activeMu.Lock()
	loggedIn = true
	activeMu.Unlock()
	return nil
}

func (TrustZone) Logout(context.Context) error {
	activeMu.Lock()
	loggedIn = false
	activeMu.Unlock()
	return nil
}

func (TrustZone) LoggedIn(context.Context) bool {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return loggedIn
}

func (TrustZone) Locations(context.Context) []string {
	locations := make([]string, 0, len(servers))
	for _, s := range servers {
		locations = append(locations, s.location())
	}
	sort.Strings(locations)
	return locations
}

func (v TrustZone) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Connected: false, Provider: name, Location: location}
	user, pass, err := credentials()
	if err != nil {
		shared.Debugf("Trust.Zone: %v", err)
		return failed
	}
	var srv server
	if location == "" {
		srv = servers[rand.Intn(len(servers))]
		failed.Location = srv.location()
	} else if s, ok := find(location); ok {
		srv = s
	} else {
		shared.Debugf("Trust.Zone: unknown location %q", location)
		return failed
	}

	// One tunnel at a time: drop whatever we own before dialing.
	disconnect(ctx)

	for _, proto := range []string{"udp", "tcp"} {
		if ctx.Err() != nil {
			break
		}
		tunnel, err := ovpn.Start(ctx, ovpn.Options{Name: "Trust.Zone", RunDir: runDir, CD: runDir, User: user, Pass: pass, Timeout: connectTimeout},
			func(socket string) ([]byte, error) { return openVPNConfig(srv, proto, socket) })
		if errors.Is(err, ovpn.ErrAuthFailed) {
			// The credential was rejected: another transport cannot
			// help. Report it so the runtime holds.
			shared.Debugf("Trust.Zone: %s/%s: %v", srv.Host, proto, err)
			failed.AuthFailed = true
			return failed
		}
		if err != nil {
			shared.Debugf("Trust.Zone: %s/%s: %v", srv.Host, proto, err)
			continue
		}
		if !waitForRoute(ctx, tunnel) {
			shared.Debugf("Trust.Zone: %s/%s: connected but the default route never moved to %s", srv.Host, proto, tunnelInterface)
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
		shared.Debugf("Trust.Zone: %v", err)
	}
}

func (TrustZone) Disconnect(ctx context.Context) error {
	disconnect(ctx)
	return nil
}

// Daemonless marks the tunnel as an owned openvpn child (see
// provider.Daemonless).
func (TrustZone) Daemonless() {}

func (TrustZone) Connected(context.Context) bool {
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return a != nil && a.tunnel.Address() != "" && isOpenVPNConnected()
}

func (v TrustZone) Status(ctx context.Context) provider.Status {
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
		Region:    strings.ToUpper(a.server.Host) + " (" + a.proto + ")",
	}
}

func (TrustZone) ActiveLocation(context.Context) string {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if current == nil {
		return ""
	}
	return current.server.location()
}

func (TrustZone) Version(ctx context.Context) (string, error) {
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
