// Package privatevpn drives PrivateVPN over OpenVPN directly (no
// provider daemon).
//
// The vendor publishes one self-contained .ovpn per location
// (PrivateVPN-<CC>-<City>[ <n>]-TUN-1194.ovpn: UDP 1194, one CA and
// one tls-auth key for the whole network). The image build
// (docker/providers/privatevpn/install.sh) bakes those whose server
// still has an address. A location is one file, named
// "<cc>-<city>[-<n>]" (locations.go); its hostname holds several
// addresses and the exit is another address of the same range. Connect
// keeps the file's server, keys and ciphers, and replaces the
// credential, routing and lifecycle directives.
//
// One shared account login serves every pod: the plan counts
// simultaneous connections, not devices, and the OpenVPN username is
// the account's email address. A UDP session that stops without notice
// would linger at the vendor and count against that limit, so every
// stop tells the server (explicit-exit-notify).
//
// One owned openvpn child per connection, supervised over a management
// socket (internal/shared/ovpn): password over the socket, AUTH_FAILED
// classified as an auth failure, a fixed tun interface, no process
// leaks.
package privatevpn

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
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
	name = "privatevpn"
	// tunnelInterface is the fixed tun name the tunnel comes up on
	// (15 characters is the kernel limit).
	tunnelInterface = "tun-privatevpn"
	// connectTimeout bounds one openvpn attempt: management startup,
	// TLS handshake and the CONNECTED state.
	connectTimeout = 35 * time.Second
	// routeTimeout bounds the wait for the default route to move to the
	// tunnel after CONNECTED.
	routeTimeout = 10 * time.Second
)

var (
	// configDir holds the baked vendor configs; runDir the
	// per-connection config and management socket (tmpfs in the image;
	// Unix socket paths are limited to 107 bytes). Variables for the
	// tests.
	configDir = "/etc/privatevpn/configs"
	runDir    = "/run/privatevpn"

	// Directives dropped from the vendor config before ours are
	// appended: credentials come over the management socket, the
	// interface is pinned, and verbosity, lifecycle, packet size and
	// routing are ours. tun-ipv6 and ncp-disable are leftovers that
	// OpenVPN 2.6 warns about or refuses.
	droppedDirectiveRe = regexp.MustCompile(`(?m)^[ \t]*(auth-user-pass|dev|dev-type|management[a-z-]*|verb|daemon|log|log-append|auth-retry|auth-nocache|connect-retry|connect-retry-max|connect-timeout|tun-mtu-extra|tun-mtu|mssfix|route|route-ipv6|route-delay|redirect-gateway|explicit-exit-notify|tun-ipv6|ncp-disable)\b.*\n?`)
	// Inline blocks (<ca>, <tls-auth>) are kept verbatim.
	inlineBlockRe = regexp.MustCompile(`(?s)<([a-z-]+)>.*?</[a-z-]+>`)
	remoteRe      = regexp.MustCompile(`(?m)^[ \t]*remote[ \t]+\S+`)

	serverCache   []server
	serverCacheMu sync.RWMutex

	activeMu sync.RWMutex
	current  *active
	loggedIn bool
)

// active is the current connection: the owned openvpn child plus what
// it was asked to connect to.
type active struct {
	tunnel *ovpn.Tunnel
	server server
}

type PrivateVPN struct{}

func init() {
	provider.Registry[name] = PrivateVPN{}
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

// loadServers indexes the baked .ovpn files, cached for the process
// lifetime (the directory only changes with an image rebuild).
func loadServers() ([]server, error) {
	serverCacheMu.RLock()
	if len(serverCache) > 0 {
		cached := append([]server(nil), serverCache...)
		serverCacheMu.RUnlock()
		return cached, nil
	}
	serverCacheMu.RUnlock()

	serverCacheMu.Lock()
	defer serverCacheMu.Unlock()
	if len(serverCache) > 0 {
		return append([]server(nil), serverCache...), nil
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", configDir, err)
	}
	var servers []server
	seen := make(map[string]bool)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		s, ok := parseFilename(e.Name())
		if !ok || seen[s.Location] {
			continue
		}
		seen[s.Location] = true
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("no PrivateVPN OpenVPN configs found in %s", configDir)
	}
	sort.Slice(servers, func(i, j int) bool { return servers[i].Location < servers[j].Location })
	serverCache = servers
	shared.Debugf("PrivateVPN: loaded %d OpenVPN configs", len(servers))
	return append([]server(nil), servers...), nil
}

// find returns the server a location names.
func find(servers []server, location string) (server, bool) {
	l := strings.ToLower(strings.TrimSpace(location))
	for _, s := range servers {
		if s.Location == l {
			return s, true
		}
	}
	return server{}, false
}

// openVPNConfig turns a vendor .ovpn into the config this provider
// runs: server, keys and ciphers kept; credential, routing and
// lifecycle handling replaced by ours. socket is the management socket
// path.
func openVPNConfig(vendor []byte, socket string) ([]byte, error) {
	if !ovpn.ValidSocket(socket) {
		return nil, errors.New("invalid PrivateVPN management socket path")
	}
	text := strings.ReplaceAll(string(vendor), "\r\n", "\n")
	if !remoteRe.MatchString(text) {
		return nil, errors.New("PrivateVPN config has no remote")
	}
	var blocks []string
	text = inlineBlockRe.ReplaceAllStringFunc(text, func(b string) string {
		blocks = append(blocks, b)
		return fmt.Sprintf("\x00BLOCK%d\x00", len(blocks)-1)
	})
	text = droppedDirectiveRe.ReplaceAllString(text, "")
	for i, b := range blocks {
		text = strings.Replace(text, fmt.Sprintf("\x00BLOCK%d\x00", i), b, 1)
	}
	text = strings.TrimRight(text, "\n") + "\n"
	// The vendor's comp-lzo stays: the servers push "comp-lzo no" and
	// expect its framing. The servers also push a default route, an MTU
	// of 1500 and IPv6 settings: the route is ours (one redirect-gateway,
	// not two), the packet size is clamped below the pod MTU as for the
	// other OpenVPN providers (larger packets let the login and small
	// probes through while every full-size page fetch stalls), and the
	// runtime expects an IPv4 exit. explicit-exit-notify frees the
	// account's connection the moment the tunnel stops.
	ours := "\n# --- tundler ---\ndev " + tunnelInterface + "\ndev-type tun\n" + ovpn.Directives(socket) +
		"redirect-gateway def1\npull-filter ignore \"redirect-gateway\"\n" +
		"pull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\npull-filter ignore \"tun-mtu\"\n" +
		"explicit-exit-notify 2\n" +
		"connect-retry-max 1\nconnect-timeout 15\ntun-mtu 1320\nmssfix 1280\nverb 0\n"
	return []byte(text + ours), nil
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

// Login only verifies that the account fields are present and the
// configs baked: the account is checked by the first connect.
func (PrivateVPN) Login(ctx context.Context) error {
	if _, _, err := credentials(); err != nil {
		return err
	}
	if _, err := loadServers(); err != nil {
		return err
	}
	activeMu.Lock()
	loggedIn = true
	activeMu.Unlock()
	return nil
}

func (PrivateVPN) Logout(context.Context) error {
	activeMu.Lock()
	loggedIn = false
	activeMu.Unlock()
	return nil
}

func (PrivateVPN) LoggedIn(context.Context) bool {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return loggedIn
}

func (PrivateVPN) Locations(context.Context) []string {
	servers, err := loadServers()
	if err != nil {
		return nil
	}
	locations := make([]string, 0, len(servers))
	for _, s := range servers {
		locations = append(locations, s.Location)
	}
	return locations
}

func (p PrivateVPN) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Connected: false, Provider: name, Location: location}
	user, pass, err := credentials()
	if err != nil {
		shared.Debugf("PrivateVPN: %v", err)
		return failed
	}
	servers, err := loadServers()
	if err != nil {
		shared.Debugf("PrivateVPN: %v", err)
		return failed
	}
	if location == "" {
		location = servers[rand.Intn(len(servers))].Location
		failed.Location = location
	}
	srv, ok := find(servers, location)
	if !ok {
		shared.Debugf("PrivateVPN: no config for location %q", location)
		return failed
	}

	// One tunnel at a time: drop whatever we own before dialing.
	disconnect(ctx)

	vendor, err := os.ReadFile(filepath.Join(configDir, srv.Filename))
	if err != nil {
		shared.Debugf("PrivateVPN: read %s: %v", srv.Filename, err)
		return failed
	}
	tunnel, err := ovpn.Start(ctx, ovpn.Options{Name: "PrivateVPN", RunDir: runDir, CD: configDir, User: user, Pass: pass, Timeout: connectTimeout},
		func(socket string) ([]byte, error) { return openVPNConfig(vendor, socket) })
	if errors.Is(err, ovpn.ErrAuthFailed) {
		// The account was rejected (or is at its connection limit):
		// report it so the runtime holds.
		shared.Debugf("PrivateVPN: %s: %v", srv.Location, err)
		failed.AuthFailed = true
		return failed
	}
	if err != nil {
		shared.Debugf("PrivateVPN: %s: %v", srv.Location, err)
		return failed
	}
	if !waitForRoute(ctx, tunnel) {
		shared.Debugf("PrivateVPN: %s: connected but the default route never moved to %s", srv.Location, tunnelInterface)
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
		_ = tunnel.Stop(stopCtx)
		cancel()
		return failed
	}
	activeMu.Lock()
	current = &active{tunnel: tunnel, server: srv}
	activeMu.Unlock()
	return p.Status(ctx)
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
		shared.Debugf("PrivateVPN: %v", err)
	}
}

func (PrivateVPN) Disconnect(ctx context.Context) error {
	disconnect(ctx)
	return nil
}

// Daemonless marks the tunnel as an owned openvpn child (see
// provider.Daemonless).
func (PrivateVPN) Daemonless() {}

func (PrivateVPN) Connected(context.Context) bool {
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return a != nil && a.tunnel.Address() != "" && isOpenVPNConnected()
}

func (p PrivateVPN) Status(ctx context.Context) provider.Status {
	if !p.Connected(ctx) {
		return provider.Status{Connected: false, Provider: name}
	}
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return provider.Status{
		Connected: true,
		Provider:  name,
		Location:  a.server.Location,
		Region:    a.server.Name,
	}
}

func (PrivateVPN) ActiveLocation(context.Context) string {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if current == nil {
		return ""
	}
	return current.server.Location
}

func (PrivateVPN) Version(ctx context.Context) (string, error) {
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
