// Package privadovpn drives PrivadoVPN over OpenVPN directly (no
// provider daemon).
//
// The vendor publishes one self-contained .ovpn per server
// (<city>-<nnn>.default.ovpn: UDP 1194, one CA for the whole network),
// baked into the image by docker/providers/privadovpn/install.sh. A
// city is a three-letter airport code and holds one to ten servers;
// Connect picks the chosen city's servers in random order, keeps each
// file's transport and keys, and replaces the credential, routing and
// lifecycle directives. The "tcp-scramble" variants need a patched
// OpenVPN and are not used.
//
// One shared account login serves every pod: the plan counts
// simultaneous connections, not devices.
//
// One owned openvpn child per connection, supervised over a management
// socket (internal/shared/ovpn): password over the socket, AUTH_FAILED
// classified as an auth failure, a fixed tun interface, no process
// leaks.
package privadovpn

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
	name = "privadovpn"
	// tunnelInterface is the fixed tun name the tunnel comes up on
	// (15 characters is the kernel limit).
	tunnelInterface = "tun-privado"
	// connectTimeout bounds one openvpn attempt: management startup,
	// TLS handshake and the CONNECTED state.
	connectTimeout = 35 * time.Second
	// routeTimeout bounds the wait for the default route to move to the
	// tunnel after CONNECTED.
	routeTimeout = 10 * time.Second
	// serversPerConnect bounds how many servers of a city one Connect
	// tries: each attempt is a login.
	serversPerConnect = 2
)

var (
	// configDir holds the baked vendor configs; runDir the
	// per-connection config and management socket (tmpfs in the image;
	// Unix socket paths are limited to 107 bytes). Variables for the
	// tests.
	configDir = "/etc/privadovpn/configs"
	runDir    = "/run/privadovpn"

	// Upstream filename format: <city>-<nnn>.default.ovpn, e.g.
	// ams-030.default.ovpn.
	filenameRe = regexp.MustCompile(`^([a-z]{3})-([0-9]+)\.default\.ovpn$`)
	// Directives dropped from the vendor config before ours are
	// appended: credentials come over the management socket, the
	// interface is pinned, verbosity, lifecycle and packet size are
	// ours, and so is routing (the vendor replaces the default route
	// outright and routes IPv6, where the runtime expects an IPv4 exit
	// behind a redirect-gateway).
	droppedDirectiveRe = regexp.MustCompile(`(?m)^[ \t]*(auth-user-pass|dev|dev-type|management[a-z-]*|verb|daemon|log|log-append|auth-retry|auth-nocache|connect-retry|connect-retry-max|connect-timeout|tun-mtu-extra|tun-mtu|mssfix|route|route-ipv6|route-delay|redirect-gateway|data-ciphers|data-ciphers-fallback)\b.*\n?`)
	// Inline blocks (<ca>) are kept verbatim.
	inlineBlockRe = regexp.MustCompile(`(?s)<([a-z-]+)>.*?</[a-z-]+>`)
	remoteRe      = regexp.MustCompile(`(?m)^[ \t]*remote[ \t]+\S+`)

	serverCache   []server
	serverCacheMu sync.RWMutex

	activeMu sync.RWMutex
	current  *active
	loggedIn bool
)

// server is one baked .ovpn.
type server struct {
	City     string // airport code, e.g. "ams"
	Number   string // e.g. "030"
	Filename string
}

// active is the current connection: the owned openvpn child plus what
// it was asked to connect to.
type active struct {
	tunnel   *ovpn.Tunnel
	server   server
	location string
}

type PrivadoVPN struct{}

func init() {
	provider.Registry[name] = PrivadoVPN{}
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
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := filenameRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		servers = append(servers, server{City: m[1], Number: m[2], Filename: e.Name()})
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("no PrivadoVPN OpenVPN configs found in %s", configDir)
	}
	serverCache = servers
	shared.Debugf("PrivadoVPN: loaded %d OpenVPN configs", len(servers))
	return append([]server(nil), servers...), nil
}

// candidates returns up to serversPerConnect servers of the location's
// city, in random order.
func candidates(servers []server, location string) []server {
	city := cityOf(location)
	var out []server
	for _, s := range servers {
		if s.City == city {
			out = append(out, s)
		}
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	if len(out) > serversPerConnect {
		out = out[:serversPerConnect]
	}
	return out
}

// openVPNConfig turns a vendor .ovpn into the config this provider
// runs: server, keys and ciphers kept; credential, routing and
// lifecycle handling replaced by ours. socket is the management socket
// path.
func openVPNConfig(vendor []byte, socket string) ([]byte, error) {
	if !ovpn.ValidSocket(socket) {
		return nil, errors.New("invalid PrivadoVPN management socket path")
	}
	text := strings.ReplaceAll(string(vendor), "\r\n", "\n")
	if !remoteRe.MatchString(text) {
		return nil, errors.New("PrivadoVPN config has no remote")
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
	// The vendor's `cipher AES-256-CBC` is all its servers speak: OpenVPN
	// 2.6 needs it named as a data cipher and as the fallback, or it
	// refuses to negotiate. redirect-gateway def1 adds the host route to
	// the server that the vendor's bare default-route replacement lacks.
	// --tun-mtu / --mssfix clamp packet size below the pod MTU, as the
	// other OpenVPN providers do: larger packets let the login and small
	// probes through while every full-size page fetch stalls.
	ours := "\n# --- tundler ---\ndev " + tunnelInterface + "\ndev-type tun\n" + ovpn.Directives(socket) +
		"data-ciphers AES-256-GCM:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\n" +
		"redirect-gateway def1\npull-filter ignore \"route-ipv6\"\npull-filter ignore \"ifconfig-ipv6\"\n" +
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
func (PrivadoVPN) Login(ctx context.Context) error {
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

func (PrivadoVPN) Logout(context.Context) error {
	activeMu.Lock()
	loggedIn = false
	activeMu.Unlock()
	return nil
}

func (PrivadoVPN) LoggedIn(context.Context) bool {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return loggedIn
}

// Locations lists the cities, one entry each whatever their number of
// servers.
func (PrivadoVPN) Locations(context.Context) []string {
	servers, err := loadServers()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var locations []string
	for _, s := range servers {
		l := locationOf(s.City)
		if seen[l] {
			continue
		}
		seen[l] = true
		locations = append(locations, l)
	}
	sort.Strings(locations)
	return locations
}

func (p PrivadoVPN) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Connected: false, Provider: name, Location: location}
	user, pass, err := credentials()
	if err != nil {
		shared.Debugf("PrivadoVPN: %v", err)
		return failed
	}
	servers, err := loadServers()
	if err != nil {
		shared.Debugf("PrivadoVPN: %v", err)
		return failed
	}
	if location == "" {
		location = locationOf(servers[rand.Intn(len(servers))].City)
		failed.Location = location
	}
	tries := candidates(servers, location)
	if len(tries) == 0 {
		shared.Debugf("PrivadoVPN: no config for location %q", location)
		return failed
	}

	// One tunnel at a time: drop whatever we own before dialing.
	disconnect(ctx)

	for _, srv := range tries {
		if ctx.Err() != nil {
			break
		}
		vendor, err := os.ReadFile(filepath.Join(configDir, srv.Filename))
		if err != nil {
			shared.Debugf("PrivadoVPN: read %s: %v", srv.Filename, err)
			continue
		}
		tunnel, err := ovpn.Start(ctx, ovpn.Options{Name: "PrivadoVPN", RunDir: runDir, CD: configDir, User: user, Pass: pass, Timeout: connectTimeout},
			func(socket string) ([]byte, error) { return openVPNConfig(vendor, socket) })
		if errors.Is(err, ovpn.ErrAuthFailed) {
			// The account was rejected: another server cannot help.
			// Report it so the runtime holds.
			shared.Debugf("PrivadoVPN: %s: %v", srv.Filename, err)
			failed.AuthFailed = true
			return failed
		}
		if err != nil {
			shared.Debugf("PrivadoVPN: %s: %v", srv.Filename, err)
			continue
		}
		if !waitForRoute(ctx, tunnel) {
			shared.Debugf("PrivadoVPN: %s: connected but the default route never moved to %s", srv.Filename, tunnelInterface)
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
			_ = tunnel.Stop(stopCtx)
			cancel()
			continue
		}
		activeMu.Lock()
		current = &active{tunnel: tunnel, server: srv, location: location}
		activeMu.Unlock()
		return p.Status(ctx)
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
		shared.Debugf("PrivadoVPN: %v", err)
	}
}

func (PrivadoVPN) Disconnect(ctx context.Context) error {
	disconnect(ctx)
	return nil
}

// Daemonless marks the tunnel as an owned openvpn child (see
// provider.Daemonless).
func (PrivadoVPN) Daemonless() {}

func (PrivadoVPN) Connected(context.Context) bool {
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return a != nil && a.tunnel.Address() != "" && isOpenVPNConnected()
}

func (p PrivadoVPN) Status(ctx context.Context) provider.Status {
	if !p.Connected(ctx) {
		return provider.Status{Connected: false, Provider: name}
	}
	activeMu.RLock()
	a := current
	activeMu.RUnlock()
	return provider.Status{
		Connected: true,
		Provider:  name,
		Location:  a.location,
		Region:    strings.ToUpper(a.server.City) + "-" + a.server.Number,
	}
}

func (PrivadoVPN) ActiveLocation(context.Context) string {
	activeMu.RLock()
	defer activeMu.RUnlock()
	if current == nil {
		return ""
	}
	return current.location
}

func (PrivadoVPN) Version(ctx context.Context) (string, error) {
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
