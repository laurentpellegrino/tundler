// Package airvpn drives AirVPN over WireGuard (wg-quick, no provider
// daemon).
//
// Nothing is baked into the image and nothing is prepared by hand: at
// Login the provider asks the vendor's bootstrap servers, with the
// account's username and password, for the account's device key and for
// the server list (bootstrap.go, the protocol of the vendor's own
// clients). A device key is a WireGuard private key, a preshared key and
// a fixed tunnel address; every server has the same public key and
// listens on one of its entry addresses.
//
// One account allows several simultaneous connections, and one device
// key serves them all as long as they go to DIFFERENT servers: two
// tunnels with one key on one server would take the session from each
// other. So the servers are dealt out between the pods of the account
// by ordinal (server i belongs to pod i mod slots): each pod only ever
// offers its own share, and no agreement between pods is needed.
package airvpn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/provider"
	"github.com/laurentpellegrino/tundler/internal/shared"
)

const (
	name = "airvpn"
	// fieldKey optionally names the device key to use (the account's
	// first key otherwise).
	fieldKey = "key"
	// tunnelInterface is the WireGuard interface, named by its config
	// file as wg-quick does.
	tunnelInterface = "wg-airvpn"
	// handshakeWait bounds how long Connect waits for the first
	// handshake: without one the key or the server is wrong, and
	// wg-quick alone would not tell.
	handshakeWait = 12 * time.Second
	// handshakeFresh is how recent the last handshake must be for the
	// tunnel to count as up (WireGuard renews it every two minutes
	// while traffic or keepalives flow).
	handshakeFresh = 3 * time.Minute
)

// configDir holds the wg-quick config (tmpfs in the image). A variable
// for the tests.
var configDir = "/run/airvpn"

// server is one WireGuard server of the vendor.
type server struct {
	Name     string // e.g. "Achernar"
	Country  string // two letters, lower case
	City     string
	Endpoint string // IPv4 entry address for WireGuard
}

// location names a server for the runtime: "<cc>-<name>", so the region
// walk reads the country from its first two letters.
func (s server) location() string {
	return s.Country + "-" + strings.ToLower(s.Name)
}

// session is what Login fetched: the device key and the catalog.
type session struct {
	key       userKey
	serverKey string
	servers   []server // this pod's share, sorted by name
	port      string
}

var (
	mu     sync.Mutex
	sess   *session
	active *server
)

type AirVPN struct{}

func init() {
	provider.Registry[name] = AirVPN{}
}

// share returns the servers of all that belong to the pod at ordinal
// among slots pods: the list is sorted by name and dealt out in turn,
// so two pods of one account never hold the same server. With one slot,
// or none declared, the pod holds them all.
func share(all []server, ordinal, slots int) []server {
	sorted := append([]server(nil), all...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	if slots <= 1 {
		return sorted
	}
	var mine []server
	for i, s := range sorted {
		if i%slots == ordinal%slots {
			mine = append(mine, s)
		}
	}
	return mine
}

// Login fetches the device key and the server list. It is the only
// place the account's password is used.
func (AirVPN) Login(ctx context.Context) error {
	acct, err := accounts.Current(name)
	if err != nil {
		return err
	}
	username, err := acct.Require(accounts.FieldUsername)
	if err != nil {
		return err
	}
	password, err := acct.Require(accounts.FieldPassword)
	if err != nil {
		return err
	}
	wanted, _ := acct.Line(fieldKey)

	answer, err := fetch(ctx, "user", username, password)
	if err != nil {
		return fmt.Errorf("airvpn: %w", err)
	}
	user, err := parseUser(answer)
	if err != nil {
		return fmt.Errorf("airvpn: %w", err)
	}
	if user.Message != "" {
		// The vendor's refusal, in its own words (wrong login, expired
		// plan). It names no secret.
		return fmt.Errorf("airvpn rejected the account login: %s", user.Message)
	}
	var key *userKey
	for i := range user.Keys {
		if wanted == "" || user.Keys[i].Name == wanted {
			key = &user.Keys[i]
			break
		}
	}
	if key == nil || key.PrivateKey == "" || key.IPv4 == "" || user.WGPublicKey == "" {
		return fmt.Errorf("airvpn rejected the account login: no usable WireGuard device key %q on the account", wanted)
	}

	answer, err = fetch(ctx, "manifest", username, password)
	if err != nil {
		return fmt.Errorf("airvpn: %w", err)
	}
	all, port, err := parseManifest(answer)
	if err != nil {
		return fmt.Errorf("airvpn: %w", err)
	}
	mine := share(all, accounts.PodOrdinal(), acct.Slots)
	if len(mine) == 0 {
		return fmt.Errorf("airvpn: no server left for this pod among %d", len(all))
	}

	mu.Lock()
	sess = &session{key: *key, serverKey: user.WGPublicKey, servers: mine, port: port}
	mu.Unlock()
	shared.Debugf("AirVPN: device key %q, %d of %d servers for this pod, WireGuard port %s", key.Name, len(mine), len(all), port)
	return nil
}

func (AirVPN) Logout(ctx context.Context) error {
	down(ctx)
	mu.Lock()
	sess = nil
	mu.Unlock()
	return nil
}

func (AirVPN) LoggedIn(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return sess != nil
}

func (AirVPN) Locations(context.Context) []string {
	mu.Lock()
	defer mu.Unlock()
	if sess == nil {
		return nil
	}
	out := make([]string, 0, len(sess.servers))
	for _, s := range sess.servers {
		out = append(out, s.location())
	}
	sort.Strings(out)
	return out
}

func configPath() string {
	return filepath.Join(configDir, tunnelInterface+".conf")
}

// wgConfig renders the wg-quick config for one server. No DNS line: the
// pod keeps its own resolver. IPv4 only: the runtime expects an IPv4
// exit.
func wgConfig(s *session, srv server) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s:%s
PersistentKeepalive = 15
`, s.key.PrivateKey, s.key.IPv4, s.serverKey, s.key.Preshared, srv.Endpoint, s.port)
}

// lastHandshake returns the time of the tunnel's last handshake, zero
// when there was none or the interface is absent.
func lastHandshake(ctx context.Context) time.Time {
	out, err := shared.RunCmdSilent(ctx, "wg", "show", tunnelInterface, "latest-handshakes")
	if err != nil {
		return time.Time{}
	}
	fields := strings.Fields(out)
	if len(fields) < 2 {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
	if err != nil || sec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// down removes the tunnel, whether wg-quick still knows it or only the
// interface is left from an earlier process in the same container.
func down(ctx context.Context) {
	if _, err := os.Stat(configPath()); err == nil {
		_, _ = shared.RunCmdSilent(ctx, "wg-quick", "down", configPath())
	}
	if _, err := shared.RunCmdSilent(ctx, "ip", "link", "show", tunnelInterface); err == nil {
		_, _ = shared.RunCmdSilent(ctx, "ip", "link", "del", tunnelInterface)
	}
	_ = os.Remove(configPath())
	mu.Lock()
	active = nil
	mu.Unlock()
}

func (a AirVPN) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Provider: name, Location: location}
	mu.Lock()
	s := sess
	mu.Unlock()
	if s == nil {
		shared.Debugf("AirVPN: connect before login")
		return failed
	}
	var srv *server
	want := strings.ToLower(strings.TrimSpace(location))
	for i := range s.servers {
		if want == "" || s.servers[i].location() == want {
			srv = &s.servers[i]
			break
		}
	}
	if srv == nil {
		shared.Debugf("AirVPN: unknown location %q", location)
		return failed
	}
	failed.Location = srv.location()

	// One tunnel at a time, and never a leftover interface: wg-quick
	// refuses to bring up one that exists.
	down(ctx)

	if err := os.MkdirAll(configDir, 0o700); err != nil {
		shared.Debugf("AirVPN: %v", err)
		return failed
	}
	if err := os.WriteFile(configPath(), []byte(wgConfig(s, *srv)), 0o600); err != nil {
		shared.Debugf("AirVPN: write config: %v", err)
		return failed
	}
	// The tunnel comes up in the main network namespace: the in-process
	// proxy dials from there, so it must hold the default route.
	if out, err := shared.RunCmdSilent(ctx, "wg-quick", "up", configPath()); err != nil {
		shared.Debugf("AirVPN: wg-quick up for %s: %v: %s", srv.Name, err, lastLine(out))
		down(ctx)
		return failed
	}
	deadline := time.Now().Add(handshakeWait)
	for lastHandshake(ctx).IsZero() {
		if time.Now().After(deadline) || ctx.Err() != nil {
			// The server never answered: it is down, or it no longer
			// knows the device key.
			shared.Debugf("AirVPN: no handshake with %s (%s:%s)", srv.Name, srv.Endpoint, s.port)
			down(ctx)
			return failed
		}
		time.Sleep(300 * time.Millisecond)
	}
	mu.Lock()
	active = srv
	mu.Unlock()
	return provider.Status{Connected: true, Provider: name, Location: srv.location(), Region: region(*srv)}
}

func (AirVPN) Disconnect(ctx context.Context) error {
	down(ctx)
	return nil
}

func (AirVPN) Connected(ctx context.Context) bool {
	mu.Lock()
	up := active != nil
	mu.Unlock()
	if !up {
		return false
	}
	last := lastHandshake(ctx)
	return !last.IsZero() && time.Since(last) < handshakeFresh
}

func (a AirVPN) Status(ctx context.Context) provider.Status {
	if !a.Connected(ctx) {
		return provider.Status{Provider: name}
	}
	mu.Lock()
	defer mu.Unlock()
	st := provider.Status{Connected: true, Provider: name}
	if active != nil {
		st.Location = active.location()
		st.Region = region(*active)
	}
	return st
}

func (AirVPN) ActiveLocation(context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	if active == nil {
		return ""
	}
	return active.location()
}

func (AirVPN) Version(ctx context.Context) (string, error) {
	out, err := shared.RunCmdSilent(ctx, "wg", "--version")
	if err != nil {
		return "", err
	}
	return lastLine(out), nil
}

func region(s server) string {
	return strings.ToUpper(s.Country) + " - " + s.City + " (" + s.Name + ")"
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}
