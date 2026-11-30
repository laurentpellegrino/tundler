// Package mysteriumvpn drives Mysterium VPN over WireGuard (wg-quick, no
// vendor program in the pod).
//
// The vendor's Linux client is open source, and this provider speaks the
// same API: a signed-in seat asks for a tunnel to a country for a device
// named by its WireGuard public key, and receives a WireGuard
// configuration in which only the private key is missing (api.go).
//
// Signing in is a browser approval, done once outside the pods
// (scripts/mysteriumvpn-seat.py login); one seat serves every pod of the
// account, up to the plan's count of devices. What a pod holds is the
// seat's access token (field `access_token`), good for about a month;
// the same script renews it (`renew`), and a pod whose token is refused
// reads the stored one again before giving up. The pod's WireGuard key
// is derived from the seat and the pod's name, so a pod is the same
// device after a restart.
//
// The vendor has two kinds of exit addresses, and a location names both
// the country and the kind: "de" leaves from a home connection of a
// member of the vendor's network ("residential"), "de-hosting" from a
// data centre. The optional field `ip_type` keeps one kind only.
package mysteriumvpn

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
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
	name = "mysteriumvpn"
	// fieldAccessToken is the seat's access token; fieldIPType
	// optionally keeps one kind of exit address.
	fieldAccessToken = "access_token"
	fieldIPType      = "ip_type"

	kindResidential = "residential"
	kindHosting     = "hosting"
	// hostingSuffix marks a location that leaves from a data centre.
	hostingSuffix = "-hosting"

	// tunnelInterface is the WireGuard interface, named by its config
	// file as wg-quick does.
	tunnelInterface = "wg-myst"
	// handshakeWait bounds how long Connect waits for the first
	// handshake: without one the tunnel is not usable, and wg-quick
	// alone would not tell.
	handshakeWait = 15 * time.Second
	// handshakeFresh is how recent the last handshake must be for the
	// tunnel to count as up.
	handshakeFresh = 3 * time.Minute
)

// configDir holds the wg-quick config (tmpfs in the image). A variable
// for the tests.
var configDir = "/run/mysteriumvpn"

// session is what Login prepared: the API client, this pod's key and the
// locations.
type session struct {
	api       *api
	key       keyPair
	locations []string
}

var (
	mu     sync.Mutex
	sess   *session
	active string
	region string
)

type MysteriumVPN struct{}

func init() {
	provider.Registry[name] = MysteriumVPN{}
}

// locationOf names a country and a kind of exit address for the runtime.
func locationOf(country, kind string) string {
	if kind == kindHosting {
		return country + hostingSuffix
	}
	return country
}

// parseLocation is the inverse of locationOf.
func parseLocation(location string) (country, kind string, ok bool) {
	l := strings.ToLower(strings.TrimSpace(location))
	kind = kindResidential
	if strings.HasSuffix(l, hostingSuffix) {
		l, kind = strings.TrimSuffix(l, hostingSuffix), kindHosting
	}
	if len(l) != 2 || l[0] < 'a' || l[0] > 'z' || l[1] < 'a' || l[1] > 'z' {
		return "", "", false
	}
	return l, kind, true
}

// podName names this pod: part of what its WireGuard key is derived
// from.
func podName() string {
	if pod := os.Getenv("POD_NAME"); pod != "" {
		return pod
	}
	host, _ := os.Hostname()
	return host
}

// osVersion is the distribution's name, which the vendor's client sends
// with a connect.
func osVersion() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			if v = strings.Trim(strings.TrimSpace(v), `"'`); v != "" {
				return v
			}
		}
	}
	return "Linux"
}

// storedAccessToken reads the access token from the account directory
// as it is now: the Secret behind it is updated in place when the seat
// is renewed.
func storedAccessToken() (string, bool) {
	pool, err := accounts.Load(name)
	if err != nil || len(pool.Accounts) == 0 {
		return "", false
	}
	acct, err := pool.ForOrdinal(accounts.PodOrdinal())
	if err != nil {
		return "", false
	}
	return acct.Line(fieldAccessToken)
}

// Login prepares the seat: it reads the stored access token, derives
// this pod's key and loads the locations. The token itself is proved by
// the first Connect.
func (MysteriumVPN) Login(ctx context.Context) error {
	acct, err := accounts.Current(name)
	if err != nil {
		return err
	}
	access, err := acct.Require(fieldAccessToken)
	if err != nil {
		return err
	}
	kinds := []string{kindResidential, kindHosting}
	if only, ok := acct.Line(fieldIPType); ok {
		only = strings.ToLower(only)
		if only != kindResidential && only != kindHosting {
			return fmt.Errorf("account %q: field %q must be %q or %q", acct.ID, fieldIPType, kindResidential, kindHosting)
		}
		kinds = []string{only}
	}
	key, err := deriveKey(seedOf(access), podName())
	if err != nil {
		return fmt.Errorf("mysteriumvpn: %w", err)
	}

	a := newAPI(access, storedAccessToken)
	var locations []string
	for _, kind := range kinds {
		countries, err := a.countries(ctx, kind)
		if err != nil {
			if errors.Is(err, errRejected) {
				return fmt.Errorf("mysteriumvpn rejected the account login: %w", err)
			}
			return err
		}
		for _, c := range countries {
			locations = append(locations, locationOf(c, kind))
		}
	}
	if len(locations) == 0 {
		return errors.New("mysteriumvpn: the vendor lists no country")
	}
	sort.Strings(locations)

	mu.Lock()
	sess = &session{api: a, key: key, locations: locations}
	mu.Unlock()
	shared.Debugf("MysteriumVPN: %d locations", len(locations))
	return nil
}

func (MysteriumVPN) Logout(ctx context.Context) error {
	release(ctx)
	mu.Lock()
	sess = nil
	mu.Unlock()
	return nil
}

func (MysteriumVPN) LoggedIn(context.Context) bool {
	mu.Lock()
	defer mu.Unlock()
	return sess != nil
}

func (MysteriumVPN) Locations(context.Context) []string {
	mu.Lock()
	defer mu.Unlock()
	if sess == nil {
		return nil
	}
	return append([]string(nil), sess.locations...)
}

func configPath() string {
	return filepath.Join(configDir, tunnelInterface+".conf")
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

// down removes the local tunnel, whether wg-quick still knows it or only
// the interface is left from an earlier process in the same container.
func down(ctx context.Context) {
	if _, err := os.Stat(configPath()); err == nil {
		_, _ = shared.RunCmdSilent(ctx, "wg-quick", "down", configPath())
	}
	if _, err := shared.RunCmdSilent(ctx, "ip", "link", "show", tunnelInterface); err == nil {
		_, _ = shared.RunCmdSilent(ctx, "ip", "link", "del", tunnelInterface)
	}
	_ = os.Remove(configPath())
	mu.Lock()
	active, region = "", ""
	mu.Unlock()
}

// release removes the local tunnel and closes it at the vendor, which
// frees this device's place among the plan's devices.
func release(ctx context.Context) {
	mu.Lock()
	s, was := sess, active
	mu.Unlock()
	down(ctx)
	if s == nil || was == "" {
		return
	}
	// Once the tunnel is down, so that the call leaves by the pod's own
	// route.
	if err := s.api.disconnect(ctx, s.key.Public); err != nil {
		shared.Debugf("MysteriumVPN: closing the tunnel at the vendor: %v", err)
	}
}

func (MysteriumVPN) Connect(ctx context.Context, location string) provider.Status {
	failed := provider.Status{Provider: name, Location: location}
	mu.Lock()
	s := sess
	mu.Unlock()
	if s == nil {
		shared.Debugf("MysteriumVPN: connect before login")
		return failed
	}
	want := strings.ToLower(strings.TrimSpace(location))
	if want == "" {
		want = s.locations[rand.Intn(len(s.locations))]
	}
	country, kind, ok := parseLocation(want)
	if !ok {
		shared.Debugf("MysteriumVPN: unknown location %q", location)
		return failed
	}
	failed.Location = want

	// One tunnel at a time, and the vendor is asked from the pod's own
	// route: the previous tunnel goes first. The device keeps its place
	// at the vendor, which replaces its tunnel on the new request.
	down(ctx)

	conn, err := s.api.connect(ctx, s.key.Public, country, kind, osVersion())
	if err != nil {
		shared.Debugf("%v", err)
		if errors.Is(err, errRejected) {
			failed.AuthFailed = true
		}
		return failed
	}
	config, err := wgConfig(conn.WGConfig, s.key.Private)
	if err != nil {
		shared.Debugf("%v", err)
		return failed
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		shared.Debugf("MysteriumVPN: %v", err)
		return failed
	}
	if err := os.WriteFile(configPath(), []byte(config), 0o600); err != nil {
		shared.Debugf("MysteriumVPN: write config: %v", err)
		return failed
	}
	// The tunnel comes up in the main network namespace: the in-process
	// proxy dials from there, so it must hold the default route.
	if out, err := shared.RunCmdSilent(ctx, "wg-quick", "up", configPath()); err != nil {
		shared.Debugf("MysteriumVPN: wg-quick up for %s: %v: %s", want, err, lastLine(out))
		down(ctx)
		return failed
	}
	deadline := time.Now().Add(handshakeWait)
	for lastHandshake(ctx).IsZero() {
		if time.Now().After(deadline) || ctx.Err() != nil {
			shared.Debugf("MysteriumVPN: no handshake for %s", want)
			down(ctx)
			return failed
		}
		time.Sleep(300 * time.Millisecond)
	}
	where := strings.ToUpper(country) + " - " + kind
	if conn.City != "" {
		where += " (" + conn.City + ")"
	}
	mu.Lock()
	active, region = want, where
	mu.Unlock()
	return provider.Status{Connected: true, Provider: name, Location: want, Region: where}
}

func (MysteriumVPN) Disconnect(ctx context.Context) error {
	release(ctx)
	return nil
}

func (MysteriumVPN) Connected(ctx context.Context) bool {
	mu.Lock()
	up := active != ""
	mu.Unlock()
	if !up {
		return false
	}
	last := lastHandshake(ctx)
	return !last.IsZero() && time.Since(last) < handshakeFresh
}

func (m MysteriumVPN) Status(ctx context.Context) provider.Status {
	if !m.Connected(ctx) {
		return provider.Status{Provider: name}
	}
	mu.Lock()
	defer mu.Unlock()
	return provider.Status{Connected: true, Provider: name, Location: active, Region: region}
}

func (MysteriumVPN) ActiveLocation(context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	return active
}

func (MysteriumVPN) Version(ctx context.Context) (string, error) {
	out, err := shared.RunCmdSilent(ctx, "wg", "--version")
	if err != nil {
		return "", err
	}
	return lastLine(out), nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}
