// Package xvpn drives the official X-VPN command-line client for Linux:
// one binary that is both the daemon (`xvpn serve`, a systemd unit of
// the image) and the command that talks to it over a socket.
//
// What the provider relies on, from the client's own help and answers
// (2.0.0):
//
//   - `xvpn login --token <token>` signs in with the short-lived login
//     token of the account's settings page (valid about a quarter of an
//     hour): the only way in for an account that has a name and no
//     email. With no token, `xvpn login` asks for the account's email,
//     then for its password with the terminal's echo off, and refuses a
//     plain pipe: the prompts are answered on a pseudo-terminal
//     (internal/shared/ptyrun).
//   - A free account signs in but is refused every connection ("Please
//     login to your Premium account"); `xvpn account` names the plan.
//     Each signed-in client is one of the account's devices.
//   - The session lives in files under /usr/local/var: restored into a
//     new container, the client is still signed in. An account that holds
//     such a stored session (a seat, see seat.go) is never signed in from
//     the pod: the session is put back when the client has none.
//   - `xvpn location` prints the places as a tree, each row with a
//     7-hex code that `xvpn connect <code>` takes. It answers before
//     any login.
//   - `xvpn status` prints "Status: <state>" among other lines.
//
// The client sets up its own interface, routes and DNS. It does not say
// which address the tunnel leaves from: the runtime's egress probe
// finds it.
package xvpn

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/provider"
	"github.com/laurentpellegrino/tundler/internal/shared"
	"github.com/laurentpellegrino/tundler/internal/shared/ptyrun"
)

const (
	bin  = "xvpn"
	name = bin

	// FieldEmail is the account's sign-in email. The account's password
	// is the usual password field. Neither is needed when a stored
	// session (FieldSession) or a login token (the usual token field) is
	// given.
	FieldEmail = "email"

	daemonWait   = 60 * time.Second
	loginTimeout = 90 * time.Second

	// How long a refusal is remembered. The runtime retries a failed
	// login for as long as the pod lives, and here every retry is a
	// password login against the account: a refused pair is not sent
	// again until it changes or a day has passed, a full account not
	// before someone had time to unlink a device.
	refusedHold     = 24 * time.Hour
	deviceLimitHold = 30 * time.Minute
)

// ErrCredentialsRefused is returned by Login when the vendor answered
// that the email or the password is wrong. Trying again with the same
// pair cannot work and counts against the account.
var ErrCredentialsRefused = errors.New("xvpn: the vendor refused the email or the password")

// ErrDeviceLimit is returned by Login when the account already has as
// many signed-in devices as its plan allows.
var ErrDeviceLimit = errors.New("xvpn: the account has reached its number of signed-in devices")

// ErrNotPremium is returned by Login when the client is signed in to an
// account whose plan the vendor does not let this client connect with.
var ErrNotPremium = errors.New("xvpn: the account is signed in but has no premium plan, the client refuses to connect")

type XVPN struct{}

func init() { provider.Registry[name] = XVPN{} }

// Replaced by tests, so they never reach a real client installed on the
// machine running them.
var (
	runCmd = shared.RunCmd
	// runQuiet keeps the answer out of the log: the account's name, the
	// few hundred rows of the list of places, the status read at every
	// watchdog tick.
	runQuiet = shared.RunCmdSilent
	runPTY   = ptyrun.Run
)

var (
	mu sync.RWMutex
	// catalog is the last parsed `xvpn location`, by slug.
	catalog map[string]location
	// active is the slug Connect was last given.
	active string
	// held is the last refusal of a login: which pair, why, until when.
	held struct {
		pair  [sha256.Size]byte
		err   error
		until time.Time
	}
	now = time.Now
)

func pairOf(email, password string) [sha256.Size]byte {
	return sha256.Sum256([]byte(email + "\x00" + password))
}

// refusal returns the vendor's last verdict on this pair while it is
// still held, nil otherwise.
func refusal(pair [sha256.Size]byte) error {
	mu.RLock()
	defer mu.RUnlock()
	if held.err != nil && held.pair == pair && now().Before(held.until) {
		return fmt.Errorf("%w (not tried again before %s)", held.err, held.until.UTC().Format(time.RFC3339))
	}
	return nil
}

func hold(pair [sha256.Size]byte, err error, d time.Duration) {
	mu.Lock()
	held.pair, held.err, held.until = pair, err, now().Add(d)
	mu.Unlock()
}

// login is what the account gives to sign in with: a seat, else a login
// token, else its email and password.
type login struct {
	seat                   []byte
	token, email, password string
}

func credentials() (login, error) {
	// Fresh: a value corrected in the mounted secret is read at the next
	// attempt, with no restart.
	acct, err := accounts.Fresh(name)
	if err != nil {
		return login{}, err
	}
	if encoded, ok := acct.Field(FieldSession); ok && strings.TrimSpace(encoded) != "" {
		seat, err := decodeSeat(encoded)
		if err != nil {
			return login{}, fmt.Errorf("account %q: field %q: %w", acct.ID, FieldSession, err)
		}
		return login{seat: seat}, nil
	}
	if token, ok := acct.Line(accounts.FieldToken); ok && token != "" {
		return login{token: token}, nil
	}
	var l login
	if l.email, err = acct.Require(FieldEmail); err != nil {
		return login{}, err
	}
	if l.password, err = acct.Require(accounts.FieldPassword); err != nil {
		return login{}, err
	}
	return l, nil
}

// waitForDaemon waits until the client's daemon answers: at boot
// systemd starts it alongside the runtime.
func waitForDaemon(ctx context.Context) error {
	deadline := time.Now().Add(daemonWait)
	for {
		out, err := runQuiet(ctx, bin, "status")
		if err == nil && field(out, "Status") != "" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("xvpn: the client's daemon does not answer: %s", firstLine(out))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func firstLine(out string) string {
	out = strings.TrimSpace(stripANSI(out))
	if i := strings.IndexByte(out, '\n'); i >= 0 {
		return out[:i]
	}
	return out
}

func (XVPN) LoggedIn(ctx context.Context) bool {
	out, err := runQuiet(ctx, bin, "account")
	return err == nil && !needsLogin(out)
}

// needsLogin reports the client's refusal of a command for want of a
// signed-in account, or of a premium one ("ERROR: Please login to your
// premium account first. Use `xvpn login`.").
func needsLogin(out string) bool {
	return strings.Contains(strings.ToLower(out), "please login")
}

// premium reads the plan `xvpn account` prints ("Subscription: Free
// account"). An answer with no plan line is not held against the account.
func premium(accountOut string) bool {
	return !strings.Contains(strings.ToLower(field(accountOut, "Subscription")), "free")
}

func (x XVPN) Login(ctx context.Context) error {
	l, err := credentials()
	if err != nil {
		return err
	}
	token, email, password := l.token, l.email, l.password
	if err := waitForDaemon(ctx); err != nil {
		return err
	}
	if out, err := runQuiet(ctx, bin, "account"); err == nil && !needsLogin(out) {
		if !premium(out) {
			return ErrNotPremium
		}
		return nil
	}
	if l.seat != nil {
		// First start in this container, or the files were lost. The
		// client rewrites them as it runs, so they are only replaced
		// when they no longer sign it in.
		key := sha256.Sum256(l.seat)
		if err := refusal(key); err != nil {
			return err
		}
		if err := restoreSeat(ctx, l.seat); err != nil {
			return err
		}
		out, err := runQuiet(ctx, bin, "account")
		if needsLogin(out) {
			// Putting the same files back cannot do better.
			hold(key, ErrSeatRefused, refusedHold)
			return ErrSeatRefused
		}
		if err != nil {
			return fmt.Errorf("xvpn: the client does not name its account: %v: %s", err, lastLine(out))
		}
		if !premium(out) {
			return ErrNotPremium
		}
		// The seat is stored without the list of places.
		_, _ = runQuiet(ctx, bin, "location", "--update")
		return nil
	}
	pair := pairOf(email, password+token)
	if err := refusal(pair); err != nil {
		return err
	}
	loginCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	var out string
	if token != "" {
		out, err = runQuiet(loginCtx, bin, "login", "--token", token)
		out = strings.ReplaceAll(out, token, "<hidden>")
	} else {
		out, err = runPTY(loginCtx, []ptyrun.Step{
			{Prompt: "email:", Reply: email},
			{Prompt: "password:", Reply: password},
		}, bin, "login")
	}
	lower := strings.ToLower(stripANSI(out))
	switch {
	case strings.Contains(lower, "wrong email or password"):
		hold(pair, ErrCredentialsRefused, refusedHold)
		return ErrCredentialsRefused
	case strings.Contains(lower, "maximum number of logged-in devices"):
		hold(pair, ErrDeviceLimit, deviceLimitHold)
		return ErrDeviceLimit
	case strings.Contains(lower, "login success"):
		if !premium(out) {
			return ErrNotPremium
		}
		// The list of places the image was built with may be old.
		_, _ = runQuiet(ctx, bin, "location", "--update")
		return nil
	}
	if err == nil {
		err = errors.New("no answer the provider knows")
	}
	if token != "" {
		// A token is good for minutes and a refused one stays refused:
		// it is not sent again until it changes.
		hold(pair, ErrCredentialsRefused, refusedHold)
	}
	return fmt.Errorf("xvpn login failed: %w: %s", err, lastLine(out))
}

// lastLine returns the last non-empty line of the client's output: its
// verdict, after the prompts and the progress animation.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(stripANSI(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// Logout signs the client out, which frees the device the vendor counted
// for it. The client asks "Are you sure you want to logout?[yes/no]" and
// cancels on anything but a typed yes. A seat is only forgotten in this
// container: signed out at the vendor, it could not be restored again.
func (XVPN) Logout(ctx context.Context) error {
	if l, err := credentials(); err == nil && l.seat != nil {
		_, _ = runCmd(ctx, bin, "disconnect")
		return forgetSeat(ctx)
	}
	out, err := runPTY(ctx, []ptyrun.Step{{Prompt: "[yes/no]", Reply: "yes"}}, bin, "logout")
	if needsLogin(out) {
		return nil // already signed out
	}
	if errors.Is(err, ptyrun.ErrPromptNotSeen) && !strings.Contains(strings.ToLower(out), "cancel") {
		return nil // a client that signs out without asking
	}
	return err
}

func (XVPN) Locations(ctx context.Context) []string {
	locs := list(ctx)
	slugs := make([]string, 0, len(locs))
	for _, l := range locs {
		slugs = append(slugs, l.Slug)
	}
	return slugs
}

// list reads the client's places and remembers them by slug.
func list(ctx context.Context) []location {
	out, _ := runQuiet(ctx, bin, "location")
	locs := parseLocations(out)
	if len(locs) == 0 {
		return nil
	}
	bySlug := make(map[string]location, len(locs))
	for _, l := range locs {
		bySlug[l.Slug] = l
	}
	mu.Lock()
	catalog = bySlug
	mu.Unlock()
	return locs
}

func lookup(ctx context.Context, slug string) (location, bool) {
	mu.RLock()
	l, ok := catalog[slug]
	mu.RUnlock()
	if ok {
		return l, true
	}
	list(ctx)
	mu.RLock()
	defer mu.RUnlock()
	l, ok = catalog[slug]
	return l, ok
}

func (x XVPN) Connect(ctx context.Context, slug string) provider.Status {
	args := []string{"connect"}
	if slug == "" {
		args = append(args, "--fastest")
	} else {
		l, ok := lookup(ctx, slug)
		if !ok {
			shared.Debugf("[xvpn] %q is not a place the client lists", slug)
			return provider.Status{Connected: false}
		}
		args = append(args, l.Code)
	}
	// The client changes place only from a disconnected state.
	if x.Connected(ctx) {
		_, _ = runCmd(ctx, bin, "disconnect")
	}
	// See rttables.go: the names file is mended before the client reads
	// it and ended properly after the client wrote to it.
	keepRouteTables()
	out, _ := runCmd(ctx, bin, args...)
	keepRouteTables()
	if needsLogin(out) {
		// The session ended on the vendor's side (signed out from the
		// account page, plan ended): the runtime holds instead of
		// connecting again and again.
		return provider.Status{Connected: false, AuthFailed: true}
	}
	mu.Lock()
	active = slug
	mu.Unlock()
	return x.Status(ctx)
}

func (XVPN) Connected(ctx context.Context) bool {
	out, _ := runQuiet(ctx, bin, "status")
	return connected(out)
}

// connected reads the state line of `xvpn status`. The client writes the
// other state as "DisConnected", which contains the word: the value is
// compared whole.
func connected(statusOut string) bool {
	return strings.EqualFold(field(statusOut, "Status"), "Connected")
}

func (XVPN) Disconnect(ctx context.Context) error {
	mu.Lock()
	active = ""
	mu.Unlock()
	_, err := runCmd(ctx, bin, "disconnect")
	return err
}

func (x XVPN) ActiveLocation(ctx context.Context) string {
	if !x.Connected(ctx) {
		return ""
	}
	mu.RLock()
	defer mu.RUnlock()
	return active
}

func (XVPN) Status(ctx context.Context) provider.Status {
	out, _ := runQuiet(ctx, bin, "status")
	if !connected(out) {
		return provider.Status{Connected: false}
	}
	mu.RLock()
	slug := active
	region := catalog[slug].Path
	mu.RUnlock()
	if region == "" {
		region = field(out, "Location")
	}
	return provider.Status{
		Connected: true,
		Location:  slug,
		Region:    region,
		Provider:  name,
	}
}

func (XVPN) Version(ctx context.Context) (string, error) {
	out, err := runQuiet(ctx, bin, "version")
	if err != nil {
		return "", err
	}
	if v := shared.ExtractVersion(out); v != "" {
		return v, nil
	}
	return strings.TrimSpace(out), nil
}
