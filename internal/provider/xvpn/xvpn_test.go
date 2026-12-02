package xvpn

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laurentpellegrino/tundler/internal/accounts"
	"github.com/laurentpellegrino/tundler/internal/geo"
	"github.com/laurentpellegrino/tundler/internal/shared/ptyrun"
)

func listing(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/locations.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseLocationsKeepsTheLeavesOfTheTree(t *testing.T) {
	locs := parseLocations(listing(t))
	bySlug := map[string]location{}
	for _, l := range locs {
		if _, dup := bySlug[l.Slug]; dup {
			t.Fatalf("slug %q appears twice", l.Slug)
		}
		bySlug[l.Slug] = l
	}
	if len(locs) < 150 {
		t.Fatalf("parsed %d places, the listing holds many more", len(locs))
	}
	for slug, want := range map[string]location{
		// a server under a city under a state
		"us-los-angeles-104": {Code: "a0e0db6", Path: "United States / California / Los Angeles / Los Angeles-104"},
		// a city with no server rows
		"us-fremont": {Code: "c2fa607", Path: "United States / California / Fremont"},
		// a server straight under its country
		"sg-singapore-20": {Code: "26fd7eb", Path: "Singapore / Singapore-20"},
		// a country with nothing under it
		"ar":          {Code: "9499f61", Path: "Argentina"},
		"au-adelaide": {Code: "23969d1", Path: "Australia / Adelaide"},
	} {
		got, ok := bySlug[slug]
		if !ok {
			t.Errorf("%s is missing", slug)
			continue
		}
		if got.Code != want.Code || got.Path != want.Path {
			t.Errorf("%s = {%s %s}, want {%s %s}", slug, got.Code, got.Path, want.Code, want.Path)
		}
	}
	for _, l := range locs {
		if strings.Contains(l.Path, "Fastest") || strings.Contains(l.Path, "Everest") {
			t.Errorf("%s (%s) is not a place", l.Slug, l.Path)
		}
	}
	// A row with children is not offered: the client would choose among them.
	for _, parent := range []string{"us", "us-california", "us-los-angeles", "sg", "gb-london"} {
		if _, ok := bySlug[parent]; ok {
			t.Errorf("%s has children and should not be a place", parent)
		}
	}
}

func TestTheRegionWalkReadsTheCountryOfNearlyEveryPlace(t *testing.T) {
	locs := parseLocations(listing(t))
	var unknown []string
	for _, l := range locs {
		if _, ok := geo.GuessAlpha2(l.Slug); !ok {
			unknown = append(unknown, l.Slug)
		}
	}
	if len(unknown)*20 > len(locs) {
		t.Fatalf("%d of %d places have no country the walk can read: %v", len(unknown), len(locs), unknown)
	}
	if code, _ := geo.GuessAlpha2("us-los-angeles-104"); code != "US" {
		t.Fatalf("us-los-angeles-104 read as %q", code)
	}
}

func TestConnectedComparesTheWholeState(t *testing.T) {
	for out, want := range map[string]bool{
		"Status: DisConnected\nNotice: Manually disconnected from X-VPN": false,
		"Location: Singapore-20\nProtocol: Auto\nStatus: Connected":      true,
		"\x1b[0;32mStatus: Connected\x1b[0m":                             true,
		"Status: Connecting":                                             false,
		"Status: Disconnecting":                                          false,
		"ERROR: Please login to your premium account first.":             false,
		"": false,
	} {
		if got := connected(out); got != want {
			t.Errorf("connected(%q) = %v, want %v", out, got, want)
		}
	}
}

// fake replaces the two ways the provider reaches the client.
type fake struct {
	t        *testing.T
	answers  map[string]string // by "xvpn <args>"
	calls    []string
	ptyOut   string
	ptyErr   error
	ptySteps []ptyrun.Step
	ptyCalls int
}

func install(t *testing.T, f *fake) {
	t.Helper()
	f.t = t
	oldCmd, oldQuiet, oldPTY := runCmd, runQuiet, runPTY
	runCmd = func(_ context.Context, bin string, args ...string) (string, error) {
		key := strings.Join(append([]string{bin}, args...), " ")
		f.calls = append(f.calls, key)
		out, ok := f.answers[key]
		if !ok {
			return "", errors.New("exit status 1")
		}
		if strings.HasPrefix(out, "ERROR:") {
			return out, errors.New("exit status 1")
		}
		return out, nil
	}
	runQuiet = func(ctx context.Context, bin string, args ...string) (string, error) {
		return runCmd(ctx, bin, args...)
	}
	runPTY = func(_ context.Context, steps []ptyrun.Step, bin string, args ...string) (string, error) {
		f.ptyCalls++
		f.ptySteps = steps
		return f.ptyOut, f.ptyErr
	}
	oldNow := now
	reset := func() {
		mu.Lock()
		catalog, active = nil, ""
		held.err, held.until = nil, time.Time{}
		mu.Unlock()
	}
	reset()
	t.Cleanup(func() {
		runCmd, runQuiet, runPTY, now = oldCmd, oldQuiet, oldPTY, oldNow
		reset()
	})
	accounts.Reset()
	t.Cleanup(accounts.Reset)
	t.Setenv("TUNDLER_ACCOUNT_EMAIL", "someone@example.org")
	t.Setenv("TUNDLER_ACCOUNT_PASSWORD", "s3cret")
}

const (
	notSignedIn  = "ERROR: Please login to your premium account first. Use `xvpn login`."
	disconnected = "Status: DisConnected\nNotice: Manually disconnected from X-VPN"
)

func TestLoginTypesTheEmailThenThePassword(t *testing.T) {
	f := &fake{
		answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn, "xvpn location --update": "Location Update Succeed."},
		ptyOut:  "Your email: <hidden>\nYour password: \n| Log in\nLogin Success.",
	}
	install(t, f)
	if err := (XVPN{}).Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if f.ptyCalls != 1 || len(f.ptySteps) != 2 {
		t.Fatalf("the prompts were answered %d time(s) with %d step(s)", f.ptyCalls, len(f.ptySteps))
	}
	if f.ptySteps[0].Reply != "someone@example.org" || f.ptySteps[1].Reply != "s3cret" {
		t.Fatalf("wrong replies or wrong order: %+v", f.ptySteps)
	}
	if last := f.calls[len(f.calls)-1]; last != "xvpn location --update" {
		t.Fatalf("the list of places was not refreshed after the login, last call %q", last)
	}
}

func TestLoginDoesNothingWhenTheClientIsSignedIn(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": "Account: someone\nSubscription: Yearly premium for all platforms\nStatus: Renews on 2027-12-01"}}
	install(t, f)
	if err := (XVPN{}).Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if f.ptyCalls != 0 {
		t.Fatal("a signed-in client was asked to log in again: one more login against the vendor")
	}
}

func TestLoginTellsARefusedPairFromAFullAccount(t *testing.T) {
	for out, want := range map[string]error{
		"Your email: <hidden>\nYour password: \nLogin Failed. Wrong email or password.":                                          ErrCredentialsRefused,
		"Login failed, reached the maximum number of logged-in devices.\nPlease go to the account page to unlink extra devices.": ErrDeviceLimit,
	} {
		f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn}, ptyOut: out, ptyErr: errors.New("exit status 1")}
		install(t, f)
		if err := (XVPN{}).Login(context.Background()); !errors.Is(err, want) {
			t.Errorf("Login after %q = %v, want %v", out, err, want)
		}
	}
}

func TestLoginReportsAnAnswerItDoesNotKnow(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn}, ptyOut: "Your email: <hidden>\nSomething new happened."}
	install(t, f)
	err := (XVPN{}).Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Something new happened.") {
		t.Fatalf("Login = %v, want an error quoting the client's last line", err)
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Fatal("the password is in the error")
	}
}

func TestConnectGivesTheClientThePlacesCode(t *testing.T) {
	f := &fake{answers: map[string]string{
		"xvpn location":        "", // set below
		"xvpn status":          "Location: Singapore-20\nProtocol: Auto\nStatus: Connected",
		"xvpn disconnect":      "Status: Disconnecting",
		"xvpn connect 26fd7eb": "Status: Connect Succeed",
	}}
	install(t, f)
	f.answers["xvpn location"] = listing(t)

	st := (XVPN{}).Connect(context.Background(), "sg-singapore-20")
	if !st.Connected || st.Location != "sg-singapore-20" || st.Region != "Singapore / Singapore-20" || st.Provider != "xvpn" {
		t.Fatalf("status after connect: %+v", st)
	}
	joined := strings.Join(f.calls, " | ")
	if !strings.Contains(joined, "xvpn connect 26fd7eb") {
		t.Fatalf("the client was not given the code: %s", joined)
	}
	if strings.Index(joined, "xvpn disconnect") > strings.Index(joined, "xvpn connect 26fd7eb") {
		t.Fatalf("a connected client must be disconnected before it changes place: %s", joined)
	}
	if got := (XVPN{}).ActiveLocation(context.Background()); got != "sg-singapore-20" {
		t.Fatalf("ActiveLocation = %q", got)
	}
}

func TestConnectToAPlaceTheClientDoesNotListIsNotAttempted(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected}}
	install(t, f)
	f.answers["xvpn location"] = listing(t)
	if st := (XVPN{}).Connect(context.Background(), "zz-nowhere"); st.Connected || st.AuthFailed {
		t.Fatalf("status: %+v", st)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "xvpn connect") {
			t.Fatalf("the client was asked to connect: %s", c)
		}
	}
}

func TestConnectWithAnEndedSessionIsAnAuthFailure(t *testing.T) {
	f := &fake{answers: map[string]string{
		"xvpn status":          disconnected,
		"xvpn connect 26fd7eb": "ERROR: Please login to your Premium account.",
	}}
	install(t, f)
	f.answers["xvpn location"] = listing(t)
	if st := (XVPN{}).Connect(context.Background(), "sg-singapore-20"); st.Connected || !st.AuthFailed {
		t.Fatalf("status: %+v, want AuthFailed", st)
	}
}

func TestLocationsAnswersBeforeAnyLogin(t *testing.T) {
	f := &fake{answers: map[string]string{}}
	install(t, f)
	f.answers["xvpn location"] = listing(t)
	if got := (XVPN{}).Locations(context.Background()); len(got) < 150 {
		t.Fatalf("%d places", len(got))
	}
}

func TestARefusedPairIsNotSentAgainUntilItChanges(t *testing.T) {
	f := &fake{
		answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn, "xvpn location --update": "Location Update Succeed."},
		ptyOut:  "Login Failed. Wrong email or password.",
		ptyErr:  errors.New("exit status 1"),
	}
	install(t, f)
	clock := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	x := XVPN{}

	// The runtime retries a failed login for as long as the pod lives.
	for i := 0; i < 5; i++ {
		if err := x.Login(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if f.ptyCalls != 1 {
		t.Fatalf("the refused pair was sent %d times, want once", f.ptyCalls)
	}

	// A corrected password is tried at once.
	t.Setenv("TUNDLER_ACCOUNT_PASSWORD", "the-right-one")
	accounts.Reset()
	f.ptyOut, f.ptyErr = "Login Success.", nil
	if err := x.Login(context.Background()); err != nil {
		t.Fatalf("Login with the corrected pair: %v", err)
	}
	if f.ptyCalls != 2 {
		t.Fatalf("the corrected pair was not tried (%d logins)", f.ptyCalls)
	}
}

func TestARefusedPairIsTriedAgainAfterADay(t *testing.T) {
	f := &fake{
		answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn},
		ptyOut:  "Login Failed. Wrong email or password.",
		ptyErr:  errors.New("exit status 1"),
	}
	install(t, f)
	clock := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	x := XVPN{}
	_ = x.Login(context.Background())
	clock = clock.Add(23 * time.Hour)
	_ = x.Login(context.Background())
	if f.ptyCalls != 1 {
		t.Fatalf("%d logins within the day, want 1", f.ptyCalls)
	}
	clock = clock.Add(2 * time.Hour)
	_ = x.Login(context.Background())
	if f.ptyCalls != 2 {
		t.Fatalf("%d logins after the day, want 2", f.ptyCalls)
	}
}

func TestAFullAccountIsTriedAgainSooner(t *testing.T) {
	f := &fake{
		answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn},
		ptyOut:  "Login failed, reached the maximum number of logged-in devices.",
		ptyErr:  errors.New("exit status 1"),
	}
	install(t, f)
	clock := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return clock }
	x := XVPN{}
	_ = x.Login(context.Background())
	clock = clock.Add(10 * time.Minute)
	if err := x.Login(context.Background()); !errors.Is(err, ErrDeviceLimit) || f.ptyCalls != 1 {
		t.Fatalf("within the hold: err=%v logins=%d", err, f.ptyCalls)
	}
	clock = clock.Add(25 * time.Minute)
	_ = x.Login(context.Background())
	if f.ptyCalls != 2 {
		t.Fatalf("%d logins after the hold, want 2", f.ptyCalls)
	}
}

const freeAccount = "Account: someone\nSubscription: Free account\nStatus: Ended on"

func TestLoginWithATokenNeedsNoTerminal(t *testing.T) {
	f := &fake{answers: map[string]string{
		"xvpn status":                   disconnected,
		"xvpn account":                  notSignedIn,
		"xvpn login --token tok-123456": "| Log in\nLogin Success.\nAccount: someone\nSubscription: Yearly premium for all platforms\nStatus: Renews on 2027-12-01",
		"xvpn location --update":        "Location Update Succeed.",
	}}
	install(t, f)
	t.Setenv("TUNDLER_ACCOUNT_TOKEN", "tok-123456")
	accounts.Reset()
	if err := (XVPN{}).Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if f.ptyCalls != 0 {
		t.Fatal("the email and password prompts were answered although a token was given")
	}
}

func TestAFreeAccountIsSaidSoAndNotSignedInAgain(t *testing.T) {
	f := &fake{answers: map[string]string{
		"xvpn status":                   disconnected,
		"xvpn account":                  notSignedIn,
		"xvpn login --token tok-123456": "Login Success.\n" + freeAccount,
	}}
	install(t, f)
	t.Setenv("TUNDLER_ACCOUNT_TOKEN", "tok-123456")
	accounts.Reset()
	x := XVPN{}
	if err := x.Login(context.Background()); !errors.Is(err, ErrNotPremium) {
		t.Fatalf("Login = %v, want ErrNotPremium", err)
	}
	// From then on the client is signed in: the runtime's retries ask the
	// client for the plan, they do not log in again.
	f.answers["xvpn account"] = freeAccount
	logins := 0
	for i := 0; i < 4; i++ {
		if err := x.Login(context.Background()); !errors.Is(err, ErrNotPremium) {
			t.Fatalf("retry %d = %v, want ErrNotPremium", i+1, err)
		}
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "xvpn login") {
			logins++
		}
	}
	if logins != 1 {
		t.Fatalf("%d logins against the vendor, want 1", logins)
	}
}

func TestARefusedTokenIsNotSentAgainAndNeverPrinted(t *testing.T) {
	f := &fake{answers: map[string]string{
		"xvpn status":  disconnected,
		"xvpn account": notSignedIn,
	}}
	install(t, f)
	t.Setenv("TUNDLER_ACCOUNT_TOKEN", "tok-expired")
	accounts.Reset()
	x := XVPN{}
	var err error
	for i := 0; i < 3; i++ {
		err = x.Login(context.Background())
		if err == nil {
			t.Fatal("a refused token signed in")
		}
		if strings.Contains(err.Error(), "tok-expired") {
			t.Fatalf("the token is in the error: %v", err)
		}
	}
	logins := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "xvpn login") {
			logins++
		}
	}
	if logins != 1 {
		t.Fatalf("the refused token was sent %d times, want once", logins)
	}
}

func TestLogoutAnswersTheConfirmation(t *testing.T) {
	f := &fake{answers: map[string]string{}, ptyOut: "Are you sure you want to logout?[yes/no] <hidden>\nLogout Success."}
	install(t, f)
	if err := (XVPN{}).Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if len(f.ptySteps) != 1 || f.ptySteps[0].Reply != "yes" || !strings.Contains(f.ptySteps[0].Prompt, "yes/no") {
		t.Fatalf("the confirmation was not answered: %+v", f.ptySteps)
	}
}

func TestLogoutOfASignedOutClientIsNotAnError(t *testing.T) {
	f := &fake{answers: map[string]string{}, ptyOut: notSignedIn, ptyErr: ptyrun.ErrPromptNotSeen}
	install(t, f)
	if err := (XVPN{}).Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
}
