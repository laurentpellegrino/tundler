package xvpn

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/accounts"
)

type entry struct {
	name string
	data string
	kind byte
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.data)), Typeflag: e.kind}
		if e.kind == tar.TypeDir {
			h.Size = 0
		}
		if e.kind == tar.TypeSymlink {
			h.Size, h.Linkname = 0, e.data
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte(e.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func seatArchive(t *testing.T) []byte {
	return archive(t,
		entry{"./", "", tar.TypeDir},
		entry{"./store/", "", tar.TypeDir},
		entry{"./store/aaaa", "one", tar.TypeReg},
		entry{"./key/data", "two", tar.TypeReg},
		entry{"./empty/", "", tar.TypeDir},
	)
}

func TestUnpackSeatReplacesTheDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store", "stale"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unpackSeat(seatArchive(t), dir); err != nil {
		t.Fatalf("unpackSeat: %v", err)
	}
	for name, want := range map[string]string{"store/aaaa": "one", "key/data": "two"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "store", "stale")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a file of the earlier state is still there")
	}
	if fi, err := os.Stat(filepath.Join(dir, "empty")); err != nil || !fi.IsDir() {
		t.Error("an empty directory of the seat was not made")
	}
}

func TestUnpackSeatWritesNothingOutsideAndKeepsTheStateOnABadArchive(t *testing.T) {
	for name, bad := range map[string][]byte{
		"leaves the directory": archive(t, entry{"../outside", "x", tar.TypeReg}),
		"absolute":             archive(t, entry{"/etc/outside", "x", tar.TypeReg}),
		"a link":               archive(t, entry{"store/aaaa", "one", tar.TypeReg}, entry{"link", "/etc/passwd", tar.TypeSymlink}),
		"no file":              archive(t, entry{"./store/", "", tar.TypeDir}),
		"not an archive":       []byte("hello"),
	} {
		parent := t.TempDir()
		dir := filepath.Join(parent, "state")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "kept"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := unpackSeat(bad, dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "kept")); err != nil {
			t.Errorf("%s: the earlier state was removed", name)
		}
		if _, err := os.Stat(filepath.Join(parent, "outside")); err == nil {
			t.Errorf("%s: a file was written outside the directory", name)
		}
	}
}

const premiumAccount = "Account: someone\nSubscription: Yearly premium for all platforms\nStatus: Automatically renews on 2027-12-01"

// seated installs the fake client on an account that holds a seat. The
// client names its account once the seat's files are in place.
func seated(t *testing.T, f *fake, accountAfterRestore string) {
	t.Helper()
	install(t, f)
	old := stateDir
	stateDir = t.TempDir()
	t.Cleanup(func() { stateDir = old })
	t.Setenv("TUNDLER_ACCOUNT_EMAIL", "")
	t.Setenv("TUNDLER_ACCOUNT_PASSWORD", "")
	// Wrapped like `base64` prints it.
	enc := base64.StdEncoding.EncodeToString(seatArchive(t))
	t.Setenv("TUNDLER_ACCOUNT_SESSION", enc[:20]+"\n"+enc[20:]+"\n")
	accounts.Reset()
	inner := runCmd
	runCmd = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == "systemctl" {
			f.calls = append(f.calls, strings.Join(append([]string{bin}, args...), " "))
			if args[0] == "start" {
				if _, err := os.Stat(filepath.Join(stateDir, "store", "aaaa")); err == nil {
					f.answers["xvpn account"] = accountAfterRestore
				} else {
					f.answers["xvpn account"] = notSignedIn
				}
			}
			return "", nil
		}
		return inner(ctx, bin, args...)
	}
}

func count(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestLoginRestoresTheSeatAndNeverSignsIn(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn, "xvpn location --update": "ok"}}
	seated(t, f, premiumAccount)
	x := XVPN{}
	if err := x.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if count(f.calls, "xvpn login") != 0 || f.ptyCalls != 0 {
		t.Fatal("a seat was signed in at the vendor")
	}
	stop, start := -1, -1
	for i, c := range f.calls {
		switch c {
		case "systemctl stop " + service:
			stop = i
		case "systemctl start " + service:
			start = i
		}
	}
	if stop < 0 || start < stop {
		t.Fatalf("the daemon was not stopped then started around the restore: %v", f.calls)
	}
	if !x.LoggedIn(context.Background()) {
		t.Fatal("not signed in after the restore")
	}
	// The client rewrites its files as it runs: a signed-in client keeps them.
	if err := os.WriteFile(filepath.Join(stateDir, "store", "aaaa"), []byte("rewritten"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := x.Login(context.Background()); err != nil {
		t.Fatalf("second Login: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(stateDir, "store", "aaaa")); string(got) != "rewritten" {
		t.Fatal("the files of a signed-in client were replaced")
	}
}

func TestARefusedSeatIsSaidSoAndNotRestoredInALoop(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn}}
	seated(t, f, notSignedIn)
	x := XVPN{}
	for i := 0; i < 4; i++ {
		if err := x.Login(context.Background()); !errors.Is(err, ErrSeatRefused) {
			t.Fatalf("attempt %d = %v, want ErrSeatRefused", i+1, err)
		}
	}
	if n := count(f.calls, "systemctl stop"); n != 1 {
		t.Fatalf("the refused seat was restored %d times, want once", n)
	}
}

func TestASeatOnAFreeAccountIsSaidSo(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn}}
	seated(t, f, freeAccount)
	if err := (XVPN{}).Login(context.Background()); !errors.Is(err, ErrNotPremium) {
		t.Fatalf("Login = %v, want ErrNotPremium", err)
	}
}

func TestABrokenSeatNamesTheFieldAndNotItsContent(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn}}
	seated(t, f, premiumAccount)
	t.Setenv("TUNDLER_ACCOUNT_SESSION", "not//base64!!secret")
	accounts.Reset()
	err := (XVPN{}).Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), FieldSession) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("Login = %v", err)
	}
}

func TestLogoutOfASeatForgetsItHereAndKeepsItAtTheVendor(t *testing.T) {
	f := &fake{answers: map[string]string{"xvpn status": disconnected, "xvpn account": notSignedIn, "xvpn location --update": "ok", "xvpn disconnect": "ok"}}
	seated(t, f, premiumAccount)
	x := XVPN{}
	if err := x.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := x.Logout(context.Background()); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if count(f.calls, "xvpn logout") != 0 || f.ptyCalls != 0 {
		t.Fatal("the seat was signed out at the vendor")
	}
	if left, _ := os.ReadDir(stateDir); len(left) != 0 {
		t.Fatalf("%d entries left in the client's state", len(left))
	}
	if x.LoggedIn(context.Background()) {
		t.Fatal("still signed in after Logout")
	}
}
