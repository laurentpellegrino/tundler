package xvpn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepairRouteTables(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"the client's line has no line break":    {"#\n200 vpn\n\n200 isp2", "#\n200 vpn\n\n200 isp2\n"},
		"the helper's line was glued to it":      {"#\n200 vpn\n\n200 isp2200 vpn\n", "#\n200 vpn\n\n200 isp2\n200 vpn\n"},
		"glued twice over two restarts":          {"200 vpn\n\n200 isp2200 vpn\n\n200 isp2200 vpn\n", "200 vpn\n\n200 isp2\n200 vpn\n\n200 isp2\n200 vpn\n"},
		"a sound file is left alone":             {"# local\n255 local\n200 vpn\n200 isp2\n", "# local\n255 local\n200 vpn\n200 isp2\n"},
		"a comment naming the helper is not cut": {"# was 200 vpn\n", "# was 200 vpn\n"},
		"empty":                                  {"", ""},
	} {
		if got := repairRouteTables(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestKeepRouteTablesRewritesOnlyABrokenFile(t *testing.T) {
	old := rtTables
	rtTables = filepath.Join(t.TempDir(), "rt_tables")
	t.Cleanup(func() { rtTables = old })
	keepRouteTables() // no file: nothing to do, no panic
	if err := os.WriteFile(rtTables, []byte("200 vpn\n\n200 isp2200 vpn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keepRouteTables()
	got, _ := os.ReadFile(rtTables)
	if string(got) != "200 vpn\n\n200 isp2\n200 vpn\n" {
		t.Fatalf("file = %q", got)
	}
}
