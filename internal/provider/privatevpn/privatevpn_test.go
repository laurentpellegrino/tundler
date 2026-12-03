package privatevpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

const vendorConfig = "remote se-got.example.host 1194 udp\r\nnobind\r\ndev tun\r\n\r\n# Options\r\ntun-ipv6\r\nremote-cert-tls server\r\nclient\r\ncomp-lzo\r\npersist-key\r\npersist-tun\r\nverb 3\r\nncp-disable\r\n\r\n# Crypto\r\ncipher AES-128-GCM\r\nauth SHA256\r\nauth-user-pass\r\n\r\n# Cert\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nroute should stay inside the block\r\n-----END CERTIFICATE-----\r\n</ca>\r\n<tls-auth>\r\n-----BEGIN OpenVPN Static key V1-----\r\ndev should stay inside the block\r\n-----END OpenVPN Static key V1-----\r\n</tls-auth>\r\nkey-direction 1\r\n"

func TestOpenVPNConfig(t *testing.T) {
	out, err := openVPNConfig([]byte(vendorConfig), "/run/privatevpn/x/mgmt.sock")
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(out)
	if strings.Contains(cfg, "\r") {
		t.Error("config kept carriage returns")
	}
	for _, kept := range []string{
		"remote se-got.example.host 1194 udp\n",
		"\ncomp-lzo\n",
		"cipher AES-128-GCM",
		"auth SHA256",
		"remote-cert-tls server",
		"key-direction 1",
		"route should stay inside the block",
		"dev should stay inside the block",
	} {
		if !strings.Contains(cfg, kept) {
			t.Errorf("config lost %q", kept)
		}
	}
	for _, ours := range []string{
		"dev " + tunnelInterface + "\n",
		"management \"/run/privatevpn/x/mgmt.sock\" unix",
		"management-query-passwords",
		"redirect-gateway def1\n",
		"pull-filter ignore \"redirect-gateway\"",
		"pull-filter ignore \"tun-mtu\"",
		"pull-filter ignore \"route-ipv6\"",
		"explicit-exit-notify 2\n",
		"tun-mtu 1320\n",
		"verb 0\n",
	} {
		if !strings.Contains(cfg, ours) {
			t.Errorf("config lacks %q", ours)
		}
	}
	head := cfg[:strings.Index(cfg, "# --- tundler ---")]
	for _, dropped := range []string{"\ndev tun\n", "verb 3", "tun-ipv6", "ncp-disable", "\nauth-user-pass\n"} {
		if strings.Contains(head, dropped) {
			t.Errorf("vendor part kept %q", dropped)
		}
	}
	if n := strings.Count(cfg, "auth-user-pass"); n != 1 {
		t.Errorf("auth-user-pass appears %d times, want 1", n)
	}
}

func TestOpenVPNConfigRefusals(t *testing.T) {
	if _, err := openVPNConfig([]byte("client\ndev tun\n"), "/run/privatevpn/x/mgmt.sock"); err == nil {
		t.Error("a config with no remote was accepted")
	}
	if _, err := openVPNConfig([]byte(vendorConfig), "/run/\"x\"/mgmt.sock"); err == nil {
		t.Error("a socket path with a quote was accepted")
	}
}

func TestParseFilename(t *testing.T) {
	cases := map[string]string{
		"PrivateVPN-SE-Gothenburg-TUN-1194.ovpn":       "se-gothenburg",
		"PrivateVPN-US-New York 2-TUN-1194.ovpn":       "us-new-york-2",
		"PrivateVPN-RU-St Petersburg-TUN-1194.ovpn":    "ru-st-petersburg",
		"PrivateVPN-CO-Bogotа-TUN-1194.ovpn":           "co-bogota",
		"PrivateVPN-VN-Ho Chi Minh City-TUN-1194.ovpn": "vn-ho-chi-minh-city",
		"PrivateVPN-UK-London 7-TUN-1194.ovpn":         "uk-london-7",
	}
	for file, want := range cases {
		s, ok := parseFilename(file)
		if !ok || s.Location != want {
			t.Errorf("parseFilename(%q) = %q, %v; want %q", file, s.Location, ok, want)
		}
		if s.Filename != file {
			t.Errorf("parseFilename(%q) kept filename %q", file, s.Filename)
		}
	}
	for _, file := range []string{
		"PrivateVPN-SE-Gothenburg-TUN-443.ovpn",
		"PrivateVPN-SE--TUN-1194.ovpn",
		"readme.txt",
		"PrivateVPN-SWE-Gothenburg-TUN-1194.ovpn.bak",
	} {
		if s, ok := parseFilename(file); ok {
			t.Errorf("parseFilename(%q) accepted as %q", file, s.Location)
		}
	}
}

// TestVendorFilenames runs the names of the vendor's archive (testdata)
// through the naming: every file is a location, no two share a name,
// and every name starts with a country the region walk knows.
func TestVendorFilenames(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "filenames.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]string)
	n := 0
	for _, file := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		n++
		s, ok := parseFilename(file)
		if !ok {
			t.Errorf("%q is not a location", file)
			continue
		}
		if other, dup := seen[s.Location]; dup {
			t.Errorf("%q and %q are both %q", file, other, s.Location)
		}
		seen[s.Location] = file
		for _, r := range s.Location {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				t.Errorf("location %q of %q has the character %q", s.Location, file, r)
			}
		}
		if _, ok := geo.GuessAlpha2(s.Location); !ok {
			t.Errorf("no country read from %q", s.Location)
		}
	}
	if n < 90 {
		t.Fatalf("only %d names in testdata", n)
	}
}

func TestLoadServersAndFind(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{
		"PrivateVPN-SE-Gothenburg-TUN-1194.ovpn",
		"PrivateVPN-US-New York 2-TUN-1194.ovpn",
		"PrivateVPN-US-New York 2-TUN-443.ovpn",
		"notes.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(vendorConfig), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldDir, oldCache := configDir, serverCache
	configDir, serverCache = dir, nil
	t.Cleanup(func() { configDir, serverCache = oldDir, oldCache })

	servers, err := loadServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0].Location != "se-gothenburg" || servers[1].Location != "us-new-york-2" {
		t.Fatalf("servers = %+v", servers)
	}
	if got := (PrivateVPN{}).Locations(nil); len(got) != 2 || got[1] != "us-new-york-2" {
		t.Errorf("Locations = %v", got)
	}
	if s, ok := find(servers, " US-New-York-2 "); !ok || s.Name != "US-New York 2" {
		t.Errorf("find = %+v, %v", s, ok)
	}
	if _, ok := find(servers, "us-new-york"); ok {
		t.Error("find matched a location that is not baked")
	}

	configDir, serverCache = t.TempDir(), nil
	if _, err := loadServers(); err == nil {
		t.Error("an empty directory gave servers")
	}
}
