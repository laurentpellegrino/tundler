package airvpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

// readAssoc is the server's side of assoc.
func readAssoc(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("line without a separator: %q", line)
		}
		name, err1 := base64.StdEncoding.DecodeString(k)
		value, err2 := base64.StdEncoding.DecodeString(v)
		if err1 != nil || err2 != nil {
			t.Fatalf("line is not base64: %q", line)
		}
		out[string(name)] = value
	}
	return out
}

// A stand-in bootstrap server: it must be able to read the request with
// its private key and the client must read its answer.
func TestFetchSpeaksTheBootstrapProtocol(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const answer = `<user wg_public_key="server-key"><keys><key name="Default" wg_private_key="k" wg_preshared="p" wg_ipv4="10.0.0.2/32"/></keys></user>`
	var got map[string][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		s, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("s"))
		d, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("d"))
		plain, err := rsa.DecryptPKCS1v15(nil, private, s)
		if err != nil {
			t.Errorf("s does not open with the server key: %v", err)
			return
		}
		session := readAssoc(t, plain)
		block, err := aes.NewCipher(session["key"])
		if err != nil {
			t.Error(err)
			return
		}
		cipher.NewCBCDecrypter(block, session["iv"]).CryptBlocks(d, d)
		params, err := unpad(d)
		if err != nil {
			t.Error(err)
			return
		}
		got = readAssoc(t, params)
		out := pad([]byte(answer))
		cipher.NewCBCEncrypter(block, session["iv"]).CryptBlocks(out, out)
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	savedURLs, savedKey := bootstrapURLs, bootstrapKey
	bootstrapURLs, bootstrapKey = []string{"http://127.0.0.1:1", srv.URL}, &private.PublicKey
	defer func() { bootstrapURLs, bootstrapKey = savedURLs, savedKey }()

	raw, err := fetch(t.Context(), "user", "someone", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != answer {
		t.Errorf("answer = %q", raw)
	}
	for name, want := range map[string]string{"login": "someone", "password": "secret", "act": "user"} {
		if string(got[name]) != want {
			t.Errorf("server read %s = %q, want %q", name, got[name], want)
		}
	}
	user, err := parseUser(raw)
	if err != nil || user.WGPublicKey != "server-key" || len(user.Keys) != 1 || user.Keys[0].IPv4 != "10.0.0.2/32" {
		t.Errorf("parseUser = %+v, %v", user, err)
	}
}

func TestTheShippedBootstrapKeyIsUsable(t *testing.T) {
	if bootstrapKey.N.BitLen() != 4096 || bootstrapKey.E != 65537 {
		t.Errorf("bootstrap key: %d bits, exponent %d", bootstrapKey.N.BitLen(), bootstrapKey.E)
	}
	if len(bootstrapURLs) == 0 {
		t.Error("no bootstrap address")
	}
}

const sampleManifest = `<manifest>
 <modes>
  <mode type="openvpn" protocol="udp" port="443" entry_index="0"/>
  <mode type="wireguard" protocol="udp" port="1637" entry_index="2"/>
  <mode type="wireguard" protocol="udp" port="51820" entry_index="2"/>
 </modes>
 <servers>
  <server name="Achernar" country_code="ch" location="Zurich" ips_entry="192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,2001:db8::1"/>
  <server name="Alderamin" country_code="NL" location="Alblasserdam" ips_entry="198.51.100.1,198.51.100.2,198.51.100.3,198.51.100.4"/>
  <server name="Short" country_code="us" location="Nowhere" ips_entry="203.0.113.1"/>
 </servers>
</manifest>`

func TestParseManifest(t *testing.T) {
	servers, port, err := parseManifest([]byte(sampleManifest))
	if err != nil {
		t.Fatal(err)
	}
	if port != "1637" {
		t.Errorf("port = %q, want the first WireGuard mode's", port)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2 (one has no third IPv4 entry address): %+v", len(servers), servers)
	}
	if servers[0].Endpoint != "192.0.2.3" || servers[1].Endpoint != "198.51.100.3" {
		t.Errorf("endpoints = %s, %s; want the third IPv4 entry address of each", servers[0].Endpoint, servers[1].Endpoint)
	}
	for _, s := range servers {
		code, ok := geo.GuessAlpha2(s.location())
		if !ok || !strings.EqualFold(code, s.Country) {
			t.Errorf("GuessAlpha2(%q) = %q, %v", s.location(), code, ok)
		}
	}
	if _, _, err := parseManifest([]byte(`<manifest><modes><mode type="openvpn" port="443"/></modes></manifest>`)); err == nil {
		t.Error("a manifest without a WireGuard mode was accepted")
	}
}

// The pods of one account must never hold the same server, and together
// they must hold every server.
func TestShareDealsEveryServerToExactlyOnePod(t *testing.T) {
	var all []server
	for _, n := range []string{"e", "a", "d", "b", "c", "g", "f"} {
		all = append(all, server{Name: n})
	}
	const slots = 3
	owner := map[string]int{}
	for ordinal := 0; ordinal < slots; ordinal++ {
		for _, s := range share(all, ordinal, slots) {
			if prev, taken := owner[s.Name]; taken {
				t.Errorf("server %s held by pods %d and %d", s.Name, prev, ordinal)
			}
			owner[s.Name] = ordinal
		}
	}
	if len(owner) != len(all) {
		t.Errorf("%d of %d servers dealt", len(owner), len(all))
	}
	if got := share(all, 4, 1); len(got) != len(all) {
		t.Errorf("one slot: %d servers, want all %d", len(got), len(all))
	}
}

func TestWGConfig(t *testing.T) {
	s := &session{key: userKey{PrivateKey: "PRIV", Preshared: "PSK", IPv4: "10.0.0.2/32"}, serverKey: "PUB", port: "1637"}
	cfg := wgConfig(s, server{Endpoint: "192.0.2.3"})
	for _, want := range []string{"PrivateKey = PRIV", "Address = 10.0.0.2/32", "PublicKey = PUB", "PresharedKey = PSK", "Endpoint = 192.0.2.3:1637", "AllowedIPs = 0.0.0.0/0"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config misses %q", want)
		}
	}
	if strings.Contains(cfg, "DNS") {
		t.Error("the config must leave the pod's resolver alone")
	}
	if len(tunnelInterface) > 15 {
		t.Errorf("interface name %q is longer than the kernel allows", tunnelInterface)
	}
}

func TestPadding(t *testing.T) {
	for n := 0; n < 40; n++ {
		in := bytes.Repeat([]byte{'x'}, n)
		out, err := unpad(pad(append([]byte(nil), in...)))
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("%d bytes: %q, %v", n, out, err)
		}
	}
	if _, err := unpad([]byte("not a block")); err == nil {
		t.Error("a short answer was accepted")
	}
}
