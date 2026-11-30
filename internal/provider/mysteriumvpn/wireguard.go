package mysteriumvpn

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

// privateKeyPlaceholder stands for the device's private key in the
// configuration the vendor returns: the key never leaves the device.
const privateKeyPlaceholder = "%private_key%"

// keyPair is a WireGuard key pair in its usual base64 form.
type keyPair struct {
	Private string
	Public  string
}

// seedOf returns what a seat's keys are derived from: the session's
// handle, a secret carried inside the access token that stays the same
// when the tokens are renewed. A token of another shape is its own seed.
func seedOf(access string) string {
	parts := strings.Split(access, ".")
	if len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "=")); err == nil {
			var claims struct {
				SessionHandle string `json:"sessionHandle"`
			}
			if json.Unmarshal(raw, &claims) == nil && claims.SessionHandle != "" {
				return claims.SessionHandle
			}
		}
	}
	return access
}

// deriveKey makes this pod's WireGuard key from the seat's seed and the
// pod's name. A device is named at the vendor by its public key, so the
// key must survive a restart and a renewal of the tokens (a new key
// would be one more device against the plan's limit until the old one
// times out) and differ between pods; deriving it needs nothing more
// stored.
func deriveKey(seed, pod string) (keyPair, error) {
	sum := sha256.Sum256([]byte("tundler mysteriumvpn wireguard key\x00" + seed + "\x00" + pod))
	private := sum[:]
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return keyPair{}, err
	}
	return keyPair{
		Private: base64.StdEncoding.EncodeToString(private),
		Public:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}, nil
}

// wgConfig turns the vendor's configuration into the one given to
// wg-quick. Only the settings a tunnel needs are kept, each checked:
// wg-quick runs as root and would execute a PostUp line, so nothing the
// vendor sends is passed through as is. No DNS line: the pod keeps its
// own resolver. IPv4 only: the runtime expects an IPv4 exit. The
// vendor's AllowedIPs is the whole address space cut around its own
// gateways, some two hundred routes; wg-quick already keeps the endpoint
// out of a tunnel that takes everything, so the tunnel takes everything.
func wgConfig(vendor, privateKey string) (string, error) {
	if !strings.Contains(vendor, privateKeyPlaceholder) {
		return "", errors.New("mysteriumvpn: the vendor's configuration has no place for the private key")
	}
	var (
		section                      string
		address, mtu                 string
		peerKey, preshared, endpoint string
		keepalive                    string
	)
	for _, line := range strings.Split(vendor, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + "." + k {
		case "interface.address":
			address = joinIPv4(address, v)
		case "interface.mtu":
			if isNumber(v) {
				mtu = v
			}
		case "peer.publickey":
			if isKey(v) {
				peerKey = v
			}
		case "peer.presharedkey":
			if isKey(v) {
				preshared = v
			}
		case "peer.endpoint":
			if isEndpoint(v) {
				endpoint = v
			}
		case "peer.persistentkeepalive":
			if isNumber(v) {
				keepalive = v
			}
		}
	}
	if address == "" || peerKey == "" || endpoint == "" {
		return "", errors.New("mysteriumvpn: the vendor's configuration lacks an address, a peer key or an endpoint")
	}
	if keepalive == "" {
		keepalive = "15"
	}
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + privateKey + "\nAddress = " + address + "\n")
	if mtu != "" {
		b.WriteString("MTU = " + mtu + "\n")
	}
	b.WriteString("\n[Peer]\nPublicKey = " + peerKey + "\n")
	if preshared != "" {
		b.WriteString("PresharedKey = " + preshared + "\n")
	}
	b.WriteString("AllowedIPs = 0.0.0.0/0\nEndpoint = " + endpoint + "\nPersistentKeepalive = " + keepalive + "\n")
	return b.String(), nil
}

// joinIPv4 appends the IPv4 prefixes of a comma-separated list to have.
func joinIPv4(have, list string) string {
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.Addr().Is4() {
			continue
		}
		if have != "" {
			have += ", "
		}
		have += prefix.String()
	}
	return have
}

func isNumber(v string) bool {
	if v == "" || len(v) > 5 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isKey reports whether v is a 32-byte key in base64.
func isKey(v string) bool {
	raw, err := base64.StdEncoding.DecodeString(v)
	return err == nil && len(raw) == 32
}

// isEndpoint accepts "host:port" where host is an address or a DNS name.
func isEndpoint(v string) bool {
	i := strings.LastIndexByte(v, ':')
	if i <= 0 || !isNumber(v[i+1:]) {
		return false
	}
	host := strings.Trim(v[:i], "[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return host != ""
}
