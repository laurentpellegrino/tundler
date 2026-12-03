package privatevpn

import (
	"regexp"
	"strings"
)

// Upstream filename format: PrivateVPN-<CC>-<City>[ <n>]-TUN-1194.ovpn,
// e.g. "PrivateVPN-US-New York 2-TUN-1194.ovpn".
var filenameRe = regexp.MustCompile(`^PrivateVPN-([A-Za-z]{2})-(.+)-TUN-1194\.ovpn$`)

// server is one baked .ovpn.
type server struct {
	Location string // "us-new-york-2"
	Name     string // the vendor's name, "US-New York 2"
	Filename string
}

// lookalikes are the letters of other alphabets the vendor's file
// names carry in place of Latin ones (a Cyrillic "а" ends "Bogotа").
var lookalikes = strings.NewReplacer("а", "a", "е", "e", "о", "o", "с", "c", "р", "p", "х", "x", "у", "y", "і", "i")

// parseFilename names the location of one vendor file: the country
// code first, so the region walk reads it from the first two letters,
// then the city in lower case with hyphens.
func parseFilename(filename string) (server, bool) {
	m := filenameRe.FindStringSubmatch(filename)
	if m == nil {
		return server{}, false
	}
	city := slug(m[2])
	if city == "" {
		return server{}, false
	}
	return server{
		Location: strings.ToLower(m[1]) + "-" + city,
		Name:     strings.ToUpper(m[1]) + "-" + m[2],
		Filename: filename,
	}, true
}

// slug keeps letters and digits in lower case and joins the words with
// one hyphen.
func slug(s string) string {
	var b strings.Builder
	gap := false
	for _, r := range strings.ToLower(lookalikes.Replace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if gap && b.Len() > 0 {
				b.WriteByte('-')
			}
			gap = false
			b.WriteRune(r)
			continue
		}
		gap = true
	}
	return b.String()
}
