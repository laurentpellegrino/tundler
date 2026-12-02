package xvpn

import (
	"regexp"
	"strings"

	"github.com/laurentpellegrino/tundler/internal/geo"
)

// location is one connectable row of `xvpn location`.
type location struct {
	// Slug is the name handed to the runtime: "<cc>-<place>", lower
	// case, so the region walk reads the country from its first two
	// letters ("us-los-angeles-104", "sg-singapore-20", "ar").
	Slug string
	// Code is what `xvpn connect` is given: the client's own 7-hex id
	// of the row, which unlike a name is never ambiguous.
	Code string
	// Path is the row with its parents, for /status
	// ("United States / California / Los Angeles / Los Angeles-104").
	Path string
}

var (
	ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	// One row of the tree: the indentation of its parents, its branch
	// mark, its name, a run of middle dots and its code.
	row = regexp.MustCompile(`^((?:│   |    )*)(?:├── |└── )(.+?) ·+ ([0-9a-f]{7})\s*$`)
)

func stripANSI(s string) string { return ansi.ReplaceAllString(s, "") }

// Two top-level rows are not places: the client's own pick, and a line
// of servers that only one protocol reaches.
func notAPlace(top string) bool {
	return top == "The Fastest Server" || strings.HasPrefix(top, "Everest Line")
}

// parseLocations reads the tree `xvpn location` prints:
//
//	├── United States ····················· b093442
//	│   ├── California ···················· 9cfc9bc
//	│   │   ├── Fremont ··················· c2fa607
//	│   │   ├── Los Angeles ··············· 013fa8f
//	│   │   │   ├── Los Angeles-104 ······· a0e0db6
//	├── Argentina ························· 9499f61
//
// and keeps its leaves: a server when a city lists its servers, else the
// city, else the country. A leaf is the most precise thing the client
// connects to; a row with children makes the client choose among them.
func parseLocations(out string) []location {
	type node struct {
		depth      int
		name, code string
	}
	var nodes []node
	for _, line := range strings.Split(stripANSI(out), "\n") {
		m := row.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		// Each level of parents is four columns wide ("│   " or "    "),
		// counted in characters, not bytes.
		nodes = append(nodes, node{depth: len([]rune(m[1])) / 4, name: strings.TrimSpace(m[2]), code: m[3]})
	}

	var (
		locs []location
		seen = map[string]bool{}
		path []string
	)
	for i, n := range nodes {
		if n.depth > len(path) {
			continue // a row deeper than its parents allow: not the tree we know
		}
		path = append(path[:n.depth], n.name)
		if i+1 < len(nodes) && nodes[i+1].depth > n.depth {
			continue // has children
		}
		if notAPlace(path[0]) {
			continue
		}
		slug := slugFor(path)
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true
		locs = append(locs, location{Slug: slug, Code: n.code, Path: strings.Join(path, " / ")})
	}
	return locs
}

// slugFor names a leaf by its country and its own name: the levels in
// between (a state, the city above a server) are already in the leaf's
// name or add nothing a person needs to tell two leaves apart.
func slugFor(path []string) string {
	country := path[0]
	prefix := slug(country)
	if code, ok := geo.Alpha2FromName(country); ok {
		prefix = strings.ToLower(code)
	}
	if len(path) == 1 {
		return prefix
	}
	leaf := slug(path[len(path)-1])
	if leaf == "" {
		return ""
	}
	return prefix + "-" + leaf
}

// slug lowers a name and joins its words with hyphens, dropping anything
// that is not a letter or a digit ("Los Angeles-104" -> "los-angeles-104").
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r > 127:
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
	}
	return b.String()
}

// field returns the value of a "Name: value" line of the client's
// answers ("Status: DisConnected"), empty when there is none.
func field(out, name string) string {
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(stripANSI(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return ""
}
