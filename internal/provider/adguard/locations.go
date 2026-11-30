package adguard

import (
	"regexp"
	"strings"
)

// location is one row of `adguardvpn-cli list-locations`.
type location struct {
	// Slug is the name handed to the runtime: "<cc>-<city>", lower case,
	// so the region walk reads the country from its first two letters.
	Slug    string
	ISO     string
	Country string
	// City is what `connect -l` is given.
	City string
}

func (l location) region() string {
	return l.Country + " - " + l.City
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

func stripANSI(s string) string {
	return ansi.ReplaceAllString(s, "")
}

// parseLocations reads the client's fixed-width table:
//
//	ISO   COUNTRY              CITY                           PING ESTIMATE
//	DE    Germany              Frankfurt                      26
//	US    United States        New York                       139
//
// Country and city names contain spaces, so the columns are cut at the
// offsets of the header titles. Lines before the header and after the
// table (hints, the plan notice) are ignored.
func parseLocations(out string) []location {
	var (
		locs                      []location
		seen                      = map[string]bool{}
		countryAt, cityAt, pingAt int
		inTable                   bool
	)
	for _, line := range strings.Split(stripANSI(out), "\n") {
		line = strings.TrimRight(line, " \r\t")
		if !inTable {
			if strings.HasPrefix(line, "ISO") && strings.Contains(line, "COUNTRY") && strings.Contains(line, "CITY") {
				countryAt = strings.Index(line, "COUNTRY")
				cityAt = strings.Index(line, "CITY")
				pingAt = strings.Index(line, "PING")
				inTable = true
			}
			continue
		}
		if line == "" {
			break // the table ends at the first blank line
		}
		if len(line) <= cityAt {
			continue
		}
		iso := strings.TrimSpace(line[:countryAt])
		country := strings.TrimSpace(line[countryAt:cityAt])
		city := line[cityAt:]
		if pingAt > cityAt && len(line) > pingAt {
			city = line[cityAt:pingAt]
		}
		city = strings.TrimSpace(city)
		if len(iso) != 2 || country == "" || city == "" {
			continue
		}
		l := location{
			Slug:    strings.ToLower(iso) + "-" + slug(city),
			ISO:     iso,
			Country: country,
			City:    city,
		}
		if seen[l.Slug] {
			continue
		}
		seen[l.Slug] = true
		locs = append(locs, l)
	}
	return locs
}

// slug lowers a city name and joins its words with hyphens, dropping
// anything that is not a letter or a digit ("New York" -> "new-york",
// "Washington, D.C." -> "washington-d-c").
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
