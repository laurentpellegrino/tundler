package privadovpn

import "strings"

// cityCountry maps the vendor's city codes (airport codes) to ISO
// alpha-2 country codes. A location is named "<cc>-<city>" so the
// region walk reads the country from its first two letters; a city
// missing here keeps its bare code, stays connectable and is simply
// never preferred.
var cityCountry = map[string]string{
	"akl": "nz", "ams": "nl", "arn": "se", "ath": "gr", "atl": "us",
	"beg": "rs", "ber": "de", "bkk": "th", "bom": "in", "bru": "be",
	"bts": "sk", "bud": "hu", "cdg": "fr", "cgk": "id", "cph": "dk",
	"dca": "us", "den": "us", "dfw": "us", "dtw": "us", "dub": "ie",
	"eze": "ar", "fra": "de", "gru": "br", "hel": "fi", "hkg": "hk",
	"icn": "kr", "iev": "ua", "ist": "tr", "jfk": "us", "jnb": "za",
	"jrs": "il", "kul": "my", "lax": "us", "lhr": "gb", "lis": "pt",
	"lju": "si", "mad": "es", "man": "gb", "mex": "mx", "mia": "us",
	"mnl": "ph", "mxp": "it", "nrt": "jp", "ord": "us", "osl": "no",
	"otp": "ro", "pdx": "us", "prg": "cz", "rix": "lv", "rkv": "is",
	"sea": "us", "sfo": "us", "sin": "sg", "sjc": "us", "sof": "bg",
	"stl": "us", "svo": "ru", "syd": "au", "tia": "al", "tsa": "tw",
	"vie": "at", "waw": "pl", "yul": "ca", "yvr": "ca", "yyz": "ca",
	"zrh": "ch",
}

// locationOf names a city for the runtime: "nl-ams", or the bare code
// when its country is not known.
func locationOf(city string) string {
	if cc, ok := cityCountry[city]; ok {
		return cc + "-" + city
	}
	return city
}

// cityOf is the inverse of locationOf; a bare city code is accepted
// too.
func cityOf(location string) string {
	l := strings.ToLower(strings.TrimSpace(location))
	if i := strings.LastIndexByte(l, '-'); i >= 0 {
		return l[i+1:]
	}
	return l
}
