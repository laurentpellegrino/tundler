package torguard

// servers is the vendor's list of OpenVPN endpoints, from its public
// config archive (torguard.net/downloads/OpenVPN-UDP-Linux.zip, read on
// 2026-11-30): one file per location, UDP and TCP on port 1195. A
// hostname holds many addresses (7 to 19 on those looked at), so one
// location is many exits. The files are one config repeated with
// another hostname, so the list, the CA, the tls-auth key and the
// template in torguard.go replace the archive. Name is the city where
// the vendor names one, the country otherwise.
var servers = []server{
	{Country: "ae", Name: "uae", Host: "uae.torguard.com"},
	{Country: "at", Name: "austria", Host: "aus.torguard.com"},
	{Country: "au", Name: "sydney", Host: "au.torguard.com"},
	{Country: "be", Name: "belgium", Host: "bg.torguard.com"},
	{Country: "bg", Name: "bulgaria", Host: "bul.torguard.com"},
	{Country: "br", Name: "brazil", Host: "br.torguard.com"},
	{Country: "ca", Name: "toronto", Host: "ca.torguard.com"},
	{Country: "ca", Name: "vancouver", Host: "cavan.torguard.com"},
	{Country: "ch", Name: "switzerland", Host: "swiss.torguard.com"},
	{Country: "cl", Name: "chile", Host: "ch.torguard.com"},
	{Country: "cz", Name: "czech", Host: "cz.torguard.com"},
	{Country: "de", Name: "germany", Host: "ger.torguard.com"},
	{Country: "dk", Name: "denmark", Host: "dn.torguard.com"},
	{Country: "es", Name: "spain", Host: "sp.torguard.com"},
	{Country: "fi", Name: "finland", Host: "fn.torguard.com"},
	{Country: "fr", Name: "france", Host: "fr.torguard.com"},
	{Country: "gb", Name: "london", Host: "uk.torguard.com"},
	{Country: "gr", Name: "greece", Host: "gre.torguard.com"},
	{Country: "hk", Name: "hong-kong", Host: "hk.torguard.com"},
	{Country: "hu", Name: "hungary", Host: "hg.torguard.com"},
	{Country: "ie", Name: "ireland", Host: "ire.torguard.com"},
	{Country: "il", Name: "israel", Host: "isr-loc1.torguard.com"},
	{Country: "in", Name: "bangalore", Host: "in.torguard.com"},
	{Country: "is", Name: "iceland", Host: "ice.torguard.com"},
	{Country: "it", Name: "italy", Host: "it.torguard.com"},
	{Country: "jp", Name: "japan", Host: "jp.torguard.com"},
	{Country: "kr", Name: "south-korea", Host: "sk.torguard.com"},
	{Country: "lu", Name: "luxembourg", Host: "lux.torguard.com"},
	{Country: "md", Name: "moldova", Host: "md.torguard.com"},
	{Country: "mx", Name: "mexico", Host: "mx.torguard.com"},
	{Country: "nl", Name: "netherlands", Host: "nl.torguard.com"},
	{Country: "no", Name: "norway", Host: "no.torguard.com"},
	{Country: "nz", Name: "new-zealand", Host: "nz.torguard.com"},
	{Country: "pl", Name: "poland", Host: "pl.torguard.com"},
	{Country: "pt", Name: "portugal", Host: "pg.torguard.com"},
	{Country: "ro", Name: "romania", Host: "ro.torguard.com"},
	{Country: "rs", Name: "serbia", Host: "serbia.torguard.com"},
	{Country: "se", Name: "sweden", Host: "swe.torguard.com"},
	{Country: "sg", Name: "singapore", Host: "sg.torguard.com"},
	{Country: "sk", Name: "slovakia", Host: "slk.torguard.com"},
	{Country: "th", Name: "thailand", Host: "th.torguard.com"},
	{Country: "tw", Name: "taiwan", Host: "tw.torguard.com"},
	{Country: "us", Name: "atlanta", Host: "us-atl.torguard.com"},
	{Country: "us", Name: "chicago", Host: "us-chi-loc2.torguard.com"},
	{Country: "us", Name: "dallas", Host: "us-dal.torguard.com"},
	{Country: "us", Name: "las-vegas", Host: "us-lv.torguard.com"},
	{Country: "us", Name: "los-angeles", Host: "us-la.torguard.com"},
	{Country: "us", Name: "miami", Host: "us-fl.torguard.com"},
	{Country: "us", Name: "new-jersey", Host: "us-nj.torguard.com"},
	{Country: "us", Name: "new-york", Host: "us-ny.torguard.com"},
	{Country: "us", Name: "san-francisco", Host: "us-sf.torguard.com"},
	{Country: "us", Name: "seattle", Host: "us-sa.torguard.com"},
}
