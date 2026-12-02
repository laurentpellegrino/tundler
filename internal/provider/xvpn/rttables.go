package xvpn

import (
	"os"
	"strings"
)

// The client names a routing table for each extra interface it finds
// ("200 isp2") by appending to the table-names file WITHOUT a line break
// at the end. The image's network helper appends its own line each time
// the runtime starts, so after a restart of the runtime the two run
// together ("200 isp2200 vpn"), the client's name is gone and every
// connection fails with "exit status 255".
//
// The file is therefore ended with a line break after each connection,
// and a line the helper's was glued to is split again before one.

var rtTables = "/etc/iproute2/rt_tables"

// helperLine is what docker/services/setup-netns.sh appends.
const helperLine = "200 vpn"

// repairRouteTables returns the content with glued lines split and a
// line break at the end.
func repairRouteTables(content string) string {
	if content == "" {
		return content
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	out := make([]string, 0, len(lines)+1)
	for _, l := range lines {
		if head := strings.TrimSuffix(l, helperLine); head != l && strings.TrimSpace(head) != "" && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, head, helperLine)
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n") + "\n"
}

// keepRouteTables repairs the file in place. Best effort: a file that
// cannot be read or written is left to the client.
func keepRouteTables() {
	b, err := os.ReadFile(rtTables)
	if err != nil {
		return
	}
	if fixed := repairRouteTables(string(b)); fixed != string(b) {
		_ = os.WriteFile(rtTables, []byte(fixed), 0o644)
	}
}
