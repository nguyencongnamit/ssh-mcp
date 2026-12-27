//go:build unix

package helper

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

func TestParseNetstatV(t *testing.T) {
	tcp := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  10.0.0.5.52000         192.0.2.10.443         ESTABLISHED      100          200  131072  131072  Some App:812   00102 00000008 0000000000000001 00000080 04000900      2      0 000000
tcp46      0      0  *.22                   *.*                    LISTEN             0            0  131072  131072  launchd:1      00102 00000006 0000000000000002 00000000 00000800      1      0 000004
tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN             0            0  131072  131072  My Dev Server He:4242  00102 00000006 0000000000000003 00000000 00000800      1      0 000004
`
	rows := parseNetstatV(strings.NewReader(tcp), true)
	if len(rows) != 2 || rows[0].local != "*.22" || rows[0].process != "launchd" || rows[0].pid != "1" ||
		rows[1].process != "My Dev Server He" || rows[1].pid != "4242" || rows[1].state != "LISTEN" {
		t.Fatalf("%+v", rows)
	}
	udp := `Proto Recv-Q Send-Q  Local Address          Foreign Address        rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
udp4       0      0  *.5353                 *.*                         10           20  786896    9216  mDNSResponder:400   00102 00000000 0000000000000004 00000000 04200900      1      0 000002
udp4       0      0  10.0.0.5.60000         192.0.2.20.443              10           20  786896    9216  Browser:900   00102 00000000 0000000000000005 00000000 04200900      1      0 000002
`
	rows = parseNetstatV(strings.NewReader(udp), false)
	if len(rows) != 1 || rows[0].local != "*.5353" || rows[0].process != "mDNSResponder" || rows[0].pid != "400" {
		t.Fatalf("%+v", rows)
	}
}

func TestDarwinCanonicalAndFloor(t *testing.T) {
	for in, want := range map[string]string{
		"/private/etc/hosts": "/etc/hosts", "/private/var/log/system.log": "/var/log/system.log",
		"/private/etcetera": "/private/etcetera", "/etc/hosts": "/etc/hosts", "/private/tmp": "/tmp",
	} {
		if got := pathpolicy.DarwinCanonical(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	p := pathpolicy.DefaultDarwin()
	for path, ok := range map[string]bool{
		"/etc/hosts": true, "/Library/LaunchDaemons/com.example.job.plist": true, "/var/log/install.log": true,
		"/etc/master.passwd": false, "/etc/sudoers": false, "/Library/Keychains/System.keychain": false,
		"/Users/someone/Library/Keychains/login.keychain-db": false, "/Users/someone/.ssh/id_ed25519": false,
	} {
		if got := p.Allowed(path, false); got != ok {
			t.Errorf("%s: allowed=%v", path, got)
		}
	}
}

// Every other tool is refused on the macOS agent, before anything runs.
func TestDarwinRefusesOtherTools(t *testing.T) {
	h := New(pathpolicy.DefaultDarwin())
	h.Darwin = true
	var b strings.Builder
	for _, line := range []string{`{"tool":"journal","args":{}}`, `{"tool":"failed_units"}`, `{"tool":"persistence"}`} {
		if err := h.Run(t.Context(), line, &b); err == nil || !strings.Contains(err.Error(), "not on the macOS agent") {
			t.Errorf("%s: %v", line, err)
		}
	}
}
