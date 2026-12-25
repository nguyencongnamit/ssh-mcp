package rootreport

import (
	"bytes"
	"strings"
	"testing"
)

const tcpTable = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0B47F70A:A2C4 0A47F70A:0016 01 00000000:00000000 02:000A7A5B 00000000  1001        0 2222 2 0000000000000000 20 4 30 10 -1
   2: garbage line
   3: 0B47F70A:zzzz 0A47F70A:0016 01 00000000:00000000 02:000A7A5B 00000000  1001        0 3333 2
`

const tcp6Table = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4444 1
   1: 0000000000000000FFFF00000B47F70A:01BB 0000000000000000FFFF00000A47F70A:C350 01 00000000:00000000 00:00000000 00000000    33        0 5555 1
`

func TestParseSockets(t *testing.T) {
	s, err := parseSockets("tcp", strings.NewReader(tcpTable))
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 2 {
		t.Fatalf("want 2 sockets (bad lines skipped), got %d: %+v", len(s), s)
	}
	if s[0].Local.String() != "127.0.0.1:22" || s[0].State != "LISTEN" || s[0].Inode != 1111 {
		t.Errorf("listen row: %+v", s[0])
	}
	if s[1].Local.String() != "10.247.71.11:41668" || s[1].Remote.String() != "10.247.71.10:22" || s[1].State != "ESTABLISHED" || s[1].UID != 1001 {
		t.Errorf("established row: %+v", s[1])
	}
	if !s[1].isOutbound() || s[0].isOutbound() {
		t.Error("outbound classification wrong")
	}
	s6, err := parseSockets("tcp6", strings.NewReader(tcp6Table))
	if err != nil || len(s6) != 2 {
		t.Fatalf("tcp6: %v %+v", err, s6)
	}
	if s6[0].Local.String() != "[::1]:80" {
		t.Errorf("ipv6 loopback: %s", s6[0].Local)
	}
	// IPv4-mapped addresses are shown as IPv4.
	if s6[1].Local.String() != "10.247.71.11:443" || s6[1].Remote.String() != "10.247.71.10:50000" {
		t.Errorf("mapped: %s -> %s", s6[1].Local, s6[1].Remote)
	}
	u, _ := parseSockets("udp", strings.NewReader(strings.Replace(tcpTable, " 0A ", " 07 ", 1)))
	if u[0].State != "UNCONN" {
		t.Errorf("udp state %q", u[0].State)
	}
}

func TestParseSocketsBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("header\n")
	b.WriteString(strings.Repeat("x", 1<<20) + "\n") // one huge line
	if _, err := parseSockets("tcp", &b); err == nil {
		t.Error("a line longer than the scanner buffer was accepted silently")
	}
	b.Reset()
	b.WriteString("header\n")
	row := "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
	for i := 0; i < MaxSockets+10; i++ {
		b.WriteString(row)
	}
	s, _ := parseSockets("tcp", &b)
	if len(s) != MaxSockets {
		t.Errorf("cap: %d", len(s))
	}
}

func TestSocketInode(t *testing.T) {
	for in, want := range map[string]uint64{"socket:[123]": 123, "socket:[]": 0, "pipe:[5]": 0, "socket:[12a]": 0, "/tmp/socket:[1]": 0} {
		got, ok := socketInode(in)
		if got != want || ok != (want != 0) {
			t.Errorf("%q -> %d %v", in, got, ok)
		}
	}
}

func TestFormatSocketsOrder(t *testing.T) {
	s, _ := parseSockets("tcp", strings.NewReader(tcpTable))
	s[1].Owners = []ProcRef{{PID: 4242, Comm: "implant", User: "svc"}}
	var b bytes.Buffer
	formatSockets(&b, s)
	out := b.String()
	if strings.Index(out, "ESTABLISHED") > strings.Index(out, "LISTEN") {
		t.Errorf("established must come first:\n%s", out)
	}
	if !strings.Contains(out, "4242/implant/svc") || !strings.Contains(out, "-(uid 0, inode 1111)") {
		t.Errorf("owners:\n%s", out)
	}
}

func TestParseAccounts(t *testing.T) {
	a := parseAccounts(strings.NewReader("root:x:0:0:root:/root:/bin/bash\n+nis::0:0:::\nbad\nsvc:x:1001:1001::../etc:/bin/sh\ntoor:x:0:0::/:/bin/sh\nweb:x:33:33::/var/www:/usr/sbin/nologin\n"))
	if len(a) != 4 {
		t.Fatalf("%+v", a)
	}
	if a[1].Home != "" || a[2].Home != "" {
		t.Errorf("relative or root home must not be used: %+v", a)
	}
	if loginShell(a[3].Shell) || !loginShell(a[0].Shell) {
		t.Error("login shell detection")
	}
}

func TestPrintable(t *testing.T) {
	if got := printable([]byte("a\x1b[31mb\tc\x00\xff")); got != `a\x1b[31mb\tc\x00?` {
		t.Errorf("%q", got)
	}
}
