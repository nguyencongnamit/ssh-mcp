package rootreport

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Socket is one row of /proc/net/{tcp,tcp6,udp,udp6}.
type Socket struct {
	Proto  string // tcp, tcp6, udp, udp6
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  string
	UID    int
	Inode  uint64
	Owners []ProcRef
}

// ProcRef names a process that holds a socket.
type ProcRef struct {
	PID  int
	Comm string
	User string
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// MaxSockets caps one table.
const MaxSockets = 50000

// parseSockets reads one /proc/net table. Malformed lines are skipped; a
// hostile or huge file is bounded by MaxSockets and the line length.
func parseSockets(proto string, r io.Reader) ([]Socket, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 4096)
	var out []Socket
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, err1 := parseHexAddr(f[1])
		remote, err2 := parseHexAddr(f[2])
		uid, err3 := strconv.Atoi(f[7])
		inode, err4 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		st := strings.ToUpper(f[3])
		state := tcpStates[st]
		if strings.HasPrefix(proto, "udp") {
			switch st {
			case "07":
				state = "UNCONN"
			case "01":
				state = "ESTABLISHED"
			}
		}
		if state == "" {
			state = "0x" + st
		}
		out = append(out, Socket{Proto: proto, Local: local, Remote: remote, State: state, UID: uid, Inode: inode})
		if len(out) >= MaxSockets {
			break
		}
	}
	return out, sc.Err()
}

// parseHexAddr decodes the kernel's "0100007F:0016" form. Addresses are
// printed as host-order 32-bit words; the code only builds for
// little-endian targets (amd64, arm64).
func parseHexAddr(s string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	for i := 0; i < len(raw); i += 4 { // each 32-bit word is little-endian
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
}

// socketInode parses a /proc/PID/fd link target "socket:[12345]".
func socketInode(target string) (uint64, bool) {
	if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
		return 0, false
	}
	n, err := strconv.ParseUint(target[len("socket:["):len(target)-1], 10, 64)
	return n, err == nil
}

// isOutbound reports an established connection to a non-loopback peer.
func (s Socket) isOutbound() bool {
	return s.State == "ESTABLISHED" && s.Remote.Addr().IsValid() && !s.Remote.Addr().IsLoopback() && !s.Remote.Addr().IsUnspecified()
}

// formatSockets writes the net_connections table: established first, then
// listening, then the rest.
func formatSockets(w io.Writer, socks []Socket) {
	rank := func(s Socket) int {
		switch s.State {
		case "ESTABLISHED":
			return 0
		case "LISTEN", "UNCONN":
			return 1
		}
		return 2
	}
	sort.SliceStable(socks, func(i, j int) bool {
		if rank(socks[i]) != rank(socks[j]) {
			return rank(socks[i]) < rank(socks[j])
		}
		if socks[i].Proto != socks[j].Proto {
			return socks[i].Proto < socks[j].Proto
		}
		return socks[i].Local.Port() < socks[j].Local.Port()
	})
	var b bytes.Buffer
	fmt.Fprintf(&b, "%-5s %-12s %-45s %-45s %s\n", "PROTO", "STATE", "LOCAL", "REMOTE", "PROCESS (pid/name/user)")
	for _, s := range socks {
		var who []string
		for _, o := range s.Owners {
			who = append(who, fmt.Sprintf("%d/%s/%s", o.PID, o.Comm, o.User))
		}
		if len(who) == 0 {
			who = []string{fmt.Sprintf("-(uid %d, inode %d)", s.UID, s.Inode)}
		}
		fmt.Fprintf(&b, "%-5s %-12s %-45s %-45s %s\n", s.Proto, s.State, s.Local, s.Remote, strings.Join(who, ","))
	}
	_, _ = w.Write(b.Bytes())
}
