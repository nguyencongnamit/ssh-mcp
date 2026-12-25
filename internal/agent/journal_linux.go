//go:build linux

package agent

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const noFollow = syscall.O_NOFOLLOW

// NewJournal returns the ring buffer with the Linux sources: new
// processes (/proc), new established TCP connections (/proc/net/tcp*,
// owner uid only: mapping sockets to processes needs the root helper) and
// logins (wtmp). All three are readable without privileges. A process that
// starts and ends between two polls (1 s) is missed: say so when it
// matters.
func NewJournal(c *Config) (*Journal, error) {
	j := &Journal{Dir: c.statePath("journal"), Hours: c.Journal.Hours, MaxMB: c.Journal.MaxMB}
	j.Sources = []func(func(Event)){procSource("/proc"), netSource("/proc"), wtmpSource("/var/log/wtmp")}
	return j, nil
}

func procSource(proc string) func(func(Event)) {
	seen := map[int]string{}
	first := true
	return func(emit func(Event)) {
		ents, err := os.ReadDir(proc)
		if err != nil {
			return
		}
		live := map[int]bool{}
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			live[pid] = true
			stat, err := os.ReadFile(proc + "/" + e.Name() + "/stat")
			if err != nil {
				continue
			}
			// The start time tells a reused PID from the same process.
			key := startField(stat)
			if old, ok := seen[pid]; ok && old == key {
				continue
			}
			seen[pid] = key
			if first {
				continue // the processes already running are the baseline
			}
			ev := Event{Kind: "exec", PID: pid}
			if i, j := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')'); i >= 0 && j > i {
				ev.Comm = string(stat[i+1 : j])
				if f := strings.Fields(string(stat[j+1:])); len(f) > 1 {
					ev.PPID, _ = strconv.Atoi(f[1])
				}
			}
			if cl, err := os.ReadFile(proc + "/" + e.Name() + "/cmdline"); err == nil {
				if len(cl) > 512 {
					cl = cl[:512]
				}
				ev.Cmdline = strings.TrimSpace(string(bytes.ReplaceAll(cl, []byte{0}, []byte{' '})))
			}
			var st syscall.Stat_t
			if syscall.Stat(proc+"/"+e.Name(), &st) == nil {
				ev.UID = int(st.Uid)
			}
			emit(ev)
		}
		for pid := range seen {
			if !live[pid] {
				delete(seen, pid)
			}
		}
		first = false
	}
}

func startField(stat []byte) string {
	j := bytes.LastIndexByte(stat, ')')
	if j < 0 {
		return ""
	}
	f := strings.Fields(string(stat[j+1:]))
	if len(f) > 19 {
		return f[19]
	}
	return ""
}

func netSource(proc string) func(func(Event)) {
	seen := map[string]bool{}
	first := true
	n := 0
	return func(emit func(Event)) {
		n++
		if n%5 != 1 { // every 5 polls
			return
		}
		live := map[string]bool{}
		for _, f := range []string{"tcp", "tcp6"} {
			b, err := os.ReadFile(proc + "/net/" + f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n")[1:] {
				fl := strings.Fields(line)
				if len(fl) < 10 || fl[3] != "01" { // ESTABLISHED
					continue
				}
				key := fl[1] + ">" + fl[2] + "/" + fl[9]
				live[key] = true
				if seen[key] {
					continue
				}
				seen[key] = true
				if first {
					continue
				}
				uid, _ := strconv.Atoi(fl[7])
				emit(Event{Kind: "net", Local: hexAddr(fl[1]), Remote: hexAddr(fl[2]), UID: uid})
			}
		}
		for k := range seen {
			if !live[k] {
				delete(seen, k)
			}
		}
		first = false
	}
}

// hexAddr turns /proc/net/tcp's "0100007F:1F90" into "127.0.0.1:8080".
func hexAddr(s string) string {
	ip, port, ok := strings.Cut(s, ":")
	if !ok {
		return s
	}
	p, _ := strconv.ParseUint(port, 16, 16)
	raw := make([]byte, len(ip)/2)
	for i := range raw {
		v, _ := strconv.ParseUint(ip[2*i:2*i+2], 16, 8)
		raw[i] = byte(v)
	}
	// The kernel prints each 32-bit word in host (little-endian) order.
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.FormatUint(p, 10))
}

// utmp record layout (glibc, x86-64 and arm64): 384 bytes.
const utmpSize = 384

func wtmpSource(path string) func(func(Event)) {
	var off int64 = -1
	n := 0
	return func(emit func(Event)) {
		n++
		if n%5 != 1 {
			return
		}
		f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
		if err != nil {
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return
		}
		if off < 0 || fi.Size() < off {
			off = fi.Size() - fi.Size()%utmpSize // start at the end; rotation restarts
			return
		}
		buf := make([]byte, utmpSize)
		for ; off+utmpSize <= fi.Size(); off += utmpSize {
			if _, err := f.ReadAt(buf, off); err != nil {
				return
			}
			typ := int16(binary.LittleEndian.Uint16(buf[0:2]))
			if typ != 7 { // USER_PROCESS
				continue
			}
			pid := int(int32(binary.LittleEndian.Uint32(buf[4:8])))
			sec := int64(int32(binary.LittleEndian.Uint32(buf[340:344])))
			emit(Event{
				Kind: "login", PID: pid, TTY: cstr(buf[8:40]), User: cstr(buf[44:76]), From: cstr(buf[76:332]),
				T: time.Unix(sec, 0).UTC().Format(time.RFC3339),
			})
		}
	}
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	s := strings.ToValidUTF8(string(b), "?")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
