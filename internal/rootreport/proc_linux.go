//go:build linux

package rootreport

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// clkTck is USER_HZ, 100 on every architecture this builds for.
const clkTck = 100

// procDir is an open /proc/PID directory. Every read goes through the
// directory descriptor, so once it is open a recycled PID cannot swap in a
// different process: reads of an exited process fail with ESRCH.
type procDir struct {
	pid int
	fd  int
}

func (r *Reporter) openProc(pid int) (*procDir, error) {
	fd, err := unix.Open(filepath.Join(r.Proc, strconv.Itoa(pid)), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &procDir{pid: pid, fd: fd}, nil
}

func (d *procDir) close() { unix.Close(d.fd) }

func (d *procDir) read(name string, max int64) ([]byte, error) {
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func (d *procDir) readlink(name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(d.fd, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// stat holds the fields of /proc/PID/stat ssh-mcp uses.
type stat struct {
	comm       string
	state      string
	ppid       int
	startTicks uint64
}

func (d *procDir) stat() (stat, error) {
	b, err := d.read("stat", 4096)
	if err != nil {
		return stat{}, err
	}
	return parseStat(b)
}

// parseStat reads "pid (comm) S ppid ... starttime ...". comm may contain
// spaces and parentheses, so it is cut at the LAST ')'.
func parseStat(b []byte) (stat, error) {
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || end < open {
		return stat{}, errors.New("malformed stat")
	}
	f := strings.Fields(string(b[end+1:]))
	if len(f) < 20 {
		return stat{}, errors.New("short stat")
	}
	ppid, err1 := strconv.Atoi(f[1])
	start, err2 := strconv.ParseUint(f[19], 10, 64)
	if err1 != nil || err2 != nil {
		return stat{}, errors.New("malformed stat")
	}
	return stat{comm: printable(b[open+1 : end]), state: f[0], ppid: ppid, startTicks: start}, nil
}

// uids returns real and effective uid from /proc/PID/status.
func (d *procDir) uids() (uint32, uint32, error) {
	b, err := d.read("status", 64<<10)
	if err != nil {
		return 0, 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 3 && f[0] == "Uid:" {
			ru, err1 := strconv.ParseUint(f[1], 10, 32)
			eu, err2 := strconv.ParseUint(f[2], 10, 32)
			if err1 == nil && err2 == nil {
				return uint32(ru), uint32(eu), nil
			}
		}
	}
	return 0, 0, errors.New("no Uid in status")
}

// cmdline returns the argument vector joined by spaces, capped.
func (d *procDir) cmdline() string {
	b, err := d.read("cmdline", maxCmdline+1)
	if err != nil {
		return ""
	}
	cut := len(b) > maxCmdline
	if cut {
		b = b[:maxCmdline]
	}
	s := printable(bytes.TrimRight(bytes.ReplaceAll(b, []byte{0}, []byte{' '}), " "))
	if cut {
		s += " [truncated]"
	}
	return s
}

// pids lists numeric /proc entries.
func (r *Reporter) pids() ([]int, error) {
	f, err := os.Open(r.Proc)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, n := range names {
		if p, err := strconv.Atoi(n); err == nil && p > 0 {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

func (r *Reporter) bootTime() time.Time {
	b, err := os.ReadFile(filepath.Join(r.Proc, "stat"))
	if err != nil {
		return time.Time{}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "btime ") {
			if n, err := strconv.ParseInt(strings.TrimSpace(l[6:]), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

func startTime(boot time.Time, ticks uint64) time.Time {
	// /proc/<pid>/stat is the kernel's, but bound it anyway: more than
	// 100 years of ticks is not a start time.
	const maxTicks = 100 * 366 * 24 * 3600 * clkTck
	if boot.IsZero() || ticks > maxTicks {
		return time.Time{}
	}
	return boot.Add(time.Duration(int64(ticks)) * time.Second / clkTck).UTC()
}

func (r *Reporter) accounts() []Account {
	b, _, _, err := readNoFollow(r.Root, "/etc/passwd", 4<<20, nil)
	if err != nil {
		return nil
	}
	return parseAccounts(bytes.NewReader(b))
}

// fdTargets lists a process's open descriptors (link targets).
func (d *procDir) fdTargets() ([]string, error) {
	fd, err := unix.Openat(d.fd, "fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "fd")
	defer f.Close()
	names, err := f.Readdirnames(maxFDs)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	out := make([]string, 0, len(names))
	buf := make([]byte, 4096)
	for _, n := range names {
		m, err := unix.Readlinkat(fd, n, buf)
		if err != nil {
			continue
		}
		out = append(out, string(buf[:m]))
	}
	return out, nil
}

// sockets reads every /proc/net table, in this process's network
// namespace (the host's: the root helper never gets a private one).
func (r *Reporter) sockets() []Socket {
	var all []Socket
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open(filepath.Join(r.Proc, "net", proto))
		if err != nil {
			continue
		}
		s, _ := parseSockets(proto, io.LimitReader(f, 64<<20))
		f.Close()
		all = append(all, s...)
	}
	return all
}

// socketOwners maps socket inodes to the processes holding them.
func (r *Reporter) socketOwners(users map[uint32]string) map[uint64][]ProcRef {
	out := map[uint64][]ProcRef{}
	pids, _ := r.pids()
	for _, pid := range pids {
		d, err := r.openProc(pid)
		if err != nil {
			continue
		}
		targets, _ := d.fdTargets()
		st, _ := d.stat()
		ru, _, _ := d.uids()
		d.close()
		seen := map[uint64]bool{}
		for _, t := range targets {
			if ino, ok := socketInode(t); ok && !seen[ino] {
				seen[ino] = true
				out[ino] = append(out[ino], ProcRef{PID: pid, Comm: st.comm, User: userName(users, ru)})
			}
		}
	}
	return out
}

func init() {
	textTools[protocol.ToolNetConnections] = func(r *Reporter, w io.Writer, _ any) error { return r.netConnections(w) }
}

func (r *Reporter) netConnections(w io.Writer) error {
	users := names(r.accounts())
	socks := r.sockets()
	owners := r.socketOwners(users)
	if err := r.drop(); err != nil {
		return err
	}
	for i := range socks {
		socks[i].Owners = owners[socks[i].Inode]
	}
	formatSockets(w, socks)
	return nil
}
