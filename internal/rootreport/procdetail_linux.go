//go:build linux

package rootreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func init() {
	textTools[protocol.ToolProcDetail] = func(r *Reporter, w io.Writer, a any) error {
		return r.procDetail(w, a.(*protocol.ProcArgs).PID)
	}
}

// ------------------------------------------------------------------ proc_detail

type procReport struct {
	pid, ppid        int
	comm, state      string
	ruid, euid       uint32
	start            time.Time
	exe              string
	deleted          bool
	exeSHA           string
	exeSize          int64
	exeNote          string
	cmdline          string
	cwd, root        string
	fdCount          int
	fdOther          []string
	sockets          []Socket
	envNames         []string
	envNote          string
	chain            []string
	deletedMaps      []string
	anonExec         int
	reused, vanished bool
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// envNames returns the sorted, unique variable NAMES of an environ block.
// Values never leave this function.
func envNames(b []byte) ([]string, int) {
	seen := map[string]bool{}
	odd := 0
	for _, kv := range bytes.Split(b, []byte{0}) {
		if len(kv) == 0 {
			continue
		}
		name, _, _ := bytes.Cut(kv, []byte{'='})
		if !envNameRe.Match(name) {
			odd++
			continue
		}
		seen[string(name)] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, odd
}

func hashFile(f *os.File, max int64) (string, int64, bool, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return "", n, false, err
	}
	if n > max {
		return "", n, true, nil
	}
	return hex.EncodeToString(h.Sum(nil)), n, false, nil
}

// hashCache remembers exe hashes by device, inode, size and mtime, so
// a hundred workers of one large binary are hashed once.
type hashCache map[string][3]string

func (r *Reporter) collectProc(pid int, users map[uint32]string, socks map[uint64]Socket, boot time.Time, cache hashCache) (*procReport, error) {
	d, err := r.openProc(pid)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, refuse("no process %d", pid)
		}
		return nil, err
	}
	defer d.close()
	st, err := d.stat()
	if err != nil {
		return nil, fmt.Errorf("process %d: %w", pid, err)
	}
	p := &procReport{pid: pid, ppid: st.ppid, comm: st.comm, state: st.state, start: startTime(boot, st.startTicks)}
	p.ruid, p.euid, _ = d.uids()
	p.cmdline = d.cmdline()
	p.cwd, _ = d.readlink("cwd")
	p.root, _ = d.readlink("root")
	if exe, err := d.readlink("exe"); err == nil {
		p.exe = exe
		p.deleted = strings.HasSuffix(exe, " (deleted)")
		// Opening the exe link reaches the binary even after it was deleted.
		if fd, err := unix.Openat(d.fd, "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
			f := os.NewFile(uintptr(fd), "exe")
			var fst unix.Stat_t
			key := ""
			if unix.Fstat(fd, &fst) == nil {
				key = fmt.Sprintf("%d:%d:%d:%d", fst.Dev, fst.Ino, fst.Size, fst.Mtim.Nsec+fst.Mtim.Sec*1e9)
			}
			if c, ok := cache[key]; ok && key != "" {
				p.exeSHA, p.exeNote = c[0], c[2]
				p.exeSize, _ = strconv.ParseInt(c[1], 10, 64)
			} else {
				sum, n, big, err := hashFile(f, maxHashBytes)
				p.exeSize = n
				switch {
				case err != nil:
					p.exeNote = "hash failed: " + err.Error()
				case big:
					p.exeNote = fmt.Sprintf("larger than %d MiB; not hashed", maxHashBytes>>20)
				default:
					p.exeSHA = sum
				}
				if key != "" && cache != nil {
					cache[key] = [3]string{p.exeSHA, strconv.FormatInt(p.exeSize, 10), p.exeNote}
				}
			}
			f.Close()
		} else {
			p.exeNote = "cannot open: " + err.Error()
		}
	} else {
		p.exeNote = "no executable (kernel thread, or not readable)"
	}
	if targets, err := d.fdTargets(); err == nil {
		p.fdCount = len(targets)
		for _, t := range targets {
			if ino, ok := socketInode(t); ok {
				if s, ok := socks[ino]; ok {
					p.sockets = append(p.sockets, s)
				}
				continue
			}
			if strings.HasPrefix(t, "pipe:") || strings.HasPrefix(t, "anon_inode:") || t == "/dev/null" {
				continue
			}
			if len(p.fdOther) < maxFDTargets {
				p.fdOther = append(p.fdOther, printable([]byte(t)))
			}
		}
	}
	if env, err := d.read("environ", maxEnvBytes+1); err == nil {
		if len(env) > maxEnvBytes {
			env = env[:maxEnvBytes]
			p.envNote = "environment larger than 256 KiB; names from the first 256 KiB"
		}
		var odd int
		p.envNames, odd = envNames(env)
		if odd > 0 {
			p.envNote = strings.TrimSpace(p.envNote + fmt.Sprintf(" %d entries with unusual names not shown", odd))
		}
	} else {
		p.envNote = "environment not readable: " + err.Error()
	}
	if maps, err := d.read("maps", 8<<20); err == nil {
		seen := map[string]bool{}
		for _, l := range strings.Split(string(maps), "\n") {
			f := strings.Fields(l)
			if len(f) < 5 {
				continue
			}
			if len(f) == 5 && strings.Contains(f[1], "x") && strings.Contains(f[1], "w") {
				p.anonExec++
			}
			if strings.HasSuffix(l, "(deleted)") && len(f) >= 6 {
				name := strings.Join(f[5:], " ")
				if !seen[name] && len(p.deletedMaps) < 50 {
					seen[name] = true
					p.deletedMaps = append(p.deletedMaps, printable([]byte(name)))
				}
			}
		}
	}
	// Parent chain to PID 1, each hop read through its own directory.
	cur := st.ppid
	for i := 0; i < maxChainDepth && cur > 0; i++ {
		pd, err := r.openProc(cur)
		if err != nil {
			p.chain = append(p.chain, fmt.Sprintf("%d (gone)", cur))
			break
		}
		ps, err := pd.stat()
		ru, _, _ := pd.uids()
		pd.close()
		if err != nil {
			break
		}
		p.chain = append(p.chain, fmt.Sprintf("%d %s (%s)", cur, ps.comm, userName(users, ru)))
		cur = ps.ppid
	}
	// The PID may have been recycled while we read: the directory fd would
	// then fail, and a fresh stat would show another start time.
	if again, err := d.stat(); err != nil {
		p.vanished = true
	} else if again.startTicks != st.startTicks {
		p.reused = true
	}
	return p, nil
}

func (r *Reporter) procDetail(w io.Writer, pid int) error {
	accts := r.accounts()
	users := names(accts)
	socks := map[uint64]Socket{}
	for _, s := range r.sockets() {
		socks[s.Inode] = s
	}
	p, err := r.collectProc(pid, users, socks, r.bootTime(), nil)
	if err != nil {
		return err
	}
	if err := r.drop(); err != nil {
		return err
	}
	if p.reused {
		return refuse("pid %d was reused by another process while it was read; nothing returned", pid)
	}
	writeProc(w, p, users)
	return nil
}

func writeProc(w io.Writer, p *procReport, users map[uint32]string) {
	kv := func(k, v string) { fmt.Fprintf(w, "%-14s %s\n", k+":", v) }
	kv("pid", strconv.Itoa(p.pid))
	kv("name", p.comm)
	kv("state", p.state)
	kv("user", fmt.Sprintf("%s (uid %d, euid %d %s)", userName(users, p.ruid), p.ruid, p.euid, userName(users, p.euid)))
	if !p.start.IsZero() {
		kv("started", p.start.Format(time.RFC3339))
	}
	kv("exe", printable([]byte(p.exe)))
	if p.deleted {
		kv("deleted", "YES: the binary was deleted from disk after it started")
	}
	if p.exeSHA != "" {
		kv("exe sha256", fmt.Sprintf("%s (%d bytes)", p.exeSHA, p.exeSize))
	}
	if p.exeNote != "" {
		kv("exe note", p.exeNote)
	}
	kv("cmdline", p.cmdline)
	kv("cwd", printable([]byte(p.cwd)))
	if p.root != "/" && p.root != "" {
		kv("root", printable([]byte(p.root))+" (chroot or container)")
	}
	kv("parents", strings.Join(p.chain, " <- "))
	kv("open fds", strconv.Itoa(p.fdCount))
	for _, s := range p.sockets {
		kv("socket", fmt.Sprintf("%s %s %s -> %s", s.Proto, s.State, s.Local, s.Remote))
	}
	for _, t := range p.fdOther {
		kv("fd", t)
	}
	for _, m := range p.deletedMaps {
		kv("deleted map", m)
	}
	if p.anonExec > 0 {
		kv("anon rwx", fmt.Sprintf("%d anonymous writable+executable mappings", p.anonExec))
	}
	kv("env names", strings.Join(p.envNames, " "))
	if p.envNote != "" {
		kv("env note", p.envNote)
	}
	if p.vanished {
		kv("note", "the process exited while it was read; some fields may be empty")
	}
}
