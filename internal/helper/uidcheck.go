package helper

// The helper's uid must belong to ssh-mcp alone. Hosts bootstrapped before
// fixed ids got agent-ro from `useradd --system`, often uid 999, which is
// also the default uid of redis, postgres and other processes inside
// containers. Those processes then run as agent-ro as far as the host
// kernel is concerned: agent-ro can read their /proc entries and the files
// they write to bind mounts, and signal them. The check below finds such
// processes so the helper can warn on every call; it never touches them.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Proc is one process from /proc.
type Proc struct {
	PID, PPID int
	Name      string
	uids      [4]int
}

// sessionNames are the programs an ssh-mcp session consists of: sshd's
// per-connection processes and the helper. Their descendants (the helper's
// fixed commands, the login shell sshd runs the forced command through)
// belong to the session too.
var sessionNames = map[string]bool{"sshd": true, "sshd-session": true, "sshd-auth": true, "ssh-mcp-helper": true}

func readProcs(procRoot string) map[int]*Proc {
	ents, _ := os.ReadDir(procRoot)
	procs := make(map[int]*Proc, len(ents))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		f, err := os.Open(filepath.Join(procRoot, e.Name(), "status"))
		if err != nil {
			continue // exited, or hidden (hidepid)
		}
		p := &Proc{PID: pid, uids: [4]int{-1, -1, -1, -1}}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch k {
			case "Name":
				p.Name = v
			case "PPid":
				p.PPID, _ = strconv.Atoi(v)
			case "Uid":
				for i, s := range strings.Fields(v) {
					if i < 4 {
						p.uids[i], _ = strconv.Atoi(s)
					}
				}
			}
		}
		f.Close()
		procs[pid] = p
	}
	return procs
}

// ForeignProcesses returns processes running under uid (real, effective,
// saved or filesystem) that are not part of an ssh-mcp session: no
// ancestor is sshd or the helper, and they are not the uid's systemd --user
// manager (started by pam_systemd at login).
func ForeignProcesses(procRoot string, uid int) []Proc {
	procs := readProcs(procRoot)
	ours := func(p *Proc) bool {
		userManager := func(q *Proc) bool { return q != nil && q.Name == "systemd" && q.PPID == 1 }
		if userManager(p) || (p.Name == "(sd-pam)" && userManager(procs[p.PPID])) {
			return true
		}
		for i := 0; p != nil && i < 64; i++ {
			if sessionNames[p.Name] {
				return true
			}
			p = procs[p.PPID]
		}
		return false
	}
	var out []Proc
	for _, p := range procs {
		if p.uids[0] != uid && p.uids[1] != uid && p.uids[2] != uid && p.uids[3] != uid {
			continue
		}
		if !ours(p) {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// SharedUIDWarning describes foreign processes under uid, or returns "".
func SharedUIDWarning(procRoot string, uid int, user string) string {
	f := ForeignProcesses(procRoot, uid)
	if len(f) == 0 {
		return ""
	}
	var names []string
	for i, p := range f {
		if i == 5 {
			names = append(names, fmt.Sprintf("and %d more", len(f)-5))
			break
		}
		names = append(names, fmt.Sprintf("pid %d %s", p.PID, p.Name))
	}
	return fmt.Sprintf("uid %d (%s) is shared with %d process(es) outside ssh-mcp sessions (%s); "+
		"%s can read their /proc entries and files and signal them. Move %s to its own uid: "+
		"re-run bootstrap-target.sh with MIGRATE_IDS=1 (docs/deployment.md#uid-migration)",
		uid, user, len(f), strings.Join(names, ", "), user, user)
}
