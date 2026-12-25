//go:build linux

package rootreport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// changedRoots are the only trees the "files changed recently" listing
// walks. It records metadata, never content.
var changedRoots = []string{
	"/etc", "/root", "/home", "/tmp", "/var/tmp", "/dev/shm", "/opt", "/srv", "/var/www",
	"/var/spool/cron", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/bin", "/usr/sbin", "/usr/lib/systemd",
	"/bin", "/sbin", "/lib/systemd",
}

// suspiciousDirs are executable locations an implant likes.
var suspiciousDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:"}

// procRecord is one line of processes.jsonl.
type procRecord struct {
	PID      int      `json:"pid"`
	PPID     int      `json:"ppid"`
	User     string   `json:"user"`
	UID      uint32   `json:"uid"`
	EUID     uint32   `json:"euid"`
	Name     string   `json:"name"`
	State    string   `json:"state"`
	Started  string   `json:"started,omitempty"`
	Exe      string   `json:"exe,omitempty"`
	Deleted  bool     `json:"exe_deleted,omitempty"`
	SHA256   string   `json:"exe_sha256,omitempty"`
	ExeNote  string   `json:"exe_note,omitempty"`
	Cmdline  string   `json:"cmdline,omitempty"`
	CWD      string   `json:"cwd,omitempty"`
	Root     string   `json:"root,omitempty"`
	FDs      int      `json:"fds"`
	Sockets  []string `json:"sockets,omitempty"`
	EnvNames []string `json:"env_names,omitempty"`
	DelMaps  []string `json:"deleted_maps,omitempty"`
	AnonRWX  int      `json:"anon_rwx,omitempty"`
	Parents  []string `json:"parents,omitempty"`
}

type member struct {
	name string
	data []byte
}

// collectSnapshot reads everything into memory (bounded), before any
// capability is dropped and before a byte is sent.
func (r *Reporter) collectSnapshot(ctx context.Context, a *protocol.SnapshotArgs) ([]member, []string) {
	now := r.now().UTC()
	accts := r.accounts()
	users := names(accts)
	socks := r.sockets()
	owners := r.socketOwners(users)
	byInode := map[uint64]Socket{}
	for i := range socks {
		socks[i].Owners = owners[socks[i].Inode]
		byInode[socks[i].Inode] = socks[i]
	}
	var flags []string

	// processes
	boot := r.bootTime()
	pids, _ := r.pids()
	var procs bytes.Buffer
	cache := hashCache{}
	for _, pid := range pids {
		p, err := r.collectProc(pid, users, byInode, boot, cache)
		if err != nil || p.reused {
			continue
		}
		rec := procRecord{PID: p.pid, PPID: p.ppid, User: userName(users, p.ruid), UID: p.ruid, EUID: p.euid, Name: p.comm, State: p.state,
			Exe: printable([]byte(p.exe)), Deleted: p.deleted, SHA256: p.exeSHA, ExeNote: p.exeNote, Cmdline: p.cmdline,
			CWD: printable([]byte(p.cwd)), FDs: p.fdCount, EnvNames: p.envNames, DelMaps: p.deletedMaps, AnonRWX: p.anonExec, Parents: p.chain}
		if !p.start.IsZero() {
			rec.Started = p.start.Format(time.RFC3339)
		}
		if p.root != "/" {
			rec.Root = printable([]byte(p.root))
		}
		for _, s := range p.sockets {
			rec.Sockets = append(rec.Sockets, fmt.Sprintf("%s %s %s->%s", s.Proto, s.State, s.Local, s.Remote))
		}
		b, _ := json.Marshal(rec)
		procs.Write(append(b, '\n'))
		if p.deleted {
			flags = append(flags, fmt.Sprintf("process %d (%s, %s) runs a DELETED binary: %s sha256=%s", p.pid, p.comm, rec.User, rec.Exe, p.exeSHA))
		}
		for _, d := range suspiciousDirs {
			if strings.HasPrefix(p.exe, d) {
				flags = append(flags, fmt.Sprintf("process %d (%s) runs from %s: %s", p.pid, p.comm, d, rec.Exe))
				break
			}
		}
		for _, n := range p.envNames {
			if n == "LD_PRELOAD" || n == "LD_LIBRARY_PATH" || n == "LD_AUDIT" {
				flags = append(flags, fmt.Sprintf("process %d (%s) has %s set", p.pid, p.comm, n))
			}
		}
		if len(p.deletedMaps) > 0 {
			flags = append(flags, fmt.Sprintf("process %d (%s) maps deleted files: %s", p.pid, p.comm, strings.Join(p.deletedMaps, ", ")))
		}
	}

	var netw bytes.Buffer
	formatSockets(&netw, socks)
	for _, s := range socks {
		if !s.isOutbound() {
			continue
		}
		who := "unknown process"
		if len(s.Owners) > 0 {
			who = fmt.Sprintf("%d/%s/%s", s.Owners[0].PID, s.Owners[0].Comm, s.Owners[0].User)
		}
		flags = append(flags, fmt.Sprintf("established %s %s -> %s by %s", s.Proto, s.Local, s.Remote, who))
	}

	pers := r.persistReport(a.Days)
	flags = append(flags, pers.flags...)
	var persist bytes.Buffer
	persist.Write(pers.b.Bytes())

	modules := r.procFile("modules", 4<<20)
	if t := strings.TrimSpace(string(r.procFile("sys/kernel/tainted", 64))); t != "" && t != "0" {
		flags = append(flags, "kernel is tainted (value "+t+"): an out-of-tree or unsigned module may be loaded")
	}

	var host bytes.Buffer
	for _, f := range []string{"sys/kernel/hostname", "sys/kernel/osrelease", "sys/kernel/version", "uptime", "loadavg", "cmdline"} {
		fmt.Fprintf(&host, "%s: %s\n", f, strings.TrimSpace(printable(r.procFile(f, 4096))))
	}
	if b, _, _, err := readNoFollow(r.Root, "/etc/os-release", 64<<10, nil); err == nil {
		host.WriteString("\n/etc/os-release:\n")
		host.Write(b)
	}
	fmt.Fprintf(&host, "\nboot: %s\ncollected: %s\n", boot.UTC().Format(time.RFC3339), now.Format(time.RFC3339))

	var fw, logins bytes.Buffer
	for _, c := range [][]string{{"nft", "list", "ruleset"}, {"iptables", "-S"}, {"ip6tables", "-S"}} {
		r.run(ctx, &fw, c[0], c[1:]...)
	}
	for _, c := range [][]string{{"who", "-a"}, {"last", "-n", "50", "-F", "-w"}, {"lastlog"}} {
		r.run(ctx, &logins, c[0], c[1:]...)
	}

	changed, n := r.changedFiles(now.Add(-time.Duration(a.Hours) * time.Hour))
	if n > 0 {
		// First: a long list of other findings must not cut it off.
		flags = append([]string{fmt.Sprintf("%d files changed in the last %d hours under the watched trees (changed_files.txt)", n, a.Hours)}, flags...)
	}

	members := []member{
		{"host.txt", host.Bytes()},
		{"processes.jsonl", procs.Bytes()},
		{"net_connections.txt", netw.Bytes()},
		{"persistence.txt", persist.Bytes()},
		{"modules.txt", modules},
		{"mounts.txt", r.procFile("1/mountinfo", 4<<20)},
		{"firewall.txt", fw.Bytes()},
		{"logins.txt", logins.Bytes()},
		{"changed_files.txt", changed},
	}
	return members, flags
}

func (r *Reporter) procFile(name string, max int64) []byte {
	f, err := os.Open(filepath.Join(r.Proc, name))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return b
}

// changedFiles lists files under changedRoots whose mtime or ctime is after
// cut. It never follows a symbolic link and never crosses into another
// file system below a root.
func (r *Reporter) changedFiles(cut time.Time) ([]byte, int) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# files with mtime or ctime after %s (metadata only)\n", cut.UTC().Format(time.RFC3339))
	n := 0
	for _, root := range changedRoots {
		base := filepath.Join(r.Root, root)
		var rootSt unix.Stat_t
		if unix.Lstat(base, &rootSt) != nil || rootSt.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if n >= maxChangedFiles {
				return fs.SkipAll
			}
			var st unix.Stat_t
			if unix.Lstat(p, &st) != nil {
				return nil
			}
			if d.IsDir() && st.Dev != rootSt.Dev {
				return fs.SkipDir
			}
			if st.Mtim.Sec < cut.Unix() && st.Ctim.Sec < cut.Unix() {
				return nil
			}
			rel := "/" + strings.TrimPrefix(strings.TrimPrefix(p, r.Root), "/")
			n++
			fmt.Fprintf(&b, "%s uid=%d mode=%s size=%d mtime=%s ctime=%s\n", printable([]byte(rel)), st.Uid, fs.FileMode(st.Mode&0o777).String()+typeChar(st.Mode), st.Size, ts(st.Mtim.Sec), ts(st.Ctim.Sec))
			return nil
		})
	}
	if n >= maxChangedFiles {
		fmt.Fprintf(&b, "[stopped at %d entries]\n", maxChangedFiles)
	}
	return b.Bytes(), n
}

func typeChar(m uint32) string {
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		return " dir"
	case unix.S_IFLNK:
		return " link"
	case unix.S_IFREG:
		return ""
	}
	return " special"
}

// run executes a fixed command from the trusted directories, output capped.
func (r *Reporter) run(ctx context.Context, w *bytes.Buffer, name string, argv ...string) {
	fmt.Fprintf(w, "$ %s %s\n", name, strings.Join(argv, " "))
	bin, err := r.resolveBin(name)
	if err != nil {
		fmt.Fprintf(w, "(unavailable: %v)\n\n", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout = &limitBuf{b: &out, max: 4 << 20}
	cmd.Stderr = cmd.Stdout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(&out, "(%v)\n", err)
	}
	w.Write(out.Bytes())
	w.WriteString("\n")
}

func (r *Reporter) resolveBin(name string) (string, error) {
	for _, d := range r.BinDirs {
		p := filepath.Join(d, name)
		var st unix.Stat_t
		if unix.Stat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
			continue
		}
		if r.CheckBinOwner && (st.Uid != 0 || st.Mode&0o022 != 0) {
			return "", fmt.Errorf("%s is not root-owned or is writable by others", p)
		}
		return p, nil
	}
	return "", fmt.Errorf("%s not installed", name)
}

type limitBuf struct {
	b   *bytes.Buffer
	max int
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room < len(p) {
		if room > 0 {
			l.b.Write(p[:room])
		}
		return len(p), nil
	}
	return l.b.Write(p)
}

// summary is SUMMARY.txt: the only part of a snapshot the agent sees.
func summary(members []member, flags []string, a *protocol.SnapshotArgs, now time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "ssh-mcp incident snapshot\ncollected: %s\nreason: %s\nchanged-files window: %d h, persistence window: %d d\n\n", now.UTC().Format(time.RFC3339), a.Reason, a.Hours, a.Days)
	if len(flags) == 0 {
		b.WriteString("look first: nothing stood out automatically. Read the files below.\n")
	} else {
		fmt.Fprintf(&b, "look first (%d):\n", len(flags))
		for i, f := range flags {
			if i == 200 {
				fmt.Fprintf(&b, "  ... %d more in the files below\n", len(flags)-200)
				break
			}
			b.WriteString("  - " + f + "\n")
		}
	}
	b.WriteString("\nfiles:\n")
	for _, m := range members {
		fmt.Fprintf(&b, "  %-20s %d bytes\n", m.name, len(m.data))
	}
	return b.Bytes()
}

// writeTar writes SUMMARY.txt first, then the members, then MANIFEST.sha256
// over every earlier entry.
func writeTar(w io.Writer, sum []byte, members []member, now time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	var manifest bytes.Buffer
	all := append([]member{{"SUMMARY.txt", sum}}, members...)
	for _, m := range all {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o600, Size: int64(len(m.data)), ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err := tw.Write(m.data); err != nil {
			return err
		}
		h := sha256.Sum256(m.data)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(h[:]), m.name)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "MANIFEST.sha256", Mode: 0o600, Size: int64(manifest.Len()), ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return err
	}
	if _, err := tw.Write(manifest.Bytes()); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func init() {
	streamTools[protocol.ToolIncidentSnapshot] = func(r *Reporter, ctx context.Context, w io.Writer, a any) error {
		return r.snapshot(ctx, w, a.(*protocol.SnapshotArgs))
	}
}

func (r *Reporter) snapshot(ctx context.Context, w io.Writer, a *protocol.SnapshotArgs) error {
	now := r.now().UTC()
	members, flags := r.collectSnapshot(ctx, a)
	if err := r.drop(); err != nil {
		return r.status(w, err)
	}
	sum := summary(members, flags, a, now)
	if err := protocol.WriteStatus(w, protocol.RootStatus{OK: true}); err != nil {
		return err
	}
	fw := &protocol.FrameWriter{W: w}
	h := sha256.New()
	cw := &countWriter{}
	err := writeTar(io.MultiWriter(fw, h, cw), sum, members, now)
	t := protocol.Trailer{SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: cw.n}
	if err != nil {
		t.Error = err.Error()
	}
	return fw.Close(t)
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }
