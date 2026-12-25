//go:build linux

package rootreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Fixed locations the persistence report reads. Nothing here comes from a
// request: the only argument is the day count.
var (
	cronFiles   = []string{"/etc/crontab", "/etc/anacrontab"}
	cronDirs    = []string{"/etc/cron.d"}
	cronPeriod  = []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"}
	cronSpools  = []string{"/var/spool/cron/crontabs", "/var/spool/cron"}
	atSpools    = []string{"/var/spool/cron/atjobs", "/var/spool/at"}
	unitDirs    = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user"}
	systemRC    = []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc", "/etc/zsh/zshrc", "/etc/environment", "/etc/rc.local", "/etc/ld.so.conf"}
	systemRCDir = []string{"/etc/profile.d", "/etc/ld.so.conf.d", "/etc/pam.d", "/etc/update-motd.d"}
	userRC      = []string{".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish"}
	keyFiles    = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
)

type section struct {
	b     bytes.Buffer
	flags []string
}

func (s *section) head(title string) { fmt.Fprintf(&s.b, "\n== %s ==\n", title) }
func (s *section) line(format string, a ...any) {
	fmt.Fprintf(&s.b, format, a...)
	s.b.WriteByte('\n')
}
func (s *section) flag(format string, a ...any) { s.flags = append(s.flags, fmt.Sprintf(format, a...)) }

func ts(sec int64) string { return time.Unix(sec, 0).UTC().Format(time.RFC3339) }

func changedSince(st *unix.Stat_t, cut time.Time) bool {
	return st.Mtim.Sec >= cut.Unix() || st.Ctim.Sec >= cut.Unix()
}

// content prints a file's text, indented, or why it was not read.
func (r *Reporter) content(s *section, p string, max int64, owners []uint32) {
	if r.denied(p) {
		s.line("  %s  [denied by policy; not read]", p)
		return
	}
	b, st, cut, err := readNoFollow(r.Root, p, max, owners)
	if err != nil {
		if !isNotExist(err) {
			s.line("  %s  [%v]", p, err)
		}
		return
	}
	sum := sha256.Sum256(b)
	s.line("--- %s  uid=%d mode=%o size=%d mtime=%s ctime=%s sha256=%s", p, st.Uid, st.Mode&0o7777, st.Size, ts(st.Mtim.Sec), ts(st.Ctim.Sec), hex.EncodeToString(sum[:]))
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		s.line("    %s", printable([]byte(l)))
	}
	if cut {
		s.line("    [truncated at %d bytes]", max)
	}
}

func isNotExist(err error) bool {
	return err == unix.ENOENT || err == unix.ENOTDIR || strings.Contains(err.Error(), "no such file")
}

// listing prints name, owner, mode, size and times of each entry in dir.
func (r *Reporter) listing(s *section, dir string, cut time.Time, onlyChanged bool) []string {
	names, err := readDirNoFollow(r.Root, dir, maxDirNames)
	if err != nil {
		if !isNotExist(err) {
			s.line("  %s  [%v]", dir, err)
		}
		return nil
	}
	sort.Strings(names)
	var changed []string
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Lstat(r.Root+dir+"/"+n, &st); err != nil {
			continue
		}
		ch := changedSince(&st, cut)
		if ch {
			changed = append(changed, dir+"/"+n)
		}
		if onlyChanged && !ch {
			continue
		}
		mark := ""
		if ch {
			mark = "  [changed]"
		}
		kind := ""
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			buf := make([]byte, 1024)
			if k, err := unix.Readlink(r.Root+dir+"/"+n, buf); err == nil {
				kind = " -> " + printable(buf[:k])
			}
		}
		s.line("  %s/%s%s  uid=%d mode=%o size=%d mtime=%s ctime=%s%s", dir, printable([]byte(n)), kind, st.Uid, st.Mode&0o7777, st.Size, ts(st.Mtim.Sec), ts(st.Ctim.Sec), mark)
	}
	return changed
}

// authorizedKeys prints one line per key: type, SHA-256 fingerprint,
// comment and options. Key material is never printed.
func (r *Reporter) authorizedKeys(s *section, a Account, p string) int {
	b, st, cut, err := readNoFollow(r.Root, p, 1<<20, []uint32{a.UID, 0})
	if err != nil {
		if !isNotExist(err) {
			s.line("  %s %s  [%v]", a.Name, p, err)
		}
		return 0
	}
	s.line("  %s %s  uid=%d mode=%o mtime=%s ctime=%s", a.Name, p, st.Uid, st.Mode&0o7777, ts(st.Mtim.Sec), ts(st.Ctim.Sec))
	n := 0
	for i, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		pk, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(t))
		if err != nil {
			s.line("    line %d: [not a valid key line]", i+1)
			continue
		}
		n++
		if len(comment) > 100 {
			comment = comment[:100] + "..."
		}
		o := ""
		if len(opts) > 0 {
			o = "  options=" + printable([]byte(strings.Join(opts, ",")))
		}
		s.line("    line %d: %s %s comment=%q%s", i+1, pk.Type(), ssh.FingerprintSHA256(pk), printable([]byte(comment)), o)
	}
	if cut {
		s.line("    [file larger than 1 MiB; rest not read]")
	}
	return n
}

// persistReport collects every persistence location.
func (r *Reporter) persistReport(days int) *section {
	s := &section{}
	now := r.now()
	cut := now.AddDate(0, 0, -days)
	accts := r.accounts()
	s.line("# persistence report, changes flagged since %s (%d days)", cut.UTC().Format(time.RFC3339), days)

	s.head("accounts with uid 0 or a login shell")
	for _, a := range accts {
		if a.UID == 0 || loginShell(a.Shell) {
			s.line("  %s uid=%d gid=%d home=%s shell=%s", a.Name, a.UID, a.GID, a.Home, printable([]byte(a.Shell)))
		}
		if a.UID == 0 && a.Name != "root" {
			s.flag("account %s has uid 0", a.Name)
		}
	}

	s.head("/etc/ld.so.preload")
	if b, st, _, err := readNoFollow(r.Root, "/etc/ld.so.preload", 4096, nil); err == nil {
		s.line("  uid=%d mode=%o mtime=%s ctime=%s", st.Uid, st.Mode&0o7777, ts(st.Mtim.Sec), ts(st.Ctim.Sec))
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				s.line("  preload: %s", printable([]byte(t)))
				s.flag("/etc/ld.so.preload loads %s", printable([]byte(t)))
			}
		}
	} else {
		s.line("  (absent)")
	}

	s.head("cron (system)")
	for _, f := range cronFiles {
		r.content(s, f, maxFileRead, nil)
	}
	for _, d := range cronDirs {
		names, _ := readDirNoFollow(r.Root, d, maxDirNames)
		sort.Strings(names)
		for _, n := range names {
			r.content(s, d+"/"+n, maxFileRead, nil)
		}
	}
	for _, d := range cronPeriod {
		for _, c := range r.listing(s, d, cut, false) {
			r.content(s, c, maxUnitRead, nil)
		}
	}

	s.head("cron and at (users)")
	byName := map[string]Account{}
	for _, a := range accts {
		byName[a.Name] = a
	}
	for _, d := range cronSpools {
		names, err := readDirNoFollow(r.Root, d, maxDirNames)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			p := d + "/" + n
			var st unix.Stat_t
			if unix.Lstat(r.Root+p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
				continue
			}
			owners := []uint32{0}
			if a, ok := byName[n]; ok {
				owners = append(owners, a.UID)
			}
			r.content(s, p, maxFileRead, owners)
			s.flag("user crontab %s", p)
		}
	}
	for _, d := range atSpools {
		r.listing(s, d, cut, false)
	}

	s.head("systemd units changed in the window (*.service, *.timer, *.socket, *.path)")
	unitRoots := append([]string(nil), unitDirs...)
	for _, a := range accts {
		if a.Home != "" {
			unitRoots = append(unitRoots, a.Home+"/.config/systemd/user")
		}
	}
	packaged := 0
	for _, d := range unitRoots {
		r.units(s, d, cut, 0, &packaged)
	}
	if packaged > maxPackagedNames {
		s.line("  ... and %d more packaged units with only ctime in the window (package install or upgrade)", packaged-maxPackagedNames)
	}

	s.head("authorized_keys (fingerprints only)")
	for _, a := range accts {
		home := a.Home
		if a.Name == "root" && home == "" {
			home = "/root"
		}
		if home == "" {
			continue
		}
		for _, k := range keyFiles {
			if n := r.authorizedKeys(s, a, home+"/"+k); n > 0 && a.Name != "root" && !loginShell(a.Shell) {
				s.flag("%s has %d authorized key(s) but no login shell", a.Name, n)
			}
		}
	}
	if extra := r.sshdKeyFiles(); len(extra) > 0 {
		s.line("  sshd_config AuthorizedKeysFile: %s", strings.Join(extra, " "))
	}

	s.head("sudoers.d (listing only)")
	r.listing(s, "/etc/sudoers.d", cut, false)
	var st unix.Stat_t
	if unix.Lstat(r.Root+"/etc/sudoers", &st) == nil {
		s.line("  /etc/sudoers uid=%d mode=%o mtime=%s ctime=%s", st.Uid, st.Mode&0o7777, ts(st.Mtim.Sec), ts(st.Ctim.Sec))
	}

	s.head("shell start-up files and loader/PAM config changed in the window")
	for _, f := range systemRC {
		if unix.Lstat(r.Root+f, &st) == nil && changedSince(&st, cut) {
			r.content(s, f, maxUnitRead, nil)
		}
	}
	for _, d := range systemRCDir {
		for _, c := range r.listing(s, d, cut, true) {
			r.content(s, c, maxUnitRead, nil)
		}
	}
	for _, a := range accts {
		if a.Home == "" {
			continue
		}
		for _, f := range userRC {
			p := a.Home + "/" + f
			if unix.Lstat(r.Root+p, &st) == nil && changedSince(&st, cut) {
				r.content(s, p, maxUnitRead, []uint32{a.UID, 0})
			}
		}
	}
	return s
}

// units walks a unit directory (two levels: drop-ins and .wants links).
func (r *Reporter) units(s *section, dir string, cut time.Time, depth int, packaged *int) {
	names, err := readDirNoFollow(r.Root, dir, maxDirNames)
	if err != nil {
		return
	}
	sort.Strings(names)
	for _, n := range names {
		p := dir + "/" + n
		var st unix.Stat_t
		if unix.Lstat(r.Root+p, &st) != nil {
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if depth < 2 {
				r.units(s, p, cut, depth+1, packaged)
			}
		case unix.S_IFLNK:
			if changedSince(&st, cut) {
				buf := make([]byte, 1024)
				k, _ := unix.Readlink(r.Root+p, buf)
				s.line("  %s -> %s  (link created %s)", p, printable(buf[:k]), ts(st.Ctim.Sec))
				if strings.HasSuffix(dir, ".wants") {
					s.flag("unit enabled in the window: %s", p)
				}
			}
		case unix.S_IFREG:
			ext := path.Ext(n)
			if !changedSince(&st, cut) || (ext != ".service" && ext != ".timer" && ext != ".socket" && ext != ".path" && ext != ".conf") {
				continue
			}
			// Packaged units re-written by an install or upgrade keep the
			// package's old mtime and get a fresh ctime. List those by name
			// only, so they do not bury the rest; a backdated implant still
			// shows up here by name.
			if vendorDir(dir) && st.Mtim.Sec < cut.Unix() {
				if *packaged < maxPackagedNames {
					s.line("  %s  ctime=%s mtime=%s  [packaged location, mtime outside the window; content not shown]", p, ts(st.Ctim.Sec), ts(st.Mtim.Sec))
				}
				*packaged++
				continue
			}
			r.content(s, p, maxUnitRead, nil)
			s.flag("unit file changed in the window: %s", p)
		}
	}
}

const maxPackagedNames = 40

func vendorDir(d string) bool {
	return strings.HasPrefix(d, "/usr/lib/") || strings.HasPrefix(d, "/lib/")
}

// sshdKeyFiles reports AuthorizedKeysFile values other than the default,
// so a key file in an unusual place is not missed.
func (r *Reporter) sshdKeyFiles() []string {
	b, _, _, err := readNoFollow(r.Root, "/etc/ssh/sshd_config", 256<<10, nil)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.EqualFold(f[0], "AuthorizedKeysFile") {
			for _, v := range f[1:] {
				if v != ".ssh/authorized_keys" && v != ".ssh/authorized_keys2" && v != "%h/.ssh/authorized_keys" {
					out = append(out, printable([]byte(v)))
				}
			}
		}
	}
	return out
}

func init() {
	textTools[protocol.ToolPersistence] = func(r *Reporter, w io.Writer, a any) error {
		return r.persistence(w, a.(*protocol.PersistenceArgs).Days)
	}
}

func (r *Reporter) persistence(w io.Writer, days int) error {
	s := r.persistReport(days)
	if err := r.drop(); err != nil {
		return err
	}
	if len(s.flags) > 0 {
		fmt.Fprintln(w, "# look first:")
		for _, f := range s.flags {
			fmt.Fprintln(w, "#  - "+f)
		}
	}
	_, err := w.Write(s.b.Bytes())
	return err
}
