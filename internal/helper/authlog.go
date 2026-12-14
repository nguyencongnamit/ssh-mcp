package helper

// auth_summary: a summary of the auth log for a time window, computed in
// the helper. It reads auth.log / secure and their rotations (gzip included)
// itself, through the path policy, instead of shelling out to zcat, so a
// busy host with weeks of failed logins still answers within the call
// timeout. When no file is readable it reads the journal's auth facilities
// instead (agent-ro is in systemd-journal).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

const (
	maxAuthEvents   = 200 // account-change events kept (newest)
	maxSudoCommands = 20  // distinct commands per sudo user
	maxAuthLine     = 64 * 1024
)

// authLogRe matches auth.log, secure and their rotations: auth.log.1,
// auth.log.2.gz, secure-20261108, secure-20261108.gz.
var authLogRe = regexp.MustCompile(`^(auth\.log|secure)(\.[0-9]{1,4}|-[0-9]{8})?(\.gz)?$`)

type authSummary struct {
	Window struct {
		Since string `json:"since"`
		Until string `json:"until"`
	} `json:"window"`
	Sources        []authSource    `json:"sources"`
	Accepted       []acceptedGroup `json:"accepted_logins"`
	Failed         failedSummary   `json:"failed_logins"`
	Sudo           []sudoUser      `json:"sudo"`
	AccountChanges []authEvent     `json:"account_changes"`
	AccountTotal   int             `json:"account_changes_total"`
	Truncated      bool            `json:"truncated,omitempty"`
	Notes          []string        `json:"notes,omitempty"`
}

type authSource struct {
	Path    string `json:"path"`
	Lines   int    `json:"lines,omitempty"`
	Skipped string `json:"skipped,omitempty"`
}

type acceptedGroup struct {
	User   string `json:"user"`
	Method string `json:"method"`
	Source string `json:"source"`
	Count  int    `json:"count"`
	First  string `json:"first"`
	Last   string `json:"last"`
}

type failedSummary struct {
	Total         int     `json:"total"`
	InvalidUsers  int     `json:"invalid_user_attempts"`
	UniqueSources int     `json:"unique_sources"`
	TopSources    []count `json:"top_sources"`
	TopUsers      []count `json:"top_users"`
	ByMethod      []count `json:"by_method"`
}

type sudoUser struct {
	User     string  `json:"user"`
	Count    int     `json:"commands"`
	Failures int     `json:"failures"`
	Commands []count `json:"top_commands"`
}

type authEvent struct {
	Time    string `json:"time"`
	Program string `json:"program"`
	Message string `json:"message"`
}

type count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// authAgg accumulates one window.
type authAgg struct {
	since, until time.Time
	accepted     map[[3]string]*acceptedGroup
	failSrc      map[string]int
	failUser     map[string]int
	failMethod   map[string]int
	failTotal    int
	invalid      int
	sudo         map[string]*sudoAgg
	events       []authEvent
	eventTotal   int
}

type sudoAgg struct {
	count, failures int
	cmds            map[string]int
}

func newAuthAgg(since, until time.Time) *authAgg {
	return &authAgg{
		since: since, until: until,
		accepted: map[[3]string]*acceptedGroup{},
		failSrc:  map[string]int{}, failUser: map[string]int{}, failMethod: map[string]int{},
		sudo: map[string]*sudoAgg{},
	}
}

var (
	acceptedRe = regexp.MustCompile(`^Accepted (\S+) for (.+?) from (\S+) port [0-9]+`)
	failedRe   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(.*?) from (\S+) port [0-9]+`)
	invalidRe  = regexp.MustCompile(`^Invalid user (.*?) from (\S+)`)
	repeatRe   = regexp.MustCompile(`^message repeated ([0-9]+) times: \[ ?(.*?)\]?$`)
)

// accountPrograms log user and group changes.
var accountPrograms = map[string]bool{
	"useradd": true, "usermod": true, "userdel": true,
	"groupadd": true, "groupmod": true, "groupdel": true,
	"gpasswd": true, "chage": true, "chpasswd": true, "passwd": true,
	"adduser": true, "deluser": true, "chsh": true, "chfn": true,
}

// line handles one syslog line. ref is the reference time for timestamps
// without a year (the file's modification time). Lines from programs of no
// interest are dropped before any timestamp or regexp work.
func (a *authAgg) line(l []byte, ref time.Time) {
	stamp, rest, ok := splitSyslogTime(l)
	if !ok {
		return
	}
	// rest: "host prog[pid]: message"
	sp := bytes.IndexByte(rest, ' ')
	if sp < 0 {
		return
	}
	rest = rest[sp+1:]
	colon := bytes.Index(rest, []byte(": "))
	if colon <= 0 {
		return
	}
	progB := rest[:colon]
	if i := bytes.IndexByte(progB, '['); i >= 0 {
		progB = progB[:i]
	}
	msgB := rest[colon+2:]
	kind := 0
	switch {
	case bytes.Equal(progB, []byte("sshd")) || bytes.Equal(progB, []byte("sshd-session")):
		if !(bytes.HasPrefix(msgB, []byte("Accepted ")) || bytes.HasPrefix(msgB, []byte("Failed ")) ||
			bytes.HasPrefix(msgB, []byte("Invalid user ")) || bytes.HasPrefix(msgB, []byte("message repeated "))) {
			return
		}
		kind = 1
	case bytes.Equal(progB, []byte("sudo")):
		kind = 2
	case accountPrograms[string(progB)]:
		kind = 3
	default:
		return
	}
	ts, ok := parseSyslogTime(stamp, ref)
	if !ok || ts.Before(a.since) || ts.After(a.until) {
		return
	}
	msg := string(msgB)
	switch kind {
	case 1:
		n := 1
		if m := repeatRe.FindStringSubmatch(msg); m != nil {
			n, _ = strconv.Atoi(m[1])
			msg = m[2]
		}
		a.sshd(msg, ts, n)
	case 2:
		a.sudoLine(msg)
	case 3:
		if strings.HasPrefix(msg, "pam_unix(") && !strings.Contains(msg, "password changed") {
			return
		}
		a.eventTotal++
		a.events = append(a.events, authEvent{Time: ts.UTC().Format(time.RFC3339), Program: string(progB), Message: truncate(msg, 300)})
		if len(a.events) > 2*maxAuthEvents {
			a.events = append(a.events[:0], a.events[len(a.events)-maxAuthEvents:]...)
		}
	}
}

func (a *authAgg) sshd(msg string, ts time.Time, n int) {
	if m := acceptedRe.FindStringSubmatch(msg); m != nil {
		k := [3]string{m[2], m[1], m[3]}
		g := a.accepted[k]
		stamp := ts.UTC().Format(time.RFC3339)
		if g == nil {
			g = &acceptedGroup{User: m[2], Method: m[1], Source: m[3], First: stamp}
			a.accepted[k] = g
		}
		g.Count += n
		if stamp < g.First {
			g.First = stamp
		}
		if stamp > g.Last {
			g.Last = stamp
		}
		return
	}
	if m := failedRe.FindStringSubmatch(msg); m != nil {
		a.failTotal += n
		a.failMethod[m[1]] += n
		user := m[3]
		if m[2] != "" {
			user = "(invalid) " + user
		}
		a.failUser[user] += n
		a.failSrc[m[4]] += n
		return
	}
	if invalidRe.MatchString(msg) {
		a.invalid += n
	}
}

// sudoLine parses "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ;
// COMMAND=/usr/bin/id" and the failure forms ("3 incorrect password
// attempts ; ...", "user NOT in sudoers ; ...").
func (a *authAgg) sudoLine(msg string) {
	user, rest, ok := strings.Cut(strings.TrimSpace(msg), " : ")
	if !ok || strings.ContainsAny(user, " \t") {
		return
	}
	s := a.sudo[user]
	if s == nil {
		s = &sudoAgg{cmds: map[string]int{}}
		a.sudo[user] = s
	}
	fields := strings.Split(rest, " ; ")
	failed := len(fields) > 0 && !strings.Contains(fields[0], "=")
	cmd := ""
	for _, f := range fields {
		if c, ok := strings.CutPrefix(f, "COMMAND="); ok {
			cmd = c
		}
	}
	if failed {
		s.failures++
		return
	}
	if cmd == "" {
		return
	}
	s.count++
	if _, seen := s.cmds[cmd]; seen || len(s.cmds) < 10*maxSudoCommands {
		s.cmds[truncate(cmd, 300)]++
	}
}

// splitSyslogTime separates the timestamp at the start of l without
// parsing it: RFC 3339 (rsyslog high precision, journalctl -o short-iso) or
// classic "Jan _2 15:04:05".
func splitSyslogTime(l []byte) ([]byte, []byte, bool) {
	if len(l) >= 20 && l[4] == '-' && l[10] == 'T' {
		sp := bytes.IndexByte(l, ' ')
		if sp < 0 {
			return nil, nil, false
		}
		return l[:sp], l[sp+1:], true
	}
	if len(l) < 16 || l[15] != ' ' || l[3] != ' ' {
		return nil, nil, false
	}
	return l[:15], l[16:], true
}

// parseSyslogTime parses a timestamp from splitSyslogTime. Classic stamps
// have no year: it is taken from ref, and a stamp more than two days after
// ref belongs to the year before (December lines in a January file).
func parseSyslogTime(stamp []byte, ref time.Time) (time.Time, bool) {
	s := string(stamp)
	if len(s) >= 20 && s[4] == '-' {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", s, time.Local)
	if err != nil {
		return time.Time{}, false
	}
	t = t.AddDate(ref.Year(), 0, 0)
	if t.After(ref.Add(48 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t, true
}

// readLines feeds every line of r to fn, skipping over-long lines, and stops
// early when ctx ends. It returns the number of lines read.
func readLines(ctx context.Context, r io.Reader, fn func([]byte)) (int, error) {
	br := bufio.NewReaderSize(r, maxAuthLine)
	n := 0
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // drop the rest of a huge line
				_, err = br.ReadSlice('\n')
			}
			continue
		}
		if len(line) > 0 {
			n++
			fn(bytes.TrimRight(line, "\r\n"))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
		if n&4095 == 0 && ctx.Err() != nil {
			return n, ctx.Err()
		}
	}
}

func (h *Helper) authSummary(ctx context.Context, w io.Writer, a *protocol.AuthSummaryArgs) error {
	until := h.Now()
	since := until.Add(-time.Duration(a.SinceSeconds) * time.Second)
	agg := newAuthAgg(since, until)
	var out authSummary
	out.Window.Since = since.UTC().Format(time.RFC3339)
	out.Window.Until = until.UTC().Format(time.RFC3339)
	out.Sources = []authSource{}

	dir := h.AuthLogDir
	if dir == "" {
		dir = "/var/log"
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var files []cand
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if !authLogRe.MatchString(e.Name()) || !e.Type().IsRegular() {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			files = append(files, cand{filepath.Join(dir, e.Name()), fi.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) }) // oldest first
	readAny := false
	for _, f := range files {
		src := authSource{Path: f.path}
		if f.mod.Before(since) {
			src.Skipped = "older than the window"
			out.Sources = append(out.Sources, src)
			continue
		}
		if ctx.Err() != nil {
			src.Skipped = "time budget exhausted"
			out.Truncated = true
			out.Sources = append(out.Sources, src)
			continue
		}
		n, err := h.readAuthFile(ctx, f.path, f.mod, agg)
		src.Lines = n
		switch {
		case errors.Is(err, ErrDenied):
			src.Skipped = "denied by path policy"
		case err != nil && ctx.Err() != nil:
			src.Skipped = "time budget exhausted; partly read"
			out.Truncated = true
			readAny = true
		case err != nil:
			src.Skipped = oneLine(err.Error())
		default:
			readAny = true
		}
		out.Sources = append(out.Sources, src)
	}
	if !readAny {
		src := authSource{Path: "journal (SYSLOG_FACILITY=4,10)"}
		n, err := h.readAuthJournal(ctx, since, agg)
		src.Lines = n
		if err != nil {
			src.Skipped = oneLine(err.Error())
			if ctx.Err() != nil {
				out.Truncated = true
			}
		}
		out.Sources = append(out.Sources, src)
		if len(files) == 0 {
			out.Notes = append(out.Notes, "no auth.log or secure file found; read the journal instead")
		}
	}
	if out.Truncated {
		out.Notes = append(out.Notes, "the time budget ran out; counts cover only what was read")
	}
	agg.fill(&out, a.Top)
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// readAuthFile opens one log through the path policy and parses it.
func (h *Helper) readAuthFile(ctx context.Context, p string, mod time.Time, agg *authAgg) (int, error) {
	f, _, err := h.secureOpen(p, false)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(p, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, fmt.Errorf("gzip: %w", err)
		}
		defer gz.Close()
		r = gz
	}
	return readLines(ctx, r, func(l []byte) { agg.line(l, mod) })
}

// readAuthJournal streams the auth and authpriv facilities from journalctl
// (fixed argv) into the same parser.
func (h *Helper) readAuthJournal(ctx context.Context, since time.Time, agg *authAgg) (int, error) {
	cmd, err := h.command(ctx, "journalctl", "--no-pager", "--quiet", "--output=short-iso",
		"--since=@"+strconv.FormatInt(since.Unix(), 10), "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")
	if err != nil {
		return 0, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = newCapWriter(&stderr, 4096)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	now := h.Now()
	n, rerr := readLines(ctx, stdout, func(l []byte) { agg.line(l, now) })
	if rerr != nil {
		_, _ = io.Copy(io.Discard, stdout)
	}
	werr := cmd.Wait()
	if rerr != nil {
		return n, rerr
	}
	if werr != nil {
		if msg := firstLine(stderr.Bytes()); msg != "" {
			return n, errors.New(msg)
		}
		return n, werr
	}
	return n, nil
}

func topN(m map[string]int, n int) []count {
	out := make([]count, 0, len(m))
	for k, v := range m {
		out = append(out, count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (a *authAgg) fill(out *authSummary, top int) {
	out.Accepted = []acceptedGroup{}
	for _, g := range a.accepted {
		out.Accepted = append(out.Accepted, *g)
	}
	sort.Slice(out.Accepted, func(i, j int) bool {
		x, y := out.Accepted[i], out.Accepted[j]
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return x.User+x.Method+x.Source < y.User+y.Method+y.Source
	})
	if len(out.Accepted) > 10*top {
		out.Accepted = out.Accepted[:10*top]
		out.Notes = append(out.Notes, fmt.Sprintf("accepted_logins shows the %d largest groups", 10*top))
	}
	out.Failed = failedSummary{
		Total: a.failTotal, InvalidUsers: a.invalid, UniqueSources: len(a.failSrc),
		TopSources: topN(a.failSrc, top), TopUsers: topN(a.failUser, top), ByMethod: topN(a.failMethod, top),
	}
	out.Sudo = []sudoUser{}
	for u, s := range a.sudo {
		out.Sudo = append(out.Sudo, sudoUser{User: u, Count: s.count, Failures: s.failures, Commands: topN(s.cmds, maxSudoCommands)})
	}
	sort.Slice(out.Sudo, func(i, j int) bool {
		if out.Sudo[i].Count != out.Sudo[j].Count {
			return out.Sudo[i].Count > out.Sudo[j].Count
		}
		return out.Sudo[i].User < out.Sudo[j].User
	})
	ev := a.events
	if len(ev) > maxAuthEvents {
		ev = ev[len(ev)-maxAuthEvents:]
	}
	out.AccountChanges = append([]authEvent{}, ev...)
	out.AccountTotal = a.eventTotal
}
