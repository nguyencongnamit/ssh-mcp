package helper

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// The fixture clock is 2027-01-15T08:00:00Z. All addresses are from the
// documentation ranges (RFC 5737); user names are invented.

func writeGz(t *testing.T, p, s string) {
	t.Helper()
	fh, err := os.Create(p)
	must(t, err)
	zw := gzip.NewWriter(fh)
	_, err = zw.Write([]byte(s))
	must(t, err)
	must(t, zw.Close())
	must(t, fh.Close())
}

func touch(t *testing.T, p string, at time.Time) { must(t, os.Chtimes(p, at, at)) }

func runAuth(t *testing.T, f *fixture, args string) authSummary {
	t.Helper()
	out, err := f.run(t, protocol.ToolAuthSummary, args)
	if err != nil {
		t.Fatal(err)
	}
	var s authSummary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	return s
}

func TestAuthSummary(t *testing.T) {
	f := newFixture(t)
	f.h.AuthLogDir = f.logs
	now := f.h.Now()
	// Current file: rsyslog RFC 3339 format (Ubuntu 24.04+, OpenSSH 9.8+ logs from sshd-session).
	cur := strings.Join([]string{
		"2027-01-15T07:00:00.123456+00:00 web-1 sshd-session[100]: Accepted publickey for alice from 203.0.113.10 port 50000 ssh2: ED25519 SHA256:abc",
		"2027-01-15T07:05:00.000000+00:00 web-1 sshd-session[101]: Accepted publickey for alice from 203.0.113.10 port 50001 ssh2: ED25519 SHA256:abc",
		"2027-01-15T07:10:00+00:00 web-1 sshd-session[102]: Failed password for invalid user admin from 198.51.100.7 port 4444 ssh2",
		"2027-01-15T07:10:01+00:00 web-1 sshd-session[102]: Invalid user admin from 198.51.100.7 port 4444",
		"2027-01-15T07:11:00+00:00 web-1 sshd[103]: message repeated 4 times: [ Failed password for root from 198.51.100.7 port 4445 ssh2]",
		"2027-01-15T07:20:00+00:00 web-1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
		"2027-01-15T07:21:00+00:00 web-1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
		"2027-01-15T07:22:00+00:00 web-1 sudo:      bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/bash",
		"2027-01-15T07:23:00+00:00 web-1 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
		"2027-01-15T07:30:00+00:00 web-1 useradd[200]: new user: name=dave, UID=1003, GID=1003, home=/home/dave, shell=/bin/bash, from=/dev/pts/0",
		"2027-01-15T07:31:00+00:00 web-1 usermod[201]: add 'dave' to group 'sudo'",
		"2027-01-15T07:32:00+00:00 web-1 passwd[202]: pam_unix(passwd:chauthtok): password changed for dave",
		"2027-01-15T07:33:00+00:00 web-1 passwd[203]: pam_unix(passwd:session): session opened for user dave",
		"2027-01-15T07:40:00+00:00 web-1 CRON[300]: pam_unix(cron:session): session opened for user root",
		"garbage line without a timestamp",
		"2027-01-15T09:00:00+00:00 web-1 sshd[999]: Accepted password for future from 203.0.113.99 port 1 ssh2",
	}, "\n") + "\n"
	must(t, os.WriteFile(filepath.Join(f.logs, "auth.log"), []byte(cur), 0o644))
	touch(t, filepath.Join(f.logs, "auth.log"), now)
	// First rotation: classic syslog timestamps (no year).
	rot1 := "Jan 14 10:00:00 web-1 sshd[50]: Accepted password for bob from 192.0.2.20 port 40000 ssh2\n" +
		"Jan 14 10:01:00 web-1 sshd[51]: Failed publickey for bob from 192.0.2.21 port 40001 ssh2\n" +
		"Jan  2 10:00:00 web-1 sshd[52]: Accepted password for old from 192.0.2.30 port 1 ssh2\n" // outside a 2-day window
	must(t, os.WriteFile(filepath.Join(f.logs, "auth.log.1"), []byte(rot1), 0o644))
	touch(t, filepath.Join(f.logs, "auth.log.1"), now.Add(-20*time.Hour))
	// Second rotation, gzipped.
	rot2 := "Jan 13 23:00:00 web-1 sshd[40]: Failed password for root from 198.51.100.8 port 1 ssh2\n" +
		"Jan 13 23:00:01 web-1 groupadd[41]: group added to /etc/group: name=ops, GID=1010\n"
	writeGz(t, filepath.Join(f.logs, "auth.log.2.gz"), rot2)
	touch(t, filepath.Join(f.logs, "auth.log.2.gz"), now.Add(-30*time.Hour))
	// Far older rotation: skipped by modification time, never opened.
	writeGz(t, filepath.Join(f.logs, "auth.log.3.gz"), "Dec  1 00:00:00 web-1 sshd[1]: Accepted password for ancient from 192.0.2.40 port 1 ssh2\n")
	touch(t, filepath.Join(f.logs, "auth.log.3.gz"), now.Add(-40*24*time.Hour))
	// Not an auth log.
	must(t, os.WriteFile(filepath.Join(f.logs, "auth.log.bak"), []byte(rot1), 0o644))

	s := runAuth(t, f, `{"since_seconds":172800,"top":5}`)

	if len(s.Accepted) != 2 {
		t.Fatalf("accepted groups: %+v", s.Accepted)
	}
	if g := s.Accepted[0]; g.User != "alice" || g.Method != "publickey" || g.Source != "203.0.113.10" || g.Count != 2 ||
		g.First != "2027-01-15T07:00:00Z" || g.Last != "2027-01-15T07:05:00Z" {
		t.Errorf("alice group wrong: %+v", g)
	}
	if g := s.Accepted[1]; g.User != "bob" || g.Method != "password" || g.Source != "192.0.2.20" {
		t.Errorf("bob group wrong (classic timestamp): %+v", g)
	}
	// 1 invalid admin + 4 repeated root + 1 bob publickey + 1 root (gz) = 7
	if s.Failed.Total != 7 || s.Failed.InvalidUsers != 1 || s.Failed.UniqueSources != 3 {
		t.Errorf("failed totals wrong: %+v", s.Failed)
	}
	if top := s.Failed.TopSources[0]; top.Key != "198.51.100.7" || top.Count != 5 {
		t.Errorf("top source wrong: %+v", s.Failed.TopSources)
	}
	if top := s.Failed.TopUsers[0]; top.Key != "root" || top.Count != 5 {
		t.Errorf("top user wrong: %+v", s.Failed.TopUsers)
	}
	if len(s.Sudo) != 2 || s.Sudo[0].User != "alice" || s.Sudo[0].Count != 2 ||
		s.Sudo[0].Commands[0].Key != "/usr/bin/systemctl status nginx" || s.Sudo[1].User != "bob" || s.Sudo[1].Failures != 1 || s.Sudo[1].Count != 0 {
		t.Errorf("sudo wrong: %+v", s.Sudo)
	}
	var progs []string
	for _, e := range s.AccountChanges {
		progs = append(progs, e.Program)
	}
	if strings.Join(progs, ",") != "groupadd,useradd,usermod,passwd" || s.AccountTotal != 4 {
		t.Errorf("account changes wrong (want oldest first, pam session lines dropped): %+v", s.AccountChanges)
	}
	skipped := map[string]string{}
	for _, src := range s.Sources {
		skipped[filepath.Base(src.Path)] = src.Skipped
	}
	if skipped["auth.log.3.gz"] != "older than the window" || skipped["auth.log"] != "" || skipped["auth.log.2.gz"] != "" {
		t.Errorf("sources wrong: %+v", s.Sources)
	}
	if _, ok := skipped["auth.log.bak"]; ok {
		t.Errorf("auth.log.bak should not be read")
	}
}

func TestAuthSummaryRespectsPathPolicyAndFallsBackToJournal(t *testing.T) {
	f := newFixture(t)
	f.h.AuthLogDir = f.outside // not under the policy's allow list
	must(t, os.WriteFile(filepath.Join(f.outside, "secure"), []byte("Jan 15 07:00:00 h sshd[1]: Accepted password for leaked from 192.0.2.1 port 1 ssh2\n"), 0o644))
	touch(t, filepath.Join(f.outside, "secure"), f.h.Now())
	f.fakeBin(t, "journalctl", `for a in "$@"; do echo "ARG:$a" >&2; done
echo "2027-01-15T07:00:00+0000 web-1 sshd[7]: Accepted publickey for carol from 203.0.113.5 port 2 ssh2"
echo "2027-01-15T07:00:01+0000 web-1 sshd[7]: Failed password for carol from 198.51.100.9 port 3 ssh2"`)
	s := runAuth(t, f, `{}`)
	if len(s.Sources) != 2 || s.Sources[0].Skipped != "denied by path policy" || !strings.HasPrefix(s.Sources[1].Path, "journal") {
		t.Fatalf("sources wrong: %+v", s.Sources)
	}
	if len(s.Accepted) != 1 || s.Accepted[0].User != "carol" || s.Failed.Total != 1 {
		t.Fatalf("journal not parsed: %+v", s)
	}
}

func TestAuthSummaryJournalArgv(t *testing.T) {
	f := newFixture(t)
	f.h.AuthLogDir = filepath.Join(f.root, "none")
	f.fakeBin(t, "journalctl", `i=0; for a in "$@"; do i=$((i+1)); echo "2027-01-15T07:59:3${i}+0000 h sshd[1]: Accepted ARG$i for $a from 192.0.2.1 port 1 ssh2"; done`)
	s := runAuth(t, f, `{"since_seconds":60}`)
	got := map[string]bool{}
	for _, g := range s.Accepted {
		got[g.User] = true
	}
	for _, want := range []string{"--no-pager", "--output=short-iso", "--since=@1799999940", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"} {
		if !got[want] {
			t.Errorf("journalctl argv missing %q: %v", want, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("unexpected argv count: %v", got)
	}
}

func TestAuthSummaryRejectsBadArgs(t *testing.T) {
	f := newFixture(t)
	for _, a := range []string{`{"path":"/etc/shadow"}`, `{"since_seconds":"1d"}`, `{"file":"/var/log/auth.log"}`} {
		if _, err := f.run(t, protocol.ToolAuthSummary, a); err == nil {
			t.Errorf("%s accepted", a)
		}
	}
}

// A busy host: three weeks of brute force, ~4,500 failed logins per day,
// mostly in gzipped rotations. The summary must stay well inside the 20 s
// helper timeout (the zcat-in-sandbox approach it replaces did not).
func TestAuthSummaryIsFastOnBusyHosts(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	f := newFixture(t)
	f.h.AuthLogDir = f.logs
	f.h.Timeout = 20 * time.Second // production value
	now := f.h.Now()
	const days, perDay = 21, 4500
	for d := 0; d < days; d++ {
		name := "auth.log"
		if d > 0 {
			name = fmt.Sprintf("auth.log.%d.gz", d)
		}
		p := filepath.Join(f.logs, name)
		fh, err := os.Create(p)
		must(t, err)
		var bw *bufio.Writer
		var zw *gzip.Writer
		if d > 0 {
			zw = gzip.NewWriter(fh)
			bw = bufio.NewWriter(zw)
		} else {
			bw = bufio.NewWriter(fh)
		}
		day := now.Add(-time.Duration(d) * 24 * time.Hour)
		for i := 0; i < perDay; i++ {
			ts := day.Add(-time.Duration(i) * 15 * time.Second).UTC().Format("2006-01-02T15:04:05.000000-07:00")
			fmt.Fprintf(bw, "%s web-1 sshd[%d]: Failed password for invalid user u%d from 198.51.100.%d port %d ssh2\n", ts, i, i%300, i%250, 1024+i)
			fmt.Fprintf(bw, "%s web-1 sshd[%d]: Connection closed by invalid user u%d 198.51.100.%d port %d [preauth]\n", ts, i, i%300, i%250, 1024+i)
			fmt.Fprintf(bw, "%s web-1 CRON[%d]: pam_unix(cron:session): session closed for user root\n", ts, i)
		}
		must(t, bw.Flush())
		if zw != nil {
			must(t, zw.Close())
		}
		must(t, fh.Close())
		touch(t, p, day)
	}
	start := time.Now()
	s := runAuth(t, f, fmt.Sprintf(`{"since_seconds":%d}`, protocol.MaxAuthSince))
	took := time.Since(start)
	if s.Truncated || s.Failed.Total != days*perDay {
		t.Fatalf("want %d failures, got %d (truncated=%v)", days*perDay, s.Failed.Total, s.Truncated)
	}
	if took > 10*time.Second {
		t.Fatalf("auth_summary took %v on %d lines", took, 3*days*perDay)
	}
	t.Logf("%d lines in %v", 3*days*perDay, took)
}
