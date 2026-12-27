package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

// incident_snapshot on the Windows agent: every Windows tool run once, in
// full (no paging), plus the event channels an investigation reads first
// and the files changed in the window under a fixed folder list. The
// archive (tar.gz: SUMMARY.txt first, MANIFEST.sha256 last) is the one the
// Linux root helper writes, framed the same way, and goes to the evidence
// bucket through presigned uploads (agent.runEvidence); only SUMMARY.txt
// comes back to the caller, through the server's redaction. Like the Linux
// archive, the sections are stored as read: masking them would hide
// evidence (the redactor is tuned for false positives).

// snapshotChannels are read for the window, newest first.
var snapshotChannels = []string{"Security", "System", "Application",
	"Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational",
	"Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
	"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "Microsoft-Windows-WMI-Activity/Operational"}

// changedFolders are walked for files changed in the window (relative to
// the system drive). Metadata only, plus a SHA-256 for the first files the
// path policy lets the agent read.
var changedFolders = []string{`Windows\Temp`, `ProgramData`, `Users`, `inetpub`, `Windows\System32\Tasks`, `Windows\Tasks`,
	`PerfLogs`, `Windows\System32\drivers`, `Windows\System32\wbem`}

const (
	snapMaxEvents   = 5000
	snapMaxFiles    = 3000
	snapMaxHashes   = 300
	snapMaxHashSize = 20 << 20
	snapMaxVisited  = 200000
	snapMaxDepth    = 8
)

var snapExe = regexp.MustCompile(`(?i)\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|hta|scr|aspx|ashx|asmx|jsp|php)$`)

type snapMember struct {
	name string
	data []byte
}

// RunStream implements Executor: incident_snapshot only.
func (e *WinExecutor) RunStream(ctx context.Context, t *agentproto.Task, w io.Writer) error {
	switch {
	case t.Tool == protocol.ToolMemoryCapture:
		return refused("memory_capture is Linux-only; capture Windows memory with your EDR or a forensic image of the instance")
	case t.Tool != protocol.ToolIncidentSnapshot:
		return refused("%s is not an evidence tool on the Windows agent", t.Tool)
	case !e.Cfg.IncidentMode:
		return refused("incident mode is not allowed on this host (local agent policy)")
	}
	norm, err := protocol.Normalize(t.Tool, t.Args)
	if err != nil {
		return refused("%v", err)
	}
	a := norm.(*protocol.SnapshotArgs)
	cert, paths, err := e.verify(t)
	if err != nil {
		return err
	}
	js, ok := cert.Permissions.Extensions[protocol.IncidentExtension]
	if !ok {
		return refused("%s needs incident mode: the certificate carries no incident grant", t.Tool)
	}
	now := e.clock()
	if _, err := protocol.CheckGrant(js, t.Tool, a.Reason, now); err != nil {
		return refused("%v", err)
	}
	if t.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(t.TimeoutSec)*time.Second)
		defer cancel()
	}
	members, flags := e.collectSnapshot(ctx, a, paths, now)
	sum := snapSummary(members, flags, a, e.Sys.Env("COMPUTERNAME"), now, e.clock())
	fw := &protocol.FrameWriter{W: w}
	h := sha256.New()
	cw := &byteCount{}
	werr := writeSnapTar(io.MultiWriter(fw, h, cw), sum, members, now)
	tr := protocol.Trailer{SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: cw.n}
	if werr != nil {
		tr.Error = werr.Error()
	}
	return fw.Close(tr)
}

func (e *WinExecutor) clock() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

type byteCount struct{ n int64 }

func (c *byteCount) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// collectSnapshot runs the sections and returns them with the findings
// for SUMMARY.txt.
func (e *WinExecutor) collectSnapshot(ctx context.Context, a *protocol.SnapshotArgs, paths *pathpolicy.Policy, now time.Time) ([]snapMember, []string) {
	var members []snapMember
	var flags []string
	add := func(name, out string) {
		members = append(members, snapMember{name, []byte(out)})
		if u := strings.Count(out, `"kind":"unreadable"`); u > 0 {
			flags = append(flags, fmt.Sprintf("%s: %d unreadable item(s) the agent's account may not read (the SSM document runs as SYSTEM)", name, u))
		}
	}
	section := func(name string, f func() (string, error)) {
		if ctx.Err() != nil {
			add(name, "error: "+ctx.Err().Error()+"\n")
			flags = append(flags, name+": not collected ("+ctx.Err().Error()+")")
			return
		}
		out, err := f()
		if err != nil {
			out += "error: " + err.Error() + "\n"
			flags = append(flags, name+" failed: "+err.Error())
		}
		add(name, out)
	}

	section("host.txt", e.Sys.Overview)
	ps, perr := e.Sys.Processes()
	section("processes.jsonl", func() (string, error) {
		return formatPS(ps, map[string]string{"Sort": "pid", "snapshot": "1"}, -1), perr
	})
	for _, p := range ps {
		if p.Path != "" && oddDir.MatchString(p.Path) && !defenderPlatform.MatchString(p.Path) && len(flags) < 200 {
			flags = append(flags, fmt.Sprintf("process %d (%s, %s) runs from a user-writable folder: %s", p.PID, p.Exe, orDefaultStr(p.User, "?"), p.Path))
		}
	}
	socks, serr := e.Sys.Sockets()
	section("net_connections.jsonl", func() (string, error) { return formatSockets(socks, ps, "all", -1), serr })
	names := map[uint32]string{}
	for _, p := range ps {
		names[p.PID] = p.Exe
	}
	// Established connections, one line per process and remote address.
	type peer struct {
		pid    uint32
		remote string
	}
	conns := map[peer]int{}
	var peers []peer
	for _, s := range socks {
		if s.State != "established" || isLoopback(s.Remote) {
			continue
		}
		k := peer{s.PID, s.Remote}
		if conns[k] == 0 {
			peers = append(peers, k)
		}
		conns[k]++
	}
	for i, k := range peers {
		if i == 40 {
			flags = append(flags, fmt.Sprintf("... %d more process/remote pairs in net_connections.jsonl", len(peers)-40))
			break
		}
		f := fmt.Sprintf("established to %s by %d/%s", k.remote, k.pid, orDefaultStr(names[k.pid], "?"))
		if n := conns[k]; n > 1 {
			f += fmt.Sprintf(" (%d connections)", n)
		}
		flags = append(flags, f)
	}
	svcs, verr := e.Sys.Services()
	section("services.jsonl", func() (string, error) { return formatServices(svcs, "all", -1), verr })
	section("autoruns.jsonl", func() (string, error) { return formatAutoruns(e.Sys, e.Sys, svcs, verr, -1), nil })
	section("scheduled_tasks.jsonl", func() (string, error) { return e.tasks(true, -1), nil })
	section("local_accounts.jsonl", func() (string, error) { return formatAccounts(e.Sys, -1), nil })
	section("defender.jsonl", func() (string, error) { return formatDefender(e.Sys, e.Sys, 500, -1), nil })
	section("iis.jsonl", func() (string, error) { return formatIIS(e.Sys, e.Sys.Env, ps, svcs, -1), nil })

	since := now.Add(-time.Duration(max(a.Hours, 24)) * time.Hour).Format("2006-01-02T15:04:05Z")
	for _, ch := range snapshotChannels {
		file := "events/" + strings.NewReplacer("/", "_", " ", "_").Replace(ch) + ".jsonl"
		section(file, func() (string, error) {
			return formatEvents(e.Sys, map[string]string{"Channel": ch, "Since": since, "Order": "newest", "snapshot": "1"}, -1)
		})
	}

	changed, cflags := e.changedFiles(ctx, now.Add(-time.Duration(a.Hours)*time.Hour), paths)
	section("changed_files.jsonl", func() (string, error) { return changed, nil })

	// What a reader should open first, from the sections themselves.
	all := map[string]string{}
	for _, m := range members {
		all[m.name] = string(m.data)
	}
	count := func(name, sub string) int { return strings.Count(all[name], sub) }
	if n := count("defender.jsonl", `"kind":"detection"`); n > 0 {
		flags = append(flags, fmt.Sprintf("Defender: %d detection event(s) (defender.jsonl)", n))
	}
	if n := count("defender.jsonl", `"kind":"exclusion_registry"`); n > 0 {
		flags = append(flags, fmt.Sprintf("Defender: %d exclusion(s) set (defender.jsonl)", n))
	}
	if n := count("autoruns.jsonl", `"kind":"wmi","class":"CommandLineEventConsumer"`) + count("autoruns.jsonl", `"kind":"wmi","class":"ActiveScriptEventConsumer"`); n > 0 {
		flags = append(flags, fmt.Sprintf("WMI: %d command-line or script consumer(s) (autoruns.jsonl)", n))
	}
	if n := count("scheduled_tasks.jsonl", `"kind":"task_deleted"`); n > 0 {
		flags = append(flags, fmt.Sprintf("tasks: %d task(s) deleted (scheduled_tasks.jsonl)", n))
	}
	if n := count("events/Security.jsonl", `"id":1102,`); n > 0 {
		flags = append(flags, fmt.Sprintf("the Security log was cleared %d time(s) in the window (events/Security.jsonl, event 1102)", n))
	}
	if n := count("events/System.jsonl", `"id":104,`); n > 0 {
		flags = append(flags, fmt.Sprintf("an event log was cleared %d time(s) in the window (events/System.jsonl, event 104)", n))
	}
	if n := count("events/System.jsonl", `"id":7045,`); n > 0 {
		flags = append(flags, fmt.Sprintf("%d service(s) installed in the window (events/System.jsonl, event 7045)", n))
	}
	return members, append(cflags, flags...)
}

// defenderPlatform is where Defender updates its own binaries: under
// ProgramData, but writable only by SYSTEM and TrustedInstaller.
var defenderPlatform = regexp.MustCompile(`(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\`)

func isLoopback(addr string) bool {
	return strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "[::1]") || strings.HasPrefix(addr, "::1")
}

// changedFiles lists files under changedFolders whose last write or
// creation is after cut. One directory at a time; links, junctions and
// other reparse points are never followed.
func (e *WinExecutor) changedFiles(ctx context.Context, cut time.Time, paths *pathpolicy.Policy) (string, []string) {
	var o winOut
	drive := orDefaultStr(e.Sys.Env("SystemDrive"), "C:")
	found, hashed, visited, unreadable := 0, 0, 0, 0
	exes := map[string]int{}
	type dir struct {
		path  string
		depth int
	}
	for _, rel := range changedFolders {
		root := drive + `\` + rel
		queue := []dir{{root, 0}}
		for len(queue) > 0 && visited < snapMaxVisited && found < snapMaxFiles && ctx.Err() == nil {
			d := queue[0]
			queue = queue[1:]
			ents, err := e.Sys.ReadDir(d.path)
			if err != nil {
				if !isNotFound(err) {
					unreadable++
					if unreadable <= 200 {
						o.row(WinRow{{"kind", "unreadable"}, {"path", d.path}, {"error", err.Error()}})
					}
				}
				continue
			}
			for _, de := range ents {
				visited++
				if de.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
					continue
				}
				p := d.path + `\` + de.Name()
				if de.IsDir() {
					if d.depth < snapMaxDepth {
						queue = append(queue, dir{p, d.depth + 1})
					}
					continue
				}
				fi, err := de.Info()
				if err != nil || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
					continue
				}
				mt, ct := fi.ModTime(), fileCreated(fi)
				if mt.Before(cut) && (ct.IsZero() || ct.Before(cut)) {
					continue
				}
				found++
				var sum any
				if hashed < snapMaxHashes && fi.Size() <= snapMaxHashSize && e.readable(p, paths) {
					if b, err := e.Sys.ReadFileMax(p, snapMaxHashSize+1); err == nil && int64(len(b)) <= snapMaxHashSize {
						h := sha256.Sum256(b)
						sum, hashed = hex.EncodeToString(h[:]), hashed+1
					}
				}
				if snapExe.MatchString(de.Name()) {
					exes[root]++
				}
				o.row(WinRow{{"path", p}, {"size", fi.Size()}, {"mtime", utc(mt)}, {"ctime", utc(ct)}, {"sha256", sum}})
				if found >= snapMaxFiles {
					break
				}
			}
		}
	}
	o.line(fmt.Sprintf("# %d files changed since %s, %d hashed, %d entries visited, %d folders unreadable (caps: %d files, %d hashes of at most %d MiB, %d entries, depth %d; a file is hashed only where the path policy lets the agent read it)",
		found, utc(cut), hashed, visited, unreadable, snapMaxFiles, snapMaxHashes, snapMaxHashSize>>20, snapMaxVisited, snapMaxDepth))
	var flags []string
	if found > 0 {
		flags = append(flags, fmt.Sprintf("%d files changed since %s under the watched folders (changed_files.jsonl)", found, utc(cut)))
	}
	for _, rel := range changedFolders {
		if n := exes[drive+`\`+rel]; n > 0 {
			flags = append(flags, fmt.Sprintf("%d executable or script file(s) changed in the window under %s", n, drive+`\`+rel))
		}
	}
	return o.page(-1), flags
}

// readable reports whether the path policy (the host floor and the
// certificate's) lets the agent read p.
func (e *WinExecutor) readable(p string, paths *pathpolicy.Policy) bool {
	_, pol, err := winssm.CleanPath(p)
	if err != nil || !e.Floor.Allowed(pol, false) {
		return false
	}
	return paths == nil || paths.Allowed(pol, false)
}

func snapSummary(members []snapMember, flags []string, a *protocol.SnapshotArgs, host string, started, finished time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "ssh-mcp incident snapshot (windows agent)\nhost: %s\ncollected: %s to %s\nreason: %s\nchanged-files window: %d h, event window: %d h\n\n",
		orDefaultStr(host, "?"), started.Format(time.RFC3339), finished.Format(time.RFC3339), a.Reason, a.Hours, max(a.Hours, 24))
	if len(flags) == 0 {
		b.WriteString("look first: nothing stood out automatically. Read the files below.\n")
	} else {
		fmt.Fprintf(&b, "look first (%d):\n", len(flags))
		for i, f := range flags {
			if i == 200 {
				fmt.Fprintf(&b, "  ... %d more in the files below\n", len(flags)-200)
				break
			}
			b.WriteString("  - " + printable(f) + "\n")
		}
	}
	b.WriteString("\nfiles:\n")
	for _, m := range members {
		fmt.Fprintf(&b, "  %-70s %d bytes\n", m.name, len(m.data))
	}
	return b.Bytes()
}

// writeSnapTar writes SUMMARY.txt first, the members, then MANIFEST.sha256
// over every earlier entry (the layout evidence.Receive reads).
func writeSnapTar(w io.Writer, sum []byte, members []snapMember, now time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	var manifest bytes.Buffer
	put := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	for _, m := range append([]snapMember{{"SUMMARY.txt", sum}}, members...) {
		if err := put(m.name, m.data); err != nil {
			return err
		}
		h := sha256.Sum256(m.data)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(h[:]), m.name)
	}
	if err := put("MANIFEST.sha256", manifest.Bytes()); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
