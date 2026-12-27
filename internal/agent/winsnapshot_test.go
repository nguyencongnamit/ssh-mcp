package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// snapSys is richSys with a small C: drive for the changed-files walk.
type snapSys struct {
	*richSys
	drive fstest.MapFS
}

func snapPath(p string) string {
	p = strings.TrimPrefix(strings.TrimPrefix(p, `C:`), `\`)
	if p == "" {
		return "."
	}
	return strings.ReplaceAll(p, `\`, "/")
}

func (s snapSys) ReadDir(p string) ([]fs.DirEntry, error) {
	if strings.HasPrefix(p, `C:\Users\bob`) {
		return nil, os.ErrPermission
	}
	if ents, err := fs.ReadDir(s.drive, snapPath(p)); err == nil {
		return ents, nil
	}
	return s.richSys.ReadDir(p)
}

func (s snapSys) ReadFileMax(p string, m int64) ([]byte, error) {
	if b, err := fs.ReadFile(s.drive, snapPath(p)); err == nil {
		return b, nil
	}
	return s.richSys.ReadFileMax(p, m)
}

func (s snapSys) Processes() ([]WinProc, error) {
	ps, _ := s.richSys.Processes()
	return append(ps, WinProc{PID: 1200, PPID: 900, Exe: "upd.exe", User: `LAB\alice`, Path: `C:\ProgramData\upd\upd.exe`, Cmd: `upd.exe --password=hunter2`}), nil
}

func (s snapSys) Env(n string) string {
	if n == "COMPUTERNAME" {
		return "WEB-1"
	}
	return s.richSys.Env(n)
}

func snapTask(t *testing.T, c *ca.CA, args string, grant *protocol.Grant) *agentproto.Task {
	t.Helper()
	c.Paths = `{"allow":["/"]}`
	ext := map[string]string{ca.WinPathsExtension: `{"allow":["/c/"]}`}
	if grant != nil {
		g, _ := json.Marshal(grant)
		ext[protocol.IncidentExtension] = string(g)
	}
	eph, err := c.IssueLiveExt("test", "", ext)
	if err != nil {
		t.Fatal(err)
	}
	line := "publickey " + eph.Cert.Type() + " " + strings.TrimSpace(strings.TrimPrefix(string(ssh.MarshalAuthorizedKey(eph.Cert)), eph.Cert.Type()))
	return &agentproto.Task{Tool: protocol.ToolIncidentSnapshot, Args: json.RawMessage(args), TimeoutSec: 60, Auth: line}
}

func TestWinSnapshot(t *testing.T) {
	e, good, _, _ := winBed(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	e.Now = func() time.Time { return now }
	e.Sys = snapSys{richSys: &richSys{}, drive: fstest.MapFS{
		`Windows/Temp/drop.exe`:       {Data: []byte("MZ evil"), ModTime: recent},
		`Windows/Temp/old.log`:        {Data: []byte("old"), ModTime: now.Add(-72 * time.Hour)},
		`ProgramData/upd/run.ps1`:     {Data: []byte("password=hunter2\n"), ModTime: recent},
		`inetpub/wwwroot/shell.aspx`:  {Data: []byte("<% eval %>"), ModTime: recent},
		`Users/bob/AppData/x.txt`:     {Data: []byte("x"), ModTime: recent},
		`Windows/System32/Tasks/Evil`: {Data: []byte("<Task/>"), ModTime: recent},
	}}
	e.Cfg.IncidentMode = true
	reason := "INC-42 beacon from web-1"
	grant := &protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Reason: reason, Until: now.Add(time.Hour).Unix(), Call: 7}
	ctx := context.Background()

	var stream bytes.Buffer
	if err := e.RunStream(ctx, snapTask(t, good, `{"reason":"`+reason+`","hours":24}`, grant), &stream); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name, err := evidence.Name("web-1", now, 7, protocol.ToolIncidentSnapshot, "tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	res, err := evidence.Receive(ctx, &evidence.Dir{Path: dir}, name, &stream, protocol.MaxSnapshotBytes, true)
	if err != nil || !res.Complete {
		t.Fatalf("receive: %v %+v", err, res)
	}
	for _, want := range []string{
		"host: WEB-1", "reason: " + reason, "changed-files window: 24 h, event window: 24 h",
		`1 executable or script file(s) changed in the window under C:\Windows\Temp`,
		`1 executable or script file(s) changed in the window under C:\inetpub`,
		`files changed since 2026-12-25T12:00:00Z under the watched folders`,
		`process 1200 (upd.exe, LAB\alice) runs from a user-writable folder: C:\ProgramData\upd\upd.exe`, "established to 203.0.113.9:443 by 900/powershell.exe\n", "Defender: 1 detection event(s)",
		"WMI: 1 command-line or script consumer(s)",
		"autoruns.jsonl: ", "events/Security.jsonl", "changed_files.jsonl",
	} {
		if !strings.Contains(res.Summary, want) {
			t.Errorf("summary misses %q:\n%s", want, res.Summary)
		}
	}

	// The archive: SUMMARY first, the sections, MANIFEST last and right.
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	files := map[string]string{}
	var order []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		files[h.Name] = string(d)
		order = append(order, h.Name)
	}
	if order[0] != "SUMMARY.txt" || order[len(order)-1] != "MANIFEST.sha256" {
		t.Fatalf("order: %v", order)
	}
	for _, line := range strings.Split(strings.TrimSpace(files["MANIFEST.sha256"]), "\n") {
		f := strings.SplitN(line, "  ", 2)
		h := sha256.Sum256([]byte(files[f[1]]))
		if hex.EncodeToString(h[:]) != f[0] {
			t.Errorf("manifest %s", f[1])
		}
	}
	// Stored as read (the summary goes through the server's redaction).
	if !strings.Contains(files["processes.jsonl"], "--password=hunter2") {
		t.Errorf("sections are stored as read: %s", files["processes.jsonl"])
	}
	ch := files["changed_files.jsonl"]
	for _, want := range []string{`"path":"C:\\Windows\\Temp\\drop.exe","size":7,"mtime":"2026-12-26T11:00:00Z"`, `"sha256":"`,
		`"path":"C:\\inetpub\\wwwroot\\shell.aspx"`, `{"path":"C:\\ProgramData\\upd\\run.ps1","size":17,"mtime":"2026-12-26T11:00:00Z"}`, `{"kind":"unreadable","path":"C:\\Users\\bob"`, "# 4 files changed since 2026-12-25T12:00:00Z, 3 hashed"} {
		if !strings.Contains(ch, want) {
			t.Errorf("changed_files misses %q:\n%s", want, ch)
		}
	}
	if strings.Contains(ch, "old.log") {
		t.Errorf("a file outside the window is listed:\n%s", ch)
	}
	if !strings.Contains(files["processes.jsonl"], "# 4 processes, showing 4 by pid") || !strings.Contains(files["autoruns.jsonl"], `"kind":"wmi"`) ||
		!strings.Contains(files["scheduled_tasks.jsonl"], `"path":"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"`) {
		t.Errorf("sections:\n%s\n%s", files["processes.jsonl"], files["scheduled_tasks.jsonl"])
	}
	if !strings.Contains(files["events/Microsoft-Windows-Windows_Defender_Operational.jsonl"], `"id":1116`) {
		t.Errorf("defender events: %v", order)
	}
	q := e.Sys.(snapSys).evQueries
	if q[len(q)-1].Max != snapMaxEvents || !strings.Contains(q[len(q)-1].XPath, "@SystemTime>='2026-12-25T12:00:00Z'") {
		t.Errorf("event query: %+v", q[len(q)-1])
	}

	// Refusals: no local incident mode, no grant, wrong reason, expired,
	// memory_capture, and text tools never stream.
	for name, c := range map[string]struct {
		local bool
		args  string
		grant *protocol.Grant
		want  string
	}{
		"local policy": {false, `{"reason":"` + reason + `"}`, grant, "not allowed on this host"},
		"no grant":     {true, `{"reason":"` + reason + `"}`, nil, "no incident grant"},
		"reason":       {true, `{"reason":"INC-43 other"}`, grant, "reason does not match"},
		"expired":      {true, `{"reason":"` + reason + `"}`, &protocol.Grant{Tool: grant.Tool, Reason: reason, Until: now.Unix(), Call: 7}, "expired"},
		"other tool":   {true, `{"reason":"` + reason + `"}`, &protocol.Grant{Tool: protocol.ToolMemoryCapture, Reason: reason, Until: grant.Until, Call: 7}, "is for"},
		"bad args":     {true, `{"reason":"` + reason + `","shell":"x"}`, grant, "unknown field"},
	} {
		e.Cfg.IncidentMode = c.local
		err := e.RunStream(ctx, snapTask(t, good, c.args, c.grant), io.Discard)
		if err == nil || !isRefusalAny(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.Cfg.IncidentMode = true
	mt := snapTask(t, good, `{"reason":"`+reason+`"}`, grant)
	mt.Tool = protocol.ToolMemoryCapture
	if err := e.RunStream(ctx, mt, io.Discard); err == nil || !strings.Contains(err.Error(), "Linux-only") {
		t.Errorf("memory_capture: %v", err)
	}
	if _, err := e.RunText(ctx, snapTask(t, good, `{"reason":"`+reason+`"}`, grant)); err == nil || !strings.Contains(err.Error(), "evidence tool") {
		t.Errorf("text: %v", err)
	}
}
