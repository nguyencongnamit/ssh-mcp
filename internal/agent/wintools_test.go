package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/nguyencongnamit/ssh-mcp/internal/redact"
)

func utf16le(s string, bom bool) []byte {
	var b []byte
	if bom {
		b = append(b, 0xff, 0xfe)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func TestTextEncoding(t *testing.T) {
	log := "[12/25 08:19:33] Service stopped; closing log.\r\n[12/25 08:20:00] Agent user cache is enabled\r\n"
	for name, c := range map[string]struct {
		head, sample []byte
		want         string
	}{
		"UTF-16LE with mark":    {utf16le(log, true)[:2], utf16le(log, true), "utf-16le"},
		"UTF-16LE without mark": {utf16le(log, false)[:2], utf16le(log, false), "utf-16le"},
		"UTF-16BE with mark":    {[]byte{0xfe, 0xff}, nil, "utf-16be"},
		"UTF-8":                 {[]byte(log)[:2], []byte(log), ""},
		"binary":                {[]byte{0x4d, 0x5a}, []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00"), ""},
		"short":                 {[]byte("ab"), []byte("a\x00b\x00"), ""},
	} {
		if got := textEncoding(c.head, c.sample); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	b := utf16le("héllo wörld", true)
	if got := decodeUTF16(b, 0, "utf-16le"); got != "héllo wörld" {
		t.Errorf("decode: %q", got)
	}
	// From an odd offset: the split unit is dropped, the rest stays aligned.
	if got := decodeUTF16(b[3:], 3, "utf-16le"); got != "éllo wörld" {
		t.Errorf("odd offset: %q", got)
	}
}

func TestWinExecutorUTF16(t *testing.T) {
	e, good, _, drive := winBed(t)
	ctx := context.Background()
	all := `{"allow":["/c/"]}`
	var lines []string
	for i := 1; i <= 5; i++ {
		lines = append(lines, "[12/25] line "+string(rune('0'+i)))
	}
	_ = os.WriteFile(filepath.Join(drive, "windows/temp/isolation.log"), utf16le(strings.Join(lines, "\r\n")+"\r\n", true), 0o644)
	p := `C:\\windows\\temp\\isolation.log`
	out, err := e.RunText(ctx, winTask(t, good, "read_file", `{"path":"`+p+`","length":60}`, all))
	if err != nil || !strings.HasPrefix(out, "[12/25] line 1\r\n[12/25]") || strings.ContainsRune(out, 0) || strings.ContainsRune(out, '\ufffd') ||
		!strings.Contains(out, "decoded from UTF-16LE") {
		t.Fatalf("read: %v %q", err, out)
	}
	out, err = e.RunText(ctx, winTask(t, good, "tail_file", `{"path":"`+p+`","lines":2}`, all))
	if err != nil || !strings.HasPrefix(out, "[12/25] line 4\r\n[12/25] line 5\n[ssh-mcp: decoded") {
		t.Fatalf("tail: %v %q", err, out)
	}
}

// richSys is a host with data for every tool.
type richSys struct {
	fakeWinSys
	regDenied map[string]bool
	evQueries []WinEventQuery
}

func (richSys) Processes() ([]WinProc, error) {
	t0 := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	return []WinProc{
		{PID: 700, PPID: 600, Exe: "explorer.exe", Start: t0, CPU: 3 * time.Second, User: `LAB\alice`},
		{PID: 900, PPID: 700, Exe: "powershell.exe", Start: t0.Add(time.Hour), CPU: 9 * time.Second, User: `LAB\alice`,
			Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Cmd: "powershell -enc AAAA", MemBytes: 50 << 20},
		// PID 700 is older than 650's parent claim? No: 650 names 900 as parent but started first: PID reuse.
		{PID: 650, PPID: 900, Exe: "svchost.exe", Start: t0.Add(-time.Hour), Err: "user,cmd"},
	}, nil
}

func (richSys) Sockets() ([]WinSocket, error) {
	return []WinSocket{
		{Proto: "tcp", State: "established", Local: "10.0.2.15:50000", Remote: "203.0.113.9:443", PID: 900},
		{Proto: "tcp", State: "listen", Local: "0.0.0.0:3389", PID: 650},
		{Proto: "udp", State: "bound", Local: "0.0.0.0:5353", PID: 650},
		{Proto: "tcp", State: "time_wait", Local: "10.0.2.15:50001", Remote: "203.0.113.9:443"},
	}, nil
}

func (richSys) Services() ([]WinService, error) {
	return []WinService{
		{Name: "Spooler", State: "Running", Start: "Auto", Path: `C:\Windows\System32\spoolsv.exe`, Account: "LocalSystem"},
		{Name: "updater", State: "Stopped", Start: "Auto", Path: `C:\ProgramData\upd\upd.exe`, Account: "LocalSystem"},
		{Name: "WinDefend", Err: "config: Access is denied."},
	}, nil
}

func (s *richSys) RegValues(key string) ([]WinRegValue, error) {
	if s.regDenied[key] {
		return nil, errors.New("Access is denied.")
	}
	switch key {
	case `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`:
		return []WinRegValue{{Name: "Updater", Type: "sz", Value: `C:\ProgramData\upd\upd.exe /q`}}, nil
	case `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`:
		return []WinRegValue{{Name: "Shell", Type: "sz", Value: "explorer.exe"}, {Name: "DefaultUserName", Type: "sz", Value: "alice"}}, nil
	case `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe`:
		return []WinRegValue{{Name: "Debugger", Type: "sz", Value: `C:\Windows\System32\cmd.exe`}}, nil
	case `HKLM\SOFTWARE\Microsoft\Windows Defender\Features`:
		return []WinRegValue{{Name: "TamperProtection", Type: "dword", Value: "5"}}, nil
	}
	return nil, errors.New("The system cannot find the file specified.")
}

func (s *richSys) RegSubkeys(key string) ([]string, error) {
	switch key {
	case `HKU`:
		return []string{".DEFAULT", "S-1-5-21-1-1001", "S-1-5-21-1-1001_Classes"}, nil
	case `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`:
		return []string{"sethc.exe"}, nil
	}
	return nil, errors.New("The system cannot find the file specified.")
}

type dirEnt struct {
	name string
	dir  bool
}

func (d dirEnt) Name() string               { return d.name }
func (d dirEnt) IsDir() bool                { return d.dir }
func (d dirEnt) Type() fs.FileMode          { return 0 }
func (d dirEnt) Info() (fs.FileInfo, error) { return nil, errors.New("no info") }

func (richSys) ReadDir(p string) ([]fs.DirEntry, error) {
	switch p {
	case `C:\Users`:
		return []fs.DirEntry{dirEnt{"alice", true}, dirEnt{"Public", true}}, nil
	case `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`:
		return []fs.DirEntry{dirEnt{"desktop.ini", false}, dirEnt{"evil.lnk", false}}, nil
	case `C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`:
		return nil, errors.New("Access is denied.")
	}
	return nil, os.ErrNotExist
}

func (richSys) Env(n string) string {
	return map[string]string{"ProgramData": `C:\ProgramData`, "SystemDrive": `C:`}[n]
}

const ev4624 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{x}'/><EventID>4624</EventID><Level>0</Level><TimeCreated SystemTime='2026-12-25T08:19:33.1234567Z'/><EventRecordID>8812</EventRecordID><Security/></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>203.0.113.9</Data><Data Name='PrivilegeList'>SeDebugPrivilege&#xA;&#x9;&#x9;&#x9;SeBackupPrivilege</Data></EventData></Event>`
const ev1116 = `<Event><System><Provider Name='Microsoft-Windows-Windows Defender'/><EventID>1116</EventID><Level>3</Level><TimeCreated SystemTime='2026-12-25T09:00:00Z'/><EventRecordID>5</EventRecordID><Security UserID='S-1-5-18'/></System><EventData><Data Name='Threat Name'>Trojan:Win32/Test</Data><Data Name='Path'>file:_C:\Users\alice\x.exe</Data></EventData></Event>`
const evUserData = `<Event><System><Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID><Level>4</Level><TimeCreated SystemTime='2026-12-25T10:00:00Z'/><EventRecordID>9</EventRecordID></System><UserData><LogFileCleared><SubjectUserName>alice</SubjectUserName></LogFileCleared></UserData></Event>`

func (richSys) LogInfo(string) WinLogInfo { return WinLogInfo{Records: 3, Size: 20 << 20} }

func (s *richSys) Events(q WinEventQuery) ([]WinEventRaw, error) {
	s.evQueries = append(s.evQueries, q)
	if q.Channel == defenderChannel {
		return []WinEventRaw{{XML: ev1116, Msg: "Microsoft Defender Antivirus has detected malware.\r\n More"}}, nil
	}
	if q.Channel == "Nope" {
		return nil, errors.New("query Nope: The specified channel could not be found.")
	}
	return []WinEventRaw{{XML: ev4624, Msg: "An account was successfully logged on."}, {XML: evUserData}, {XML: "<broken"}}, nil
}

func (richSys) Users() ([]WinUser, error) {
	return []WinUser{{Name: "alice", SID: "S-1-5-21-1-1001", Enabled: true, Admin: true, LastLogon: time.Date(2026, 12, 25, 8, 19, 0, 0, time.UTC), PasswordAge: time.Hour}}, nil
}
func (richSys) Groups(sids []string) []WinGroup {
	return []WinGroup{{Name: "Administrators", SID: sids[0], Members: []string{`LAB\alice (S-1-5-21-1-1001)`}}, {SID: sids[1], Err: "Access is denied."}}
}
func (richSys) Sessions() ([]WinSession, error) {
	return []WinSession{{ID: 0, Station: "Services", State: "disconnected"}, {ID: 2, Station: "RDP-Tcp#0", State: "active", User: `LAB\alice`, Client: "LAPTOP-9"}}, nil
}

func TestWinTools(t *testing.T) {
	e, good, _, _ := winBed(t)
	sys := &richSys{regDenied: map[string]bool{`HKU\S-1-5-21-1-1001\Software\Microsoft\Windows\CurrentVersion\Run`: true}}
	e.Sys = sys
	ctx := context.Background()
	run := func(tool, args string) string {
		t.Helper()
		out, err := e.RunText(ctx, winTask(t, good, tool, args, `{"allow":["/c/"]}`))
		if err != nil {
			t.Fatalf("%s %s: %v", tool, args, err)
		}
		return out
	}
	has := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in:\n%s", w, out)
			}
		}
	}

	out := run("ps", `{"Sort":"cpu","Limit":"2"}`)
	has(out, "# 3 processes, showing 2 by cpu", `"name":"powershell.exe","user":"LAB\\alice"`, `"parent":"explorer.exe"`, `"cmd":"powershell -enc AAAA"`, `"mem_mb":50`)
	if strings.Contains(out, "svchost") {
		t.Errorf("limit: %s", out)
	}
	out = run("ps", `{"Sort":"pid"}`)
	if strings.Contains(out, `"pid":650,"ppid":900,"parent"`) {
		t.Errorf("a reused parent PID must not be named: %s", out)
	}
	has(out, `"unreadable":"user,cmd"`)

	out = run("listening_ports", `{}`)
	has(out, `"state":"listen","local":"0.0.0.0:3389"`, `"remote":"203.0.113.9:443","pid":900,"process":"powershell.exe"`, "# 3 sockets (scope all)")
	if strings.Contains(out, "time_wait") {
		t.Errorf("scope all lists listen and established only: %s", out)
	}
	has(run("listening_ports", `{"Scope":"established"}`), "# 1 sockets")

	has(run("services", `{"State":"auto-stopped"}`), `"name":"updater"`)
	out = run("services", `{}`)
	has(out, `"name":"WinDefend","unreadable":"config: Access is denied."`, `"name":"Spooler"`)

	out = run("event_log", `{"Channel":"Security","Ids":"4624,4625","Since":"2026-12-25T00:00:00Z"}`)
	has(out, "# channel=Security order=newest records=3 size_mb=20",
		`{"time":"2026-12-25T08:19:33Z","id":4624,"record":8812,"provider":"Microsoft-Windows-Security-Auditing","level":"Information","msg":"An account was successfully logged on.","data":{"TargetUserName":"alice","LogonType":"10","IpAddress":"203.0.113.9","PrivilegeList":"SeDebugPrivilege SeBackupPrivilege"}}`,
		`"id":1102`, `"data":{"SubjectUserName":"alice"}`, "# unreadable event", "# shown=2 scanned=3")
	q := sys.evQueries[len(sys.evQueries)-1]
	if q.XPath != "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime>='2026-12-25T00:00:00Z']]]" || q.Max != 100 || q.Oldest {
		t.Errorf("query: %+v", q)
	}
	out = run("event_log", `{"Channel":"Security","Contains":"203.0.113.9","MaxEvents":"5"}`)
	has(out, "# shown=1 scanned=3")
	if q := sys.evQueries[len(sys.evQueries)-1]; q.Max != 100 {
		t.Errorf("contains fetches more: %+v", q)
	}
	if _, err := e.RunText(ctx, winTask(t, good, "event_log", `{"Channel":"Nope"}`, `{"allow":["/c/"]}`)); err == nil || !strings.Contains(err.Error(), "could not be found") {
		t.Errorf("missing channel: %v", err)
	}

	out = run("autoruns", `{}`)
	has(out, `"kind":"registry","where":"machine","key":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","name":"Updater"`,
		`"kind":"unreadable","where":"user S-1-5-21-1-1001"`, `"name":"Shell","type":"sz","value":"explorer.exe"`,
		`"where":"ifeo"`, `"name":"Debugger"`, `"kind":"startup_folder","path":"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\evil.lnk"`,
		`"kind":"unreadable","where":"startup_folder","path":"C:\\Users\\alice\\AppData`, `{"kind":"wmi","class":"CommandLineEventConsumer","Name":"Updater","CommandLineTemplate":"powershell -w hidden -c \"iex(gc C:\\ProgramData\\x.ps1)\"","CreatorSID":"{1, 5, 0, 0}"}`,
		`"Query":"SELECT * FROM __InstanceModificationEvent WITHIN 60"`, `"kind":"unreadable","where":"wmi","key":"ROOT\\subscription","error":"__FilterToConsumerBinding: Access denied"`,
		`"kind":"service","name":"updater"`)
	for _, no := range []string{"DefaultUserName", "desktop.ini", "_Classes", `"name":"Spooler"`, "Public"} {
		if strings.Contains(out, no) {
			t.Errorf("autoruns must not list %q:\n%s", no, out)
		}
	}

	out = run("local_accounts", `{}`)
	has(out, `"kind":"user","name":"alice","sid":"S-1-5-21-1-1001","enabled":true,"admin":true,"last_logon":"2026-12-25T08:19:00Z"`,
		`"kind":"group","name":"Administrators"`, `"kind":"unreadable","what":"group S-1-5-32-555"`,
		`"kind":"session","id":2,"station":"RDP-Tcp#0","state":"active","user":"LAB\\alice","client":"LAPTOP-9"`)
	if strings.Contains(out, `"station":"Services"`) {
		t.Errorf("sessions without a user are left out: %s", out)
	}

	out = run("defender_status", `{"MaxDetections":"10"}`)
	has(out, `"name":"TamperProtection","type":"dword","value":"5"`,
		`{"kind":"detection","time":"2026-12-25T09:00:00Z","id":1116`, `"msg":"Microsoft Defender Antivirus has detected malware."`, `"Threat Name":"Trojan:Win32/Test"`)
	if q := sys.evQueries[len(sys.evQueries)-1]; q.Max != 10 || !strings.Contains(q.XPath, "EventID=5001") {
		t.Errorf("defender query: %+v", q)
	}

	out = run("scheduled_tasks", `{}`)
	has(out, "# tasks whose security does not let",
		`{"path":"\\Updater","state":"Ready","created_by":"LAB\\alice","registered":"2026-12-25T08:20:00","user":"S-1-5-18","run_level":"Highest","hidden":true,"actions":["C:\\ProgramData\\upd\\upd.exe -q","com {0f87369f-a4e5-4cfc-bd3e-73e6154572dd} x"],"triggers":["Logon user=LAB\\alice","Time@2026-12-25T09:00:00 (disabled)"],"last_run":"2026-12-25T08:30:00Z","last_result":267011}`,
		`"kind":"unreadable","what":"folder \\Hidden"`, `"path":"\\Broken","state":"Ready","unreadable":"definition: `)
	if strings.Contains(out, `\\Microsoft\\`) {
		t.Errorf("Microsoft tasks are left out by default: %s", out)
	}
	has(run("scheduled_tasks", `{"IncludeMicrosoft":"true"}`), `"path":"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"`)

	has(run("iis_overview", `{}`), `{"kind":"iis","config_modified":"2026-12-20T00:00:00Z"}`, `"kind":"site","name":"Default Web Site"`)

	// Parameters are checked again on the host.
	for name, c := range map[string][2]string{
		"unknown parameter":     {"services", `{"State":"all","Shell":"cmd"}`},
		"pattern":               {"event_log", `{"Channel":"Security' or 1=1"}`},
		"ids pattern":           {"event_log", `{"Ids":"4624) or (1=1"}`},
		"not strings":           {"ps", `{"Limit":20}`},
		"linux shape on ps":     {"ps", `{"limit":"5"}`},
		"scope":                 {"listening_ports", `{"Scope":"everything"}`},
		"defender max":          {"defender_status", `{"MaxDetections":"1000"}`},
		"tool not on the agent": {"incident_snapshot", `{}`},
		"tasks flag":            {"scheduled_tasks", `{"IncludeMicrosoft":"yes"}`},
		"iis takes no params":   {"iis_overview", `{"Site":"x"}`},
	} {
		if _, err := e.RunText(ctx, winTask(t, good, c[0], c[1], `{"allow":["/c/"]}`)); err == nil || !isRefusalAny(err) {
			t.Errorf("%s: want refusal, got %v", name, err)
		}
	}
}

func TestWinPage(t *testing.T) {
	var o winOut
	for i := 0; i < 3000; i++ {
		o.line("0123456789")
	}
	p := o.page(0)
	if !strings.HasSuffix(p, "[ssh-mcp: more output; call again with cursor=20000 (total 33000 chars)]\n") {
		t.Fatalf("page 1 end: %q", p[len(p)-100:])
	}
	if p := o.page(20000); strings.Contains(p, "more output") || len(p) != 13000 {
		t.Fatalf("page 2: %d", len(p))
	}
	if p := o.page(40000); !strings.Contains(p, "past the end") {
		t.Fatalf("past end: %q", p)
	}
}

// Field names must not look like secrets to the server's redactor, or a
// harmless count or date is masked.
func TestWinFieldNamesSurviveRedaction(t *testing.T) {
	tasks, _ := richSys{}.Tasks()
	for name, out := range map[string]string{
		"accounts": formatAccounts(richSys{}, 0),
		"tasks":    formatTasks(tasks, nil, "", true, nil, 0),
		"iis":      formatIIS(richSys{}, richSys{}.Env, nil, nil, 0),
	} {
		got, n := redact.Default().Redact(out)
		if n != 0 {
			t.Errorf("%d redactions in %s output:\n%s", n, name, got)
		}
	}
}
