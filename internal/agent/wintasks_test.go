package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// taskXML is shaped like what IRegisteredTask::get_Xml returns: the
// declaration names UTF-16, the text is already decoded.
const taskXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-12-25T08:20:00</Date><Author>LAB\alice</Author><URI>\Updater</URI></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>LAB\alice</UserId></LogonTrigger>
    <TimeTrigger><StartBoundary>2026-12-25T09:00:00</StartBoundary><Enabled>false</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>C:\ProgramData\upd\upd.exe</Command><Arguments>-q</Arguments></Exec>
    <ComHandler><ClassId>{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}</ClassId><Data>x</Data></ComHandler>
  </Actions>
</Task>`

const wmiConsumer = `
instance of CommandLineEventConsumer
{
	CommandLineTemplate = "powershell -w hidden -c \"iex(gc C:\\ProgramData\\x.ps1)\"";
	CreatorSID = {1, 5, 0, 0};
	Name = "Updater";
};
`

func (richSys) WMISubscriptions() ([]WinWMIObject, error) {
	return []WinWMIObject{{Text: wmiConsumer}, {Text: "\ninstance of __EventFilter\n{\n\tName = \"f\";\n\tQuery = \"SELECT * FROM __InstanceModificationEvent WITHIN 60\";\n};\n"}, {Err: "Access denied"}},
		errors.New("__FilterToConsumerBinding: Access denied")
}

func (richSys) Tasks() ([]WinTask, error) {
	t0 := time.Date(2026, 12, 25, 8, 30, 0, 0, time.UTC)
	return []WinTask{
		{Path: `\Updater`, State: "Ready", LastRun: t0, LastResult: 0x41303, HasResult: true, XML: taskXML},
		{Path: `\Microsoft\Windows\Defrag\ScheduledDefrag`, State: "Ready", XML: `<Task><Actions/></Task>`},
		{Path: `\Hidden`, Folder: true, Err: "tasks: Access is denied."},
		{Path: `\Broken`, State: "Ready", XML: `<Task><unclosed>`},
	}, nil
}

const appHost = "\xef\xbb\xbf" + `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="api" managedRuntimeVersion="v4.0" managedPipelineMode="Integrated">
        <processModel identityType="SpecificUser" userName="LAB\svc-api" password="hunter2" />
      </add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/" applicationPool="DefaultAppPool">
          <virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" />
        </application>
        <application path="/api" applicationPool="api" />
        <application path="/legacy" />
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:shop.example" />
        </bindings>
      </site>
      <siteDefaults><logFile directory="%SystemDrive%\inetpub\logs\LogFiles" /></siteDefaults>
    </sites>
  </system.applicationHost>
</configuration>`

var iisFS = fstest.MapFS{
	`C:\Windows\System32\inetsrv\config\applicationHost.config`: {Data: []byte(appHost), ModTime: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)},
	`C:\inetpub\wwwroot\web.config`:                             {Data: []byte(`<configuration><system.web><machineKey validationKey="0123ABCD" decryptionKey="AutoGenerate,IsolateApps" /></system.web></configuration>`)},
}

func (richSys) ReadFileMax(p string, _ int64) ([]byte, error) { return fs.ReadFile(iisFS, p) }
func (richSys) StatFile(p string) (fs.FileInfo, error)        { return fs.Stat(iisFS, p) }

type iisSys struct {
	richSys
	denied bool
}

func (s iisSys) ReadFileMax(p string, m int64) ([]byte, error) {
	if s.denied {
		return nil, os.ErrPermission
	}
	return s.richSys.ReadFileMax(p, m)
}

func TestIISOverview(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)
	ps := []WinProc{
		{PID: 1200, PPID: 500, Exe: "w3wp.exe", Start: t0, Cmd: `c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool"`},
		{PID: 1300, PPID: 1200, Exe: "cmd.exe", Start: t0.Add(time.Minute)},
		{PID: 1400, PPID: 1200, Exe: "old.exe", Start: t0.Add(-time.Minute)}, // PID reuse: not a child
	}
	svcs := []WinService{{Name: "W3SVC", State: "Running", Start: "Auto"}, {Name: "Spooler", State: "Running"}}
	out := formatIIS(richSys{}, richSys{}.Env, ps, svcs, 0)
	has := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in:\n%s", w, out)
			}
		}
	}
	has(out, `{"kind":"iis","config_modified":"2026-12-20T00:00:00Z","w3svc":"Running/Auto"}`,
		`{"kind":"site","name":"Default Web Site","id":"1","state":"auto","bindings":["http *:80:","https *:443:shop.example"],"apps":[{"path":"/","pool":"DefaultAppPool","physical":"%SystemDrive%\\inetpub\\wwwroot","machine_key":"explicit"},{"path":"/api","pool":"api"},{"path":"/legacy","pool":"DefaultAppPool"}],"log_dir":"C:\\inetpub\\logs\\LogFiles\\W3SVC1"}`,
		`{"kind":"pool","name":"api","runtime":"v4.0","pipeline":"Integrated","identity":"SpecificUser","user":"LAB\\svc-api"}`,
		`{"kind":"worker","pid":1200,"pool":"DefaultAppPool","start":"2026-12-25T07:00:00Z","cmd":"c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"DefaultAppPool\"","children":["cmd.exe(1300)"]}`)
	if strings.Contains(out, "hunter2") {
		t.Errorf("a pool password must never be printed: %s", out)
	}
	if strings.Contains(out, "old.exe") {
		t.Errorf("a process older than w3wp is not its child: %s", out)
	}
}

func TestIISStates(t *testing.T) {
	env := richSys{}.Env
	if out := formatIIS(fakeWinSys{}, env, nil, nil, 0); out != "# IIS is not installed (no applicationHost.config)\n" {
		t.Errorf("not installed: %q", out)
	}
	out := formatIIS(iisSys{denied: true}, env, nil, nil, 0)
	if !strings.Contains(out, `"kind":"unreadable","what":"applicationHost.config`) || strings.Contains(out, `"kind":"site"`) {
		t.Errorf("denied: %s", out)
	}
}

func TestExplicitMachineKey(t *testing.T) {
	for cfg, want := range map[string]bool{
		`<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate" />`: false,
		`<machineKey decryptionKey="ABCD" />`:                                                  true,
		"<MACHINEKEY\n validationKey = \"AB\"/>":                                               true,
		`<appSettings><add key="validationKey" value="x"/></appSettings>`:                      false,
		``: false,
	} {
		if got := explicitMachineKey(cfg); got != want {
			t.Errorf("%q: got %v", cfg, got)
		}
	}
}

func TestTasksUnreadable(t *testing.T) {
	out := formatTasks(nil, errors.New("Access is denied."), "", false, nil, 0)
	if !strings.Contains(out, `"kind":"unreadable","what":"Task Scheduler","error":"Access is denied."`) {
		t.Errorf("%s", out)
	}
}

type taskFiles struct{ m fstest.MapFS }

func tfPath(p string) string {
	p = strings.TrimPrefix(strings.TrimPrefix(p, `C:\T`), `\`)
	if p == "" {
		return "."
	}
	return strings.ReplaceAll(p, `\`, "/")
}

func (t taskFiles) ReadDir(p string) ([]fs.DirEntry, error) { return fs.ReadDir(t.m, tfPath(p)) }

func (t taskFiles) ReadFileMax(p string, _ int64) ([]byte, error) {
	if strings.HasSuffix(p, "Protected") {
		return nil, os.ErrPermission
	}
	return fs.ReadFile(t.m, tfPath(p))
}

func utf16File(s string) []byte {
	b := []byte{0xff, 0xfe}
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

func TestTasksFromFiles(t *testing.T) {
	src := taskFiles{fstest.MapFS{
		"Updater":                     {Data: utf16File(taskXML)},
		"Microsoft/Windows/Off":       {Data: []byte(`<Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>x.exe</Command></Exec></Actions></Task>`)},
		"Microsoft/Windows/Protected": {Data: []byte(`<Task/>`)},
	}}
	ts := tasksFromFiles(src, `C:\T`)
	out := formatTasks(ts, nil, "# note", true, nil, 0)
	for _, w := range []string{"# note\n",
		`{"path":"\\Microsoft\\Windows\\Off","state":"Disabled","hidden":false,"actions":["x.exe"],"triggers":[]}`,
		`{"path":"\\Microsoft\\Windows\\Protected","unreadable":"definition: permission denied"}`,
		`{"path":"\\Updater","state":"Enabled","created_by":"LAB\\alice","registered":"2026-12-25T08:20:00","user":"S-1-5-18","run_level":"Highest","hidden":true,`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

type taskEvents struct {
	evs []WinEventRaw
	err error
}

func (t taskEvents) LogInfo(string) WinLogInfo { return WinLogInfo{Records: 7} }
func (t taskEvents) Events(q WinEventQuery) ([]WinEventRaw, error) {
	if q.Channel != taskChannel || q.XPath != "*[System[(EventID=100 or EventID=106 or EventID=129 or EventID=140 or EventID=141 or EventID=201)]]" {
		return nil, errors.New("unexpected query " + q.Channel + " " + q.XPath)
	}
	return t.evs, t.err
}

func taskEv(id int, tm string, data ...string) WinEventRaw {
	x := fmt.Sprintf("<Event><System><Provider Name='Microsoft-Windows-TaskScheduler'/><EventID>%d</EventID><TimeCreated SystemTime='%s'/></System><EventData>", id, tm)
	for i := 0; i+1 < len(data); i += 2 {
		x += fmt.Sprintf("<Data Name='%s'>%s</Data>", data[i], data[i+1])
	}
	return WinEventRaw{XML: x + "</EventData></Event>"}
}

func TestTaskHistory(t *testing.T) {
	ev := taskEvents{evs: []WinEventRaw{ // newest first
		taskEv(141, "2026-12-25T10:00:00Z", "TaskName", `\Cleanup`, "UserName", `LAB\alice`),
		taskEv(201, "2026-12-25T09:01:00Z", "TaskName", `\Updater`, "ResultCode", "2147942402"),
		taskEv(100, "2026-12-25T09:00:00Z", "TaskName", `\Updater`, "UserContext", `NT AUTHORITY\SYSTEM`),
		taskEv(201, "2026-12-24T09:01:00Z", "TaskName", `\Updater`, "ResultCode", "0"),
		taskEv(100, "2026-12-24T09:00:00Z", "TaskName", `\Updater`),
		taskEv(106, "2026-12-24T08:00:00Z", "TaskName", `\Updater`, "UserContext", `LAB\alice`),
		taskEv(106, "2026-12-24T07:00:00Z", "TaskName", `\Microsoft\Windows\X`, "UserContext", "S-1-5-18"),
	}}
	h := readTaskHistory(ev)
	files := []WinTask{{Path: `\Updater`, State: "Enabled", XML: taskXML}, {Path: `\Quiet`, State: "Enabled"}}
	out := formatTasks(files, nil, "# from files", false, h, 0)
	for _, want := range []string{
		"# from files\n# run history from Microsoft-Windows-TaskScheduler/Operational: 7 events back to 2026-12-24T07:00:00Z",
		`"last_run":"2026-12-25T09:00:00Z","last_result":2147942402`,
		`{"path":"\\Quiet","state":"Enabled"}`,
		`{"kind":"task_deleted","path":"\\Cleanup","time":"2026-12-25T10:00:00Z","by":"LAB\\alice"}`,
		`{"kind":"task_registered","path":"\\Updater","time":"2026-12-24T08:00:00Z","by":"LAB\\alice"}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, `\\Microsoft\\Windows\\X`) {
		t.Errorf("Microsoft task changes follow IncludeMicrosoft: %s", out)
	}
	if !strings.Contains(formatTasks(files, nil, "# n", true, h, 0), `"path":"\\Microsoft\\Windows\\X"`) {
		t.Error("IncludeMicrosoft lists Microsoft task changes")
	}
	// The Task Scheduler's own answer wins over the event channel.
	com := []WinTask{{Path: `\Updater`, State: "Ready", LastRun: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), HasResult: true}}
	if out := formatTasks(com, nil, "", false, h, 0); !strings.Contains(out, `"last_run":"2026-12-26T00:00:00Z","last_result":0`) {
		t.Errorf("COM values: %s", out)
	}
	if h := readTaskHistory(taskEvents{}); !strings.Contains(h.note, "task history is off on this host, or was cleared); the channel holds 7 records") {
		t.Errorf("empty: %q", h.note)
	}
	if h := readTaskHistory(taskEvents{err: errors.New("Access is denied.")}); !strings.Contains(h.note, "is unreadable (Access is denied.)") {
		t.Errorf("error: %q", h.note)
	}
}
