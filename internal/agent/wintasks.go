package agent

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scheduled tasks and IIS on the Windows agent. The Win32 side only
// fetches (the Task Scheduler's COM interface, files); parsing and output
// are here, as for the other tools, and follow the SSM documents
// tasks.ps1 and iis.ps1.

// WinTask is one task as the Task Scheduler reports it, or a folder the
// agent could not list (Folder with Err).
type WinTask struct {
	Path       string
	State      string
	LastRun    time.Time
	NextRun    time.Time
	LastResult uint32
	HasResult  bool
	XML        string
	Folder     bool
	Err        string
}

// WinTasks lists scheduled tasks (Win32: ITaskService).
type WinTasks interface {
	Tasks() ([]WinTask, error)
}

// WinFiles reads fixed system files the tools need (IIS configuration).
type WinFiles interface {
	ReadFileMax(path string, max int64) ([]byte, error)
	StatFile(path string) (fs.FileInfo, error)
}

// taskDef is what a task's XML says about it.
type taskDef struct {
	Author, Date, User, RunLevel string
	Hidden                       bool
	Actions, Triggers            []string
}

// parseXML decodes a document whose declaration may name UTF-16: the
// text has already been decoded, so any declared charset is read as is.
func parseXML(s string) (evNode, error) {
	var n evNode
	d := xml.NewDecoder(strings.NewReader(s))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	err := d.Decode(&n)
	return n, err
}

var runLevels = map[string]string{"LeastPrivilege": "Limited", "HighestAvailable": "Highest"}

func parseTask(x string) (taskDef, error) {
	n, err := parseXML(x)
	if err != nil {
		return taskDef{}, err
	}
	var d taskDef
	if ri := n.child("RegistrationInfo"); ri != nil {
		d.Author = ri.child("Author").text()
		d.Date = ri.child("Date").text()
	}
	if ps := n.child("Principals"); ps != nil && len(ps.Nodes) > 0 {
		p := &ps.Nodes[0]
		d.User = p.child("UserId").text()
		if d.User == "" {
			d.User = p.child("GroupId").text()
		}
		rl := p.child("RunLevel").text()
		d.RunLevel = orDefaultStr(runLevels[rl], rl)
		if d.RunLevel == "" {
			d.RunLevel = "Limited"
		}
	}
	if s := n.child("Settings"); s != nil {
		d.Hidden = strings.EqualFold(s.child("Hidden").text(), "true")
	}
	d.Actions = []string{}
	if as := n.child("Actions"); as != nil {
		for i := range as.Nodes {
			a := &as.Nodes[i]
			switch a.XMLName.Local {
			case "Exec":
				d.Actions = append(d.Actions, strings.TrimSpace(a.child("Command").text()+" "+a.child("Arguments").text()))
			case "ComHandler":
				d.Actions = append(d.Actions, strings.TrimSpace("com "+a.child("ClassId").text()+" "+a.child("Data").text()))
			default:
				d.Actions = append(d.Actions, a.XMLName.Local)
			}
		}
	}
	d.Triggers = []string{}
	if ts := n.child("Triggers"); ts != nil {
		for i := range ts.Nodes {
			t := &ts.Nodes[i]
			s := strings.TrimSuffix(t.XMLName.Local, "Trigger")
			if sb := t.child("StartBoundary").text(); sb != "" {
				s += "@" + sb
			}
			if u := t.child("UserId").text(); u != "" {
				s += " user=" + u
			}
			if strings.EqualFold(t.child("Enabled").text(), "false") {
				s += " (disabled)"
			}
			d.Triggers = append(d.Triggers, s)
		}
	}
	return d, nil
}

func formatTasks(tasks []WinTask, err error, note string, includeMS bool, h *taskHistory, offset int) string {
	var o winOut
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"what", "Task Scheduler"}, {"error", err.Error()}})
		return o.page(offset)
	}
	if note != "" {
		o.line(note)
		if h != nil {
			o.line(h.note)
		}
	} else {
		o.line("# tasks whose security does not let the agent's account read them are not listed; the SSM document (SYSTEM) lists every task")
	}
	sort.SliceStable(tasks, func(i, j int) bool { return strings.ToLower(tasks[i].Path) < strings.ToLower(tasks[j].Path) })
	for _, t := range tasks {
		if !includeMS && strings.HasPrefix(strings.ToLower(t.Path), `\microsoft\`) {
			continue
		}
		if t.Folder {
			o.row(WinRow{{"kind", "unreadable"}, {"what", "folder " + t.Path}, {"error", t.Err}})
			continue
		}
		row := WinRow{{"path", t.Path}, {"state", t.State}}
		if t.XML != "" {
			d, perr := parseTask(t.XML)
			if perr != nil {
				row = append(row, WinKV{"unreadable", "definition: " + perr.Error()})
			} else {
				row = append(row, WinRow{{"created_by", d.Author}, {"registered", d.Date}, {"user", d.User}, {"run_level", d.RunLevel},
					{"hidden", d.Hidden}, {"actions", d.Actions}, {"triggers", d.Triggers}}...)
			}
		}
		var res any
		if t.HasResult {
			res = t.LastResult
		}
		lastRun := utc(t.LastRun)
		if h != nil && t.LastRun.IsZero() && !t.HasResult {
			if r, ok := h.runs[strings.ToLower(t.Path)]; ok {
				lastRun, res = r.last, r.result
			}
		}
		row = append(row, WinRow{{"last_run", lastRun}, {"last_result", res}, {"next_run", utc(t.NextRun)}, {"unreadable", t.Err}}...)
		o.row(row)
	}
	if h != nil {
		for _, r := range h.changes {
			if includeMS || !strings.HasPrefix(strings.ToLower(r.task), `\microsoft\`) {
				o.row(WinRow{{"kind", "task_" + r.what}, {"path", r.task}, {"time", r.time}, {"by", r.by}})
			}
		}
	}
	return o.page(offset)
}

// taskChannel holds task history when the host keeps it ("Enable All
// Tasks History" in Task Scheduler; off by default on most editions).
const taskChannel = "Microsoft-Windows-TaskScheduler/Operational"

// maxTaskEvents bounds the history read.
const maxTaskEvents = 5000

type taskRun struct{ last, result any }

type taskChange struct{ task, what, time, by string }

// taskHistory is what the Task Scheduler's event channel says about runs
// (100 started, 129 process created, 201 action completed with its result
// code) and about tasks registered (106), updated (140) and deleted (141):
// a deleted task leaves no file, only this.
type taskHistory struct {
	runs    map[string]taskRun
	changes []taskChange
	note    string
}

func readTaskHistory(ev WinEvents) *taskHistory {
	h := &taskHistory{runs: map[string]taskRun{}}
	info := ev.LogInfo(taskChannel)
	evs, err := ev.Events(WinEventQuery{Channel: taskChannel, XPath: eventXPath("100,106,129,140,141,201", "", ""), Max: maxTaskEvents})
	switch {
	case err != nil:
		h.note = "# run history: " + taskChannel + " is unreadable (" + err.Error() + ")"
		return h
	case len(evs) == 0:
		h.note = "# run history: " + taskChannel + " has no task events (task history is off on this host, or was cleared)"
		if info.Err == "" {
			h.note += fmt.Sprintf("; the channel holds %d records", info.Records)
		}
		return h
	}
	oldest := ""
	for _, e := range evs { // newest first
		row, err := eventRow(e)
		if err != nil {
			continue
		}
		var id int
		var tm string
		data := map[string]string{}
		for _, kv := range row {
			switch kv.K {
			case "id":
				id, _ = kv.V.(int)
			case "time":
				tm, _ = kv.V.(string)
			case "data":
				if d, ok := kv.V.(WinRow); ok {
					for _, x := range d {
						data[x.K], _ = x.V.(string)
					}
				}
			}
		}
		name := data["TaskName"]
		if name == "" {
			continue
		}
		oldest = tm
		key := strings.ToLower(name)
		r := h.runs[key]
		switch id {
		case 100, 129:
			if r.last == nil {
				r.last = tm
			}
		case 201:
			if r.result == nil {
				// A number, as the Task Scheduler reports it.
				if n, err := strconv.ParseUint(data["ResultCode"], 0, 32); err == nil {
					r.result = uint32(n)
				} else {
					r.result = data["ResultCode"]
				}
			}
		case 106:
			h.changes = append(h.changes, taskChange{name, "registered", tm, data["UserContext"]})
		case 140:
			h.changes = append(h.changes, taskChange{name, "updated", tm, data["UserName"]})
		case 141:
			h.changes = append(h.changes, taskChange{name, "deleted", tm, data["UserName"]})
		}
		if r.last != nil || r.result != nil {
			h.runs[key] = r
		}
	}
	h.note = fmt.Sprintf("# run history from %s: %d events back to %s (last_run and last_result are the newest seen there; task_registered, task_updated and task_deleted rows follow the tasks)", taskChannel, len(evs), oldest)
	if len(evs) >= maxTaskEvents {
		h.note += fmt.Sprintf("; capped at %d events", maxTaskEvents)
	}
	return h
}

// --- IIS ----------------------------------------------------------------

var (
	machineKeyTag  = regexp.MustCompile(`(?is)<machineKey\b[^>]*>`)
	machineKeyAttr = regexp.MustCompile(`(?i)\b(validationKey|decryptionKey)\s*=\s*"([^"]*)"`)
	envRef         = regexp.MustCompile(`%([A-Za-z0-9_()]+)%`)
	w3wpPool       = regexp.MustCompile(`(?i)-ap\s+"([^"]+)"`)
)

// explicitMachineKey reports whether a web.config sets a fixed machine
// key (a stolen one lets an attacker forge ViewState).
func explicitMachineKey(cfg string) bool {
	for _, tag := range machineKeyTag.FindAllString(cfg, -1) {
		for _, m := range machineKeyAttr.FindAllStringSubmatch(tag, -1) {
			if !strings.HasPrefix(strings.ToLower(m[2]), "autogenerate") {
				return true
			}
		}
	}
	return false
}

func expandWinEnv(s string, env func(string) string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string {
		if v := env(m[1 : len(m)-1]); v != "" {
			return v
		}
		return m
	})
}

func (n *evNode) children(name string) []*evNode {
	var out []*evNode
	if n == nil {
		return nil
	}
	for i := range n.Nodes {
		if n.Nodes[i].XMLName.Local == name {
			out = append(out, &n.Nodes[i])
		}
	}
	return out
}

func (n *evNode) path(names ...string) *evNode {
	for _, nm := range names {
		if n == nil {
			return nil
		}
		n = n.child(nm)
	}
	return n
}

func formatIIS(f WinFiles, env func(string) string, ps []WinProc, svcs []WinService, offset int) string {
	var o winOut
	windir := orDefaultStr(env("windir"), `C:\Windows`)
	cfgPath := windir + `\System32\inetsrv\config\applicationHost.config`
	fi, err := f.StatFile(cfgPath)
	if errors.Is(err, fs.ErrNotExist) {
		o.line("# IIS is not installed (no applicationHost.config)")
		return o.page(offset)
	}
	head := WinRow{{"kind", "iis"}}
	if err == nil {
		head = append(head, WinKV{"config_modified", utc(fi.ModTime())})
	}
	for _, s := range svcs {
		if strings.EqualFold(s.Name, "W3SVC") || strings.EqualFold(s.Name, "WAS") {
			head = append(head, WinKV{strings.ToLower(s.Name), s.State + "/" + s.Start})
		}
	}
	o.row(head)
	raw, err := f.ReadFileMax(cfgPath, 16<<20)
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"what", "applicationHost.config (sites, bindings, app pools)"}, {"error", err.Error()},
			{"hint", "the installer grants the agent read on the IIS configuration when IIS is installed (not with -NoIISConfig): run it again if IIS came later; the SSM document (SYSTEM) can read it"}})
	} else {
		iisConfig(&o, f, env, string(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))))
	}
	byPID := map[uint32]WinProc{}
	for _, p := range ps {
		byPID[p.PID] = p
	}
	for _, p := range ps {
		if !strings.EqualFold(p.Exe, "w3wp.exe") {
			continue
		}
		kids := []string{}
		for _, c := range ps {
			if c.PPID == p.PID && (p.Start.IsZero() || !c.Start.Before(p.Start)) {
				kids = append(kids, c.Exe+"("+strconv.FormatUint(uint64(c.PID), 10)+")")
			}
		}
		var pool any
		if m := w3wpPool.FindStringSubmatch(p.Cmd); m != nil {
			pool = m[1]
		}
		o.row(WinRow{{"kind", "worker"}, {"pid", p.PID}, {"pool", pool}, {"start", utc(p.Start)}, {"cmd", p.Cmd},
			{"children", kids}, {"unreadable", p.Err}})
	}
	return o.page(offset)
}

func iisConfig(o *winOut, f WinFiles, env func(string) string, cfg string) {
	n, err := parseXML(cfg)
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"what", "applicationHost.config"}, {"error", "parse: " + err.Error()}})
		return
	}
	ah := n.child("system.applicationHost")
	defLog := `%SystemDrive%\inetpub\logs\LogFiles`
	if d := ah.path("sites", "siteDefaults", "logFile").attr("directory"); d != "" {
		defLog = d
	}
	defPool := orDefaultStr(ah.path("sites", "applicationDefaults").attr("applicationPool"), "DefaultAppPool")
	for _, site := range ah.path("sites").children("site") {
		sitePool := orDefaultStr(site.child("applicationDefaults").attr("applicationPool"), defPool)
		binds := []string{}
		for _, b := range site.path("bindings").children("binding") {
			binds = append(binds, b.attr("protocol")+" "+b.attr("bindingInformation"))
		}
		apps := []WinRow{}
		for _, a := range site.children("application") {
			var phys, mk any
			for _, vd := range a.children("virtualDirectory") {
				if vd.attr("path") == "/" {
					p := vd.attr("physicalPath")
					phys = p
					if b, err := f.ReadFileMax(expandWinEnv(p, env)+`\web.config`, 4<<20); err == nil {
						mk = "auto-or-absent"
						if explicitMachineKey(string(b)) {
							mk = "explicit"
						}
					} else if !errors.Is(err, fs.ErrNotExist) {
						mk = "unreadable: " + err.Error()
					}
				}
			}
			apps = append(apps, WinRow{{"path", a.attr("path")}, {"pool", orDefaultStr(a.attr("applicationPool"), sitePool)}, {"physical", phys}, {"machine_key", mk}})
		}
		logDir := defLog
		if d := site.child("logFile").attr("directory"); d != "" {
			logDir = d
		}
		state := "auto"
		if site.attr("serverAutoStart") == "false" {
			state = "manual"
		}
		o.row(WinRow{{"kind", "site"}, {"name", site.attr("name")}, {"id", site.attr("id")}, {"state", state},
			{"bindings", binds}, {"apps", apps}, {"log_dir", expandWinEnv(logDir, env) + `\W3SVC` + site.attr("id")}})
	}
	for _, p := range ah.path("applicationPools").children("add") {
		identity, user := "ApplicationPoolIdentity", ""
		if pm := p.child("processModel"); pm != nil {
			identity = orDefaultStr(pm.attr("identityType"), identity)
			user = pm.attr("userName") // the password is never read out
		}
		o.row(WinRow{{"kind", "pool"}, {"name", p.attr("name")}, {"runtime", p.attr("managedRuntimeVersion")},
			{"pipeline", p.attr("managedPipelineMode")}, {"identity", identity}, {"user", user}})
	}
}

// taskFileSource is where tasksFromFiles reads (WinSys on the host).
type taskFileSource interface {
	ReadDir(path string) ([]fs.DirEntry, error)
	ReadFileMax(path string, max int64) ([]byte, error)
}

// tasksFromFiles reads the task definitions under System32\Tasks when the
// Task Scheduler will not answer the agent (it refuses write-restricted
// callers, which the agent's service account is). The installer grants
// the agent's service SID read on that folder; files Windows protects
// (owned by TrustedInstaller) stay unreadable and are reported. The files
// hold no run history: State says only Enabled or Disabled.
func tasksFromFiles(src taskFileSource, root string) []WinTask {
	var out []WinTask
	var walk func(dir, rel string, depth int)
	walk = func(dir, rel string, depth int) {
		ents, err := src.ReadDir(dir)
		if err != nil {
			out = append(out, WinTask{Path: rel + `\`, Folder: true, Err: err.Error()})
			return
		}
		for _, de := range ents {
			p, r := dir+`\`+de.Name(), rel+`\`+de.Name()
			if de.Type()&fs.ModeSymlink != 0 || de.Type()&fs.ModeIrregular != 0 {
				continue
			}
			if de.IsDir() {
				if depth < 16 && len(out) < maxTaskRows {
					walk(p, r, depth+1)
				}
				continue
			}
			if len(out) >= maxTaskRows {
				return
			}
			b, err := src.ReadFileMax(p, 1<<20)
			if err != nil {
				out = append(out, WinTask{Path: r, Err: "definition: " + err.Error()})
				continue
			}
			x := string(b)
			if enc := textEncoding(b[:min(2, len(b))], b); enc != "" {
				x = decodeUTF16(b, 0, enc)
			}
			x = strings.TrimPrefix(x, "\ufeff")
			state := "Enabled"
			if n, err := parseXML(x); err == nil && strings.EqualFold(n.child("Settings").child("Enabled").text(), "false") {
				state = "Disabled"
			}
			out = append(out, WinTask{Path: r, State: state, XML: x})
		}
	}
	walk(root, "", 0)
	return out
}

const maxTaskRows = 20000
