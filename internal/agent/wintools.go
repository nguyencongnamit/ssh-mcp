package agent

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

// This file holds the Windows agent tools that read host state beyond
// files: processes, sockets, services, event logs, persistence locations,
// accounts and Defender. The Win32 side (winsys_windows.go) only fetches
// raw data; filtering and output are here, so they are tested on every
// platform. Output follows the SSM documents: JSON lines, '#' comment
// lines, pages of winPageChars with the same cursor marker.

// winPageChars is the page size, as in the SSM documents (common.ps1).
const winPageChars = 20000

// WinRow is one output line: ordered keys, nil values left out.
type WinRow []WinKV

// WinKV is one key of a WinRow.
type WinKV struct {
	K string
	V any
}

// MarshalJSON keeps the key order.
func (r WinRow) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	n := 0
	for _, kv := range r {
		if kv.V == nil {
			continue
		}
		if s, ok := kv.V.(string); ok {
			if s == "" {
				continue
			}
			kv.V = printable(flatSpace(s))
		}
		if n > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(kv.K)
		v, err := json.Marshal(kv.V)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
		n++
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// flatSpace turns runs of tabs, carriage returns and newlines (event
// data such as PrivilegeList is one privilege per line) into one space.
func flatSpace(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == '\t' || r == '\r' || r == '\n' }), " ")
}

// winOut collects output lines.
type winOut struct{ b strings.Builder }

func (o *winOut) line(s string) { o.b.WriteString(printable(s)); o.b.WriteByte('\n') }

func (o *winOut) row(r WinRow) {
	j, err := json.Marshal(r)
	if err != nil {
		o.line("# unencodable row: " + err.Error())
		return
	}
	o.b.Write(j)
	o.b.WriteByte('\n')
}

// page returns the page at offset (characters), with the SSM marker.
// An offset of -1 returns everything (incident_snapshot).
func (o *winOut) page(offset int) string {
	if offset < 0 {
		return o.b.String()
	}
	all := []rune(o.b.String())
	if offset >= len(all) {
		if offset > 0 {
			return fmt.Sprintf("[ssh-mcp: cursor %d is past the end (%d chars)]\n", offset, len(all))
		}
		return ""
	}
	end := min(offset+winPageChars, len(all))
	out := string(all[offset:end])
	if end < len(all) {
		out += fmt.Sprintf("\n[ssh-mcp: more output; call again with cursor=%d (total %d chars)]\n", end, len(all))
	}
	return out
}

// winParams decodes the server's parameters for a tool: the SSM document
// parameters, each checked again against the document's own pattern.
// Missing ones take the document default.
func winParams(tool string, raw []byte) (map[string]string, int, error) {
	d, ok := winssm.ByTool(tool)
	if !ok {
		return nil, 0, refused("%s has no Windows parameters", tool)
	}
	m := map[string]string{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, 0, refused("invalid arguments: %v", err)
		}
	}
	for k, v := range m {
		p, ok := d.Param(k)
		if !ok {
			return nil, 0, refused("invalid arguments: unknown parameter %q", k)
		}
		if !regexp.MustCompile(p.Pattern).MatchString(v) {
			return nil, 0, refused("invalid arguments: %s does not match %s", k, p.Pattern)
		}
	}
	for _, p := range d.AllParams() {
		if _, ok := m[p.Name]; !ok {
			m[p.Name] = p.Default
		}
	}
	off, _ := strconv.Atoi(m["Offset"])
	return m, off, nil
}

func atoiIn(s string, def, lo, hi int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return def
	}
	return n
}

func utc(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// --- text files ---------------------------------------------------------

// textEncoding names the encoding of a file from its first bytes (head)
// and a sample: "utf-16le" or "utf-16be" with a byte order mark or when
// every other byte is NUL, "" for bytes passed as they are.
func textEncoding(head, sample []byte) string {
	switch {
	case len(head) >= 2 && head[0] == 0xff && head[1] == 0xfe:
		return "utf-16le"
	case len(head) >= 2 && head[0] == 0xfe && head[1] == 0xff:
		return "utf-16be"
	}
	n := min(len(sample), 1024) &^ 1
	if n < 16 {
		return ""
	}
	var even, odd int
	for i := 0; i < n; i += 2 {
		if sample[i] == 0 {
			even++
		}
		if sample[i+1] == 0 {
			odd++
		}
	}
	switch half := n / 2; {
	case odd*10 >= half*9 && even*10 < half:
		return "utf-16le"
	case even*10 >= half*9 && odd*10 < half:
		return "utf-16be"
	}
	return ""
}

// decodeUTF16 decodes b, which starts at byte offset off of the file.
// A unit split by off or by the end is dropped; a byte order mark at the
// start of the file is dropped.
func decodeUTF16(b []byte, off int64, enc string) string {
	if off%2 == 1 && len(b) > 0 {
		b = b[1:]
	}
	b = b[:len(b)&^1]
	u := make([]uint16, len(b)/2)
	for i := range u {
		if enc == "utf-16be" {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
	}
	if off <= 1 && len(u) > 0 && u[0] == 0xfeff {
		u = u[1:]
	}
	return string(utf16.Decode(u))
}

// decodedNote is the marker after decoded text.
func decodedNote(enc string) string {
	return "[ssh-mcp: decoded from " + strings.ToUpper(enc) + "; offset and length count bytes in the file]\n"
}

// tailLines returns the last n lines of s.
func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n") + "\n"
}

// --- processes ----------------------------------------------------------

// WinProc is one process. Fields after Exe are best effort: the agent's
// account cannot open every process (protected ones, other users' tokens);
// Err says what could not be read.
type WinProc struct {
	PID, PPID uint32
	Threads   uint32
	Exe       string
	Path      string
	Cmd       string
	User      string
	Session   uint32
	Start     time.Time
	CPU       time.Duration
	MemBytes  uint64
	Err       string
}

func formatPS(ps []WinProc, p map[string]string, offset int) string {
	limit := atoiIn(p["Limit"], 100, 1, 500)
	if p["snapshot"] == "1" { // incident_snapshot: every process
		limit = len(ps)
	}
	byPID := map[uint32]WinProc{}
	for _, x := range ps {
		byPID[x.PID] = x
	}
	switch p["Sort"] {
	case "memory":
		sort.SliceStable(ps, func(i, j int) bool { return ps[i].MemBytes > ps[j].MemBytes })
	case "start":
		sort.SliceStable(ps, func(i, j int) bool { return ps[i].Start.After(ps[j].Start) })
	case "pid":
		sort.SliceStable(ps, func(i, j int) bool { return ps[i].PID < ps[j].PID })
	default:
		sort.SliceStable(ps, func(i, j int) bool { return ps[i].CPU > ps[j].CPU })
	}
	var o winOut
	o.line(fmt.Sprintf("# %d processes, showing %d by %s", len(ps), min(limit, len(ps)), orDefaultStr(p["Sort"], "cpu")))
	for i, x := range ps {
		if i >= limit {
			break
		}
		var parent any
		// A parent PID can be reused: only name a parent that started first.
		if pp, ok := byPID[x.PPID]; ok && x.PPID != 0 && (pp.Start.IsZero() || x.Start.IsZero() || !pp.Start.After(x.Start)) {
			parent = pp.Exe
		}
		var cpu, mem any
		if x.CPU > 0 {
			cpu = float64(x.CPU.Milliseconds()/100) / 10
		}
		if x.MemBytes > 0 {
			mem = float64(x.MemBytes*10>>20) / 10
		}
		o.row(WinRow{{"pid", x.PID}, {"ppid", x.PPID}, {"parent", parent}, {"name", x.Exe}, {"user", x.User},
			{"start", utc(x.Start)}, {"cpu_s", cpu}, {"mem_mb", mem}, {"session", x.Session}, {"threads", x.Threads},
			{"path", x.Path}, {"cmd", x.Cmd}, {"unreadable", x.Err}})
	}
	return o.page(offset)
}

func orDefaultStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// --- sockets ------------------------------------------------------------

// WinSocket is one TCP or UDP endpoint.
type WinSocket struct {
	Proto  string // tcp, tcp6, udp, udp6
	State  string // listen, established, ... ; "bound" for UDP
	Local  string
	Remote string
	PID    uint32
}

func formatSockets(socks []WinSocket, ps []WinProc, scope string, offset int) string {
	names := map[uint32]WinProc{}
	for _, p := range ps {
		names[p.PID] = p
	}
	sort.SliceStable(socks, func(i, j int) bool {
		if socks[i].State != socks[j].State {
			return socks[i].State > socks[j].State // listen before established
		}
		return socks[i].Local < socks[j].Local
	})
	var o winOut
	n := 0
	for _, s := range socks {
		listen := s.State == "listen" || s.State == "bound"
		switch {
		case scope == "listen" && !listen,
			scope == "established" && s.State != "established",
			scope == "all" && !listen && s.State != "established":
			continue
		}
		p := names[s.PID]
		o.row(WinRow{{"proto", s.Proto}, {"state", s.State}, {"local", s.Local}, {"remote", s.Remote},
			{"pid", s.PID}, {"process", p.Exe}, {"path", p.Path}})
		n++
	}
	o.line(fmt.Sprintf("# %d sockets (scope %s)", n, scope))
	return o.page(offset)
}

// --- services -----------------------------------------------------------

// WinService is one service.
type WinService struct {
	Name, Display, State, Start string
	Delayed                     bool
	Account, Path, Description  string
	PID                         uint32
	Err                         string
}

func keepService(s WinService, state string) bool {
	switch state {
	case "running":
		return s.State == "Running"
	case "stopped":
		return s.State == "Stopped"
	case "auto-stopped":
		return s.Start == "Auto" && s.State != "Running"
	case "non-microsoft":
		return !isWindowsHostBinary(s.Path)
	}
	return true
}

var winHostBinary = regexp.MustCompile(`(?i)\\windows\\(system32|syswow64)\\(svchost\.exe|lsass\.exe|services\.exe)`)

func isWindowsHostBinary(p string) bool { return winHostBinary.MatchString(p) }

func formatServices(svcs []WinService, state string, offset int) string {
	sort.Slice(svcs, func(i, j int) bool { return strings.ToLower(svcs[i].Name) < strings.ToLower(svcs[j].Name) })
	var o winOut
	for _, s := range svcs {
		if !keepService(s, state) {
			continue
		}
		desc := s.Description
		if len(desc) > 120 {
			desc = truncRunes(desc, 120)
		}
		var pid, delayed any
		if s.PID != 0 {
			pid = s.PID
		}
		if s.Delayed {
			delayed = true
		}
		o.row(WinRow{{"name", s.Name}, {"display", s.Display}, {"state", s.State}, {"start", s.Start}, {"delayed", delayed},
			{"account", s.Account}, {"pid", pid}, {"path", s.Path}, {"description", desc}, {"unreadable", s.Err}})
	}
	return o.page(offset)
}

func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// --- event logs ---------------------------------------------------------

// WinEventQuery is one event log query.
type WinEventQuery struct {
	Channel string
	XPath   string
	Max     int
	Oldest  bool
}

// WinEventRaw is one event as the event log renders it.
type WinEventRaw struct {
	XML string
	Msg string // first line of the formatted message, if any
}

// WinLogInfo describes a channel.
type WinLogInfo struct {
	Records uint64
	Size    uint64
	Err     string
}

// eventXPath builds the query for validated parameters (digits and fixed
// timestamp forms only: winParams checked them).
func eventXPath(ids, since, until string) string {
	var conds []string
	if ids != "" {
		var or []string
		for _, id := range strings.Split(ids, ",") {
			or = append(or, "EventID="+id)
		}
		conds = append(conds, "("+strings.Join(or, " or ")+")")
	}
	var t []string
	if since != "" {
		t = append(t, "@SystemTime>='"+since+"'")
	}
	if until != "" {
		t = append(t, "@SystemTime<='"+until+"'")
	}
	if len(t) > 0 {
		conds = append(conds, "TimeCreated["+strings.Join(t, " and ")+"]")
	}
	if len(conds) == 0 {
		return "*"
	}
	return "*[System[" + strings.Join(conds, " and ") + "]]"
}

type evNode struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Text    string     `xml:",chardata"`
	Nodes   []evNode   `xml:",any"`
}

func (n *evNode) child(name string) *evNode {
	if n == nil {
		return nil
	}
	for i := range n.Nodes {
		if n.Nodes[i].XMLName.Local == name {
			return &n.Nodes[i]
		}
	}
	return nil
}

func (n *evNode) attr(name string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (n *evNode) text() string {
	if n == nil {
		return ""
	}
	return strings.TrimSpace(n.Text)
}

var levelNames = map[string]string{"0": "Information", "1": "Critical", "2": "Error", "3": "Warning", "4": "Information", "5": "Verbose"}

// eventRow turns an event's XML into the output row.
func eventRow(ev WinEventRaw) (WinRow, error) {
	var e evNode
	if err := xml.Unmarshal([]byte(ev.XML), &e); err != nil {
		return nil, err
	}
	sys := e.child("System")
	if sys == nil {
		return nil, fmt.Errorf("event without System")
	}
	id, _ := strconv.Atoi(sys.child("EventID").text())
	rec, _ := strconv.ParseUint(sys.child("EventRecordID").text(), 10, 64)
	tm := sys.child("TimeCreated").attr("SystemTime")
	if t, err := time.Parse(time.RFC3339Nano, tm); err == nil {
		tm = t.UTC().Format("2006-01-02T15:04:05Z")
	}
	var data WinRow
	var nodes []evNode
	if d := e.child("EventData"); d != nil {
		nodes = d.Nodes
	} else if u := e.child("UserData"); u != nil && len(u.Nodes) > 0 {
		nodes = u.Nodes[0].Nodes
	}
	for k, d := range nodes {
		name := d.attr("Name")
		if name == "" && d.XMLName.Local != "Data" {
			name = d.XMLName.Local
		}
		if name == "" {
			name = "p" + strconv.Itoa(k)
		}
		data = append(data, WinKV{name, d.text()})
	}
	msg := ev.Msg
	if i := strings.IndexAny(msg, "\r\n"); i >= 0 {
		msg = msg[:i]
	}
	msg = truncRunes(msg, 300)
	var dataV any
	if len(data) > 0 {
		dataV = data
	}
	return WinRow{{"time", tm}, {"id", id}, {"record", rec}, {"provider", sys.child("Provider").attr("Name")},
		{"level", levelNames[sys.child("Level").text()]}, {"user", sys.child("Security").attr("UserID")},
		{"msg", msg}, {"data", dataV}}, nil
}

// WinEvents fetches events (Win32: wevtapi).
type WinEvents interface {
	LogInfo(channel string) WinLogInfo
	Events(q WinEventQuery) ([]WinEventRaw, error)
}

func formatEvents(sys WinEvents, p map[string]string, offset int) (string, error) {
	max := atoiIn(p["MaxEvents"], 100, 1, 500)
	if p["snapshot"] == "1" { // incident_snapshot (winParams never passes this name)
		max = snapMaxEvents
	}
	contains := p["Contains"]
	q := WinEventQuery{Channel: p["Channel"], XPath: eventXPath(p["Ids"], p["Since"], p["Until"]), Max: max, Oldest: p["Order"] == "oldest"}
	if contains != "" {
		q.Max = min(5000, max*20)
	}
	info := sys.LogInfo(q.Channel)
	evs, err := sys.Events(q)
	if err != nil {
		return "", err
	}
	var o winOut
	hdr := fmt.Sprintf("# channel=%s order=%s", q.Channel, orDefaultStr(p["Order"], "newest"))
	if info.Err == "" {
		hdr += fmt.Sprintf(" records=%d size_mb=%d", info.Records, info.Size>>20)
	}
	o.line(hdr)
	shown := 0
	for _, ev := range evs {
		r, err := eventRow(ev)
		if err != nil {
			o.line("# unreadable event: " + err.Error())
			continue
		}
		if contains != "" {
			j, _ := json.Marshal(r)
			if !strings.Contains(strings.ToLower(string(j)), strings.ToLower(contains)) {
				continue
			}
		}
		o.row(r)
		if shown++; shown >= max {
			break
		}
	}
	o.line(fmt.Sprintf("# shown=%d scanned=%d", shown, len(evs)))
	return o.page(offset), nil
}

// --- registry and persistence --------------------------------------------

// WinRegValue is one registry value, rendered as text.
type WinRegValue struct {
	Name, Type, Value string
}

// WinRegistry reads the registry and fixed directories (Win32).
type WinRegistry interface {
	// RegValues lists the values of a key such as HKLM\Software\X or
	// HKU\S-1-5-21-...\Software\X.
	RegValues(key string) ([]WinRegValue, error)
	RegSubkeys(key string) ([]string, error)
	// ReadDir lists a fixed directory (startup folders): never a path
	// from arguments.
	ReadDir(path string) ([]fs.DirEntry, error)
	// Env reads an environment variable such as ProgramData.
	Env(name string) string
}

var runKeys = []string{
	`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
	`Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
}

func regRows(o *winOut, r WinRegistry, where, key string, only []string) {
	vals, err := r.RegValues(key)
	if err != nil {
		if !isNotFound(err) {
			o.row(WinRow{{"kind", "unreadable"}, {"where", where}, {"key", key}, {"error", err.Error()}})
		}
		return
	}
	for _, v := range vals {
		if len(only) > 0 && !containsFold(only, v.Name) {
			continue
		}
		name := v.Name
		if name == "" {
			name = "(default)"
		}
		o.row(WinRow{{"kind", "registry"}, {"where", where}, {"key", key}, {"name", name}, {"type", v.Type}, {"value", v.Value}})
	}
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// isNotFound reports a missing key or directory (not worth a line).
func isNotFound(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "cannot find") || strings.Contains(s, "not exist") || strings.Contains(s, "no such")
}

// WinWMIObject is one WMI object as MOF text.
type WinWMIObject struct{ Text, Err string }

// WinWMI reads WMI event subscriptions (Win32: WMI's COM interface).
type WinWMI interface {
	WMISubscriptions() ([]WinWMIObject, error)
}

var (
	mofClass = regexp.MustCompile(`(?m)^\s*instance of (\w+)`)
	mofProp  = regexp.MustCompile(`(?m)^\s*(\w+)\s*=\s*(.*?);\s*$`)
)

// wmiFields are the properties shown, as in the SSM document.
var wmiFields = []string{"Name", "Query", "QueryLanguage", "EventNamespace", "CommandLineTemplate", "ExecutablePath", "WorkingDirectory", "ScriptingEngine", "ScriptText", "ScriptFileName", "Filter", "Consumer", "CreatorSID"}

// wmiRow turns an object's MOF text into a row.
func wmiRow(mof string) WinRow {
	cls := ""
	if m := mofClass.FindStringSubmatch(mof); m != nil {
		cls = m[1]
	}
	props := map[string]string{}
	for _, m := range mofProp.FindAllStringSubmatch(mof, -1) {
		v := m[2]
		if len(v) >= 2 && v[0] == '"' {
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			}
		}
		props[m[1]] = v
	}
	row := WinRow{{"kind", "wmi"}, {"class", cls}}
	for _, f := range wmiFields {
		if v, ok := props[f]; ok {
			row = append(row, WinKV{f, truncRunes(flatSpace(v), 500)})
		}
	}
	return row
}

func wmiRows(o *winOut, w WinWMI) {
	objs, err := w.WMISubscriptions()
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"where", "wmi"}, {"key", `ROOT\subscription`}, {"error", err.Error()}})
	}
	for _, x := range objs {
		if x.Err != "" {
			o.row(WinRow{{"kind", "unreadable"}, {"where", "wmi"}, {"error", x.Err}})
			continue
		}
		o.row(wmiRow(x.Text))
	}
}

func formatAutoruns(r WinRegistry, w WinWMI, svcs []WinService, svcErr error, offset int) string {
	var o winOut
	for _, k := range runKeys {
		regRows(&o, r, "machine", `HKLM\`+k, nil)
	}
	users, err := r.RegSubkeys(`HKU`)
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"where", "user hives"}, {"key", "HKU"}, {"error", err.Error()}})
	}
	for _, u := range users {
		if strings.HasSuffix(u, "_Classes") {
			continue
		}
		for _, k := range runKeys[:3] {
			regRows(&o, r, "user "+u, `HKU\`+u+`\`+k, nil)
		}
	}
	regRows(&o, r, "winlogon", `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, []string{"Shell", "Userinit", "Taskman", "AppSetup"})
	regRows(&o, r, "appinit", `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows`, []string{"AppInit_DLLs", "LoadAppInit_DLLs"})
	regRows(&o, r, "lsa", `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, []string{"Security Packages", "Authentication Packages", "Notification Packages", "RunAsPPL"})
	ifeo := `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	subs, err := r.RegSubkeys(ifeo)
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"where", "ifeo"}, {"key", ifeo}, {"error", err.Error()}})
	}
	for _, s := range subs {
		regRows(&o, r, "ifeo", ifeo+`\`+s, []string{"Debugger", "GlobalFlag"})
	}
	startup := []string{r.Env("ProgramData") + `\Microsoft\Windows\Start Menu\Programs\StartUp`}
	profiles := r.Env("SystemDrive") + `\Users`
	if ents, err := r.ReadDir(profiles); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				startup = append(startup, profiles+`\`+e.Name()+`\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`)
			}
		}
	}
	for _, d := range startup {
		ents, err := r.ReadDir(d)
		if err != nil {
			if !isNotFound(err) {
				o.row(WinRow{{"kind", "unreadable"}, {"where", "startup_folder"}, {"path", d}, {"error", err.Error()}})
			}
			continue
		}
		for _, e := range ents {
			if e.IsDir() || strings.EqualFold(e.Name(), "desktop.ini") {
				continue
			}
			var size, mod any
			if fi, err := e.Info(); err == nil {
				size, mod = fi.Size(), utc(fi.ModTime())
			}
			o.row(WinRow{{"kind", "startup_folder"}, {"path", d + `\` + e.Name()}, {"size", size}, {"modified", mod}})
		}
	}
	wmiRows(&o, w)
	if svcErr != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"where", "services"}, {"error", svcErr.Error()}})
	}
	for _, s := range svcs {
		if isDefaultServicePath(s.Path) {
			continue
		}
		o.row(WinRow{{"kind", "service"}, {"name", s.Name}, {"start", s.Start}, {"state", s.State}, {"account", s.Account}, {"path", s.Path}})
	}
	return o.page(offset)
}

var sysDir = regexp.MustCompile(`(?i)\\windows\\(system32|syswow64)\\`)
var oddDir = regexp.MustCompile(`(?i)\\(temp|tmp|programdata|users)\\`)

func isDefaultServicePath(p string) bool { return sysDir.MatchString(p) && !oddDir.MatchString(p) }

// --- accounts -----------------------------------------------------------

// WinUser is one local user.
type WinUser struct {
	Name, SID, Comment string
	Enabled, Admin     bool
	LastLogon          time.Time
	PasswordAge        time.Duration
	BadPasswords       uint32
	Logons             uint32
}

// WinGroup is one local group with its members.
type WinGroup struct {
	Name    string
	SID     string
	Members []string
	Err     string
}

// WinSession is one logon session on the machine (Remote Desktop Services).
type WinSession struct {
	ID             uint32
	Station, State string
	User, Client   string
}

// WinAccounts reads accounts (Win32: netapi32, wtsapi32).
type WinAccounts interface {
	Users() ([]WinUser, error)
	Groups(sids []string) []WinGroup
	Sessions() ([]WinSession, error)
}

// privilegedGroups by well-known SID (names differ by language).
var privilegedGroups = []string{"S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-580", "S-1-5-32-551", "S-1-5-32-573"}

func formatAccounts(a WinAccounts, offset int) string {
	var o winOut
	users, err := a.Users()
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"what", "users"}, {"error", err.Error()}})
	}
	for _, u := range users {
		var pwset any
		if u.PasswordAge > 0 {
			pwset = utc(time.Now().Add(-u.PasswordAge).Truncate(time.Second))
		}
		o.row(WinRow{{"kind", "user"}, {"name", u.Name}, {"sid", u.SID}, {"enabled", u.Enabled}, {"admin", u.Admin},
			{"last_logon", utc(u.LastLogon)}, {"pw_last_set", pwset}, {"logons", u.Logons}, {"bad_logons", u.BadPasswords}, {"description", u.Comment}})
	}
	for _, g := range a.Groups(privilegedGroups) {
		if g.Err != "" {
			o.row(WinRow{{"kind", "unreadable"}, {"what", "group " + g.SID}, {"error", g.Err}})
			continue
		}
		members := g.Members
		if members == nil {
			members = []string{}
		}
		o.row(WinRow{{"kind", "group"}, {"name", g.Name}, {"sid", g.SID}, {"members", members}})
	}
	sess, err := a.Sessions()
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"what", "sessions"}, {"error", err.Error()}})
	}
	for _, s := range sess {
		if s.User == "" {
			continue
		}
		o.row(WinRow{{"kind", "session"}, {"id", s.ID}, {"station", s.Station}, {"state", s.State}, {"user", s.User}, {"client", s.Client}})
	}
	return o.page(offset)
}

// --- Defender -----------------------------------------------------------

const defenderChannel = "Microsoft-Windows-Windows Defender/Operational"

// formatDefender reads Defender settings from the registry and recent
// detections (1116 detected, 1117 action taken) and configuration changes
// (5001 real-time off, 5007 setting changed, 5013 tamper protection
// blocked a change) from its event channel.
func formatDefender(r WinRegistry, ev WinEvents, maxDet int, offset int) string {
	var o winOut
	regRows(&o, r, "defender", `HKLM\SOFTWARE\Microsoft\Windows Defender`, []string{"DisableAntiSpyware", "DisableAntiVirus", "ProductStatus", "IsServiceRunning"})
	regRows(&o, r, "defender", `HKLM\SOFTWARE\Microsoft\Windows Defender\Features`, []string{"TamperProtection", "TamperProtectionSource"})
	regRows(&o, r, "defender", `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, nil)
	regRows(&o, r, "defender policy", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, nil)
	regRows(&o, r, "defender policy", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, nil)
	for _, base := range []string{`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions`} {
		for _, t := range []string{"Paths", "Extensions", "Processes", "IpAddresses"} {
			vals, err := r.RegValues(base + `\` + t)
			if err != nil {
				if !isNotFound(err) {
					o.row(WinRow{{"kind", "unreadable"}, {"where", "exclusions"}, {"key", base + `\` + t}, {"error", err.Error()}})
				}
				continue
			}
			for _, v := range vals {
				o.row(WinRow{{"kind", "exclusion_registry"}, {"key", base}, {"type", t}, {"value", v.Name}})
			}
		}
	}
	evs, err := ev.Events(WinEventQuery{Channel: defenderChannel, XPath: eventXPath("1116,1117,5001,5007,5013", "", ""), Max: maxDet})
	if err != nil {
		o.row(WinRow{{"kind", "unreadable"}, {"where", defenderChannel}, {"error", err.Error()}})
	}
	for _, e := range evs {
		row, err := eventRow(e)
		if err != nil {
			continue
		}
		kind := "config_change"
		for _, kv := range row {
			if kv.K == "id" && (kv.V == 1116 || kv.V == 1117) {
				kind = "detection"
			}
		}
		o.row(append(WinRow{{"kind", kind}}, row...))
	}
	return o.page(offset)
}
