// Command ssh-mcp-forensic parses Windows artefacts from an offline image
// (event logs and registry hives) into JSON lines.
//
// It is meant to run inside the ssh-mcp sandbox (no network, read-only
// mirror, capped CPU and memory) against evidence mounted read-only on a
// forensic host. It never writes files and never resolves message DLLs from
// the image.
//
//	ssh-mcp-forensic evtx [-id 4624,4625] [-since T] [-until T] [-provider P] [-contains S] [-limit N] FILE...
//	ssh-mcp-forensic reg  [-depth N] [-limit N] [-values a,b] HIVE 'Key\Path'
//	ssh-mcp-forensic preset NAME HIVE      (services, run, defender, tasks, user, rdp, profiles, network, timezone, computer)
//	ssh-mcp-forensic presets               (list presets with the hive each needs)
//
// Times are RFC 3339 (2026-12-09T10:00:00Z) or a date (2026-12-09, UTC).
// Exit codes: 0 ok (including "limit reached"), 1 error, 2 usage.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/forensic/evtxq"
	"github.com/nguyencongnamit/ssh-mcp/forensic/hive"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	w := bufio.NewWriterSize(stdout, 64<<10)
	defer w.Flush()
	var err error
	switch args[0] {
	case "evtx":
		err = cmdEvtx(args[1:], w, stderr)
	case "reg":
		err = cmdReg(args[1:], w)
	case "preset":
		err = cmdPreset(args[1:], w)
	case "presets":
		names := make([]string, 0, len(presets))
		for n := range presets {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(w, "%-10s %-12s %s\n", n, presets[n].hive, presets[n].about)
		}
	case "version", "--version":
		fmt.Fprintln(w, version)
	case "-h", "--help", "help":
		usage(stdout)
	default:
		usage(stderr)
		return 2
	}
	if err != nil {
		var ue usageError
		w.Flush()
		fmt.Fprintln(stderr, "ssh-mcp-forensic:", err)
		if errors.As(err, &ue) {
			return 2
		}
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  ssh-mcp-forensic evtx [-id 4624,4625] [-since T] [-until T] [-provider P] [-contains S] [-limit N] FILE...
  ssh-mcp-forensic reg [-depth N] [-limit N] [-values a,b] HIVE 'Key\Path'
  ssh-mcp-forensic preset NAME HIVE
  ssh-mcp-forensic presets
`)
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, usageError{"bad time " + strconv.Quote(s) + " (use RFC 3339 or YYYY-MM-DD)"}
}

func cmdEvtx(args []string, w io.Writer, stderr io.Writer) error {
	fs := flag.NewFlagSet("evtx", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ids := fs.String("id", "", "comma-separated event IDs")
	since := fs.String("since", "", "earliest time")
	until := fs.String("until", "", "latest time")
	provider := fs.String("provider", "", "provider name substring")
	contains := fs.String("contains", "", "substring of the event data")
	limit := fs.Int("limit", 5000, "max events (0 = no limit)")
	stats := fs.Bool("stats", false, "print per-file counts to stderr")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() == 0 {
		return usageError{"evtx needs at least one file"}
	}
	f := evtxq.Filter{Provider: *provider, Contains: *contains, Limit: *limit}
	var err error
	if f.Since, err = parseTime(*since); err != nil {
		return err
	}
	if f.Until, err = parseTime(*until); err != nil {
		return err
	}
	if *ids != "" {
		f.IDs = map[int]bool{}
		for _, s := range strings.Split(*ids, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 || n > 65535 {
				return usageError{"bad event id " + strconv.Quote(s)}
			}
			f.IDs[n] = true
		}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	matched := 0
	for _, name := range fs.Args() {
		fh, err := os.Open(name)
		if err != nil {
			return err
		}
		ff := f
		if f.Limit > 0 {
			ff.Limit = f.Limit - matched
		}
		st, err := evtxq.Scan(fh, name, ff, func(e evtxq.Event) error { return enc.Encode(e) })
		fh.Close()
		matched += st.Matched
		if *stats || st.BadChunks > 0 {
			fmt.Fprintf(stderr, "%s: chunks=%d bad_chunks=%d records=%d matched=%d\n", name, st.Chunks, st.BadChunks, st.Records, st.Matched)
		}
		if errors.Is(err, evtxq.ErrLimit) {
			fmt.Fprintf(stderr, "limit of %d events reached; narrow the filter or raise -limit\n", f.Limit)
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func cmdReg(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("reg", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	depth := fs.Int("depth", 0, "subkey levels to descend")
	limit := fs.Int("limit", 5000, "max rows")
	values := fs.String("values", "", "only these value names (comma-separated, case-insensitive)")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() != 2 {
		return usageError{"reg needs HIVE and KEY"}
	}
	if *depth < 0 || *depth > 16 {
		return usageError{"depth must be 0-16"}
	}
	return walkHive(w, fs.Arg(0), []query{{path: fs.Arg(1), depth: *depth, values: splitSet(*values)}}, *limit)
}

func splitSet(s string) map[string]bool {
	if s == "" {
		return nil
	}
	m := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		m[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return m
}

type query struct {
	path   string
	depth  int
	values map[string]bool // nil = all
}

type preset struct {
	hive    string
	about   string
	queries []query
}

// "CCS" is replaced by the hive's current control set (Select\Current).
var presets = map[string]preset{
	"services": {"SYSTEM", "services and drivers: ImagePath, Start, ObjectName, ServiceDll", []query{
		{path: `CCS\Services`, depth: 2, values: splitSet("ImagePath,Start,Type,ObjectName,ServiceDll,DisplayName")},
	}},
	"rdp": {"SYSTEM", "RDP enabled, port, NLA", []query{
		{path: `CCS\Control\Terminal Server`, depth: 0, values: splitSet("fDenyTSConnections,fSingleSessionPerUser")},
		{path: `CCS\Control\Terminal Server\WinStations\RDP-Tcp`, depth: 0, values: splitSet("PortNumber,UserAuthentication,SecurityLayer")},
	}},
	"network": {"SYSTEM", "interfaces, addresses, DNS", []query{
		{path: `CCS\Services\Tcpip\Parameters\Interfaces`, depth: 1, values: splitSet("IPAddress,DhcpIPAddress,NameServer,DhcpNameServer,DefaultGateway,DhcpDefaultGateway")},
	}},
	"timezone": {"SYSTEM", "time zone (read event times against this)", []query{
		{path: `CCS\Control\TimeZoneInformation`, depth: 0, values: splitSet("TimeZoneKeyName,Bias,ActiveTimeBias")},
	}},
	"computer": {"SYSTEM", "computer name", []query{
		{path: `CCS\Control\ComputerName\ComputerName`, depth: 0},
	}},
	"run": {"SOFTWARE", "machine autostarts: Run keys, Winlogon, IFEO debuggers, AppInit", []query{
		{path: `Microsoft\Windows\CurrentVersion\Run`},
		{path: `Microsoft\Windows\CurrentVersion\RunOnce`},
		{path: `Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`},
		{path: `WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
		{path: `WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`},
		{path: `Microsoft\Windows NT\CurrentVersion\Winlogon`, values: splitSet("Shell,Userinit,Taskman,AppSetup")},
		{path: `Microsoft\Windows NT\CurrentVersion\Windows`, values: splitSet("AppInit_DLLs,LoadAppInit_DLLs")},
		{path: `Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, depth: 1, values: splitSet("Debugger,GlobalFlag")},
		{path: `Microsoft\Windows NT\CurrentVersion\SilentProcessExit`, depth: 1},
	}},
	"defender": {"SOFTWARE", "Defender exclusions, policy and real-time settings", []query{
		{path: `Microsoft\Windows Defender\Exclusions`, depth: 2},
		{path: `Policies\Microsoft\Windows Defender`, depth: 3},
		{path: `Microsoft\Windows Defender\Real-Time Protection`, depth: 0},
		{path: `Microsoft\Windows Defender\Features`, depth: 0, values: splitSet("TamperProtection")},
	}},
	"tasks": {"SOFTWARE", "scheduled task registrations (names; use the XML under Windows/System32/Tasks for actions)", []query{
		{path: `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree`, depth: 8, values: splitSet("Id,Index")},
	}},
	"profiles": {"SOFTWARE", "user profiles: SID to folder", []query{
		{path: `Microsoft\Windows NT\CurrentVersion\ProfileList`, depth: 1, values: splitSet("ProfileImagePath,State")},
	}},
	"user": {"NTUSER.DAT", "per-user autostarts, RDP client history, Run dialog and typed paths", []query{
		{path: `Software\Microsoft\Windows\CurrentVersion\Run`},
		{path: `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{path: `Software\Microsoft\Terminal Server Client\Servers`, depth: 1},
		{path: `Software\Microsoft\Terminal Server Client\Default`},
		{path: `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`},
		{path: `Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`},
		{path: `Environment`},
	}},
}

func cmdPreset(args []string, w io.Writer) error {
	if len(args) != 2 {
		return usageError{"preset needs NAME and HIVE (see: ssh-mcp-forensic presets)"}
	}
	p, ok := presets[args[0]]
	if !ok {
		return usageError{"unknown preset " + strconv.Quote(args[0])}
	}
	return walkHive(w, args[1], p.queries, 20000)
}

func walkHive(w io.Writer, file string, qs []query, limit int) error {
	fh, err := os.Open(file)
	if err != nil {
		return err
	}
	defer fh.Close()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	ccs := ""
	rows := 0
	for _, q := range qs {
		path := q.path
		if strings.HasPrefix(path, `CCS\`) {
			if ccs == "" {
				if ccs, err = currentControlSet(fh); err != nil {
					return err
				}
			}
			path = ccs + strings.TrimPrefix(path, "CCS")
		}
		err := hive.Walk(fh, file, path, hive.Options{Depth: q.depth, MaxRows: limit - rows}, func(r hive.Row) error {
			if q.values != nil && (r.Name == "" || !q.values[strings.ToLower(r.Name)]) {
				return nil
			}
			rows++
			return enc.Encode(r)
		})
		switch {
		case errors.Is(err, hive.ErrNotFound):
			_ = enc.Encode(map[string]string{"key": path, "note": "not present in this hive"})
		case errors.Is(err, hive.ErrLimit):
			_ = enc.Encode(map[string]string{"note": fmt.Sprintf("row limit %d reached", limit)})
			return nil
		case err != nil:
			return err
		}
	}
	return nil
}

// currentControlSet reads SYSTEM\Select\Current and returns "ControlSet00N".
func currentControlSet(r io.ReaderAt) (string, error) {
	cur := ""
	err := hive.Walk(r, "", `Select`, hive.Options{}, func(row hive.Row) error {
		if strings.EqualFold(row.Name, "Current") {
			cur = row.Data
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("not a SYSTEM hive? reading Select: %w", err)
	}
	n, err := strconv.Atoi(cur)
	if err != nil || n < 1 || n > 999 {
		return "", fmt.Errorf("bad Select\\Current %q", cur)
	}
	return fmt.Sprintf("ControlSet%03d", n), nil
}
