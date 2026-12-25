// Package winssm reaches Windows hosts with nothing installed on them: each
// tool is a fixed AWS Systems Manager Command document (PowerShell, run by
// the SSM Agent that EC2 Windows images already have).
//
// The SSM Agent runs documents as SYSTEM, so the read-only guarantee on
// Windows does not come from the host's operating system as it does on
// Linux. It comes from:
//
//  1. IAM: the server may run only documents named <prefix>*, only on tagged
//     instances, and is denied every AWS-owned document (AWS-RunPowerShellScript)
//     and every document write (deploy/windows/iam-windows-ssm.json);
//  2. the documents: typed parameters with allowedPattern, passed to the
//     script as environment variables (interpolationType ENV_VAR), never
//     substituted into script text;
//  3. hash pinning: every SendCommand carries the SHA-256 of the exact
//     document this binary was built with, so an edited document is refused
//     by SSM itself;
//  4. the scripts: read-only cmdlets and .NET reads only, checked by
//     lint_test.go; paths re-validated on the host, reparse points refused;
//  5. everything the server already does: policy, rate limits, kill switch,
//     redaction, untrusted fence, hash-chained audit.
package winssm

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed scripts/*.ps1
var scripts embed.FS

// DefaultPrefix names the documents: ssh-mcp-win-overview, ...
const DefaultPrefix = "ssh-mcp-win-"

// SchemaVersion of the generated documents (needed for ENV_VAR).
const SchemaVersion = "2.2"

// Param is one document parameter.
type Param struct {
	Name    string
	Pattern string // anchored regular expression, also used server-side
	Default string
	Desc    string
}

// Doc describes one tool document.
type Doc struct {
	Tool    string // MCP tool name
	Suffix  string // document name = prefix + suffix
	Script  string // scripts/<Script>.ps1
	About   string
	Timeout int // seconds the script may run
	Params  []Param
	// Includes lists other tool scripts this document carries, each wrapped
	// as a function Get-SshMcpSnap<Name> that the script calls (snapshot).
	Includes []string
	// S3Output means the document's full output goes to the evidence
	// bucket and only its first part is read inline.
	S3Output bool
}

// Common parameters every document has.
var commonParams = []Param{
	{Name: "Contract", Pattern: `^1$`, Default: "1", Desc: "Fixed. Lets the script detect an SSM Agent too old for ENV_VAR interpolation."},
	{Name: "Offset", Pattern: `^[0-9]{1,9}$`, Default: "0", Desc: "Output page offset in characters."},
}

// The empty default must match too (SSM checks defaults); the script refuses it.
const winPathPattern = "^([A-Za-z]:\\\\[^\"<>|?*%`]{0,1000})?$"

// Docs is the full tool set, in a fixed order.
var Docs = []Doc{
	{Tool: "host_overview", Suffix: "overview", Script: "overview", Timeout: 60, About: "OS build, patch level, uptime, disks, memory"},
	{Tool: "ps", Suffix: "ps", Script: "ps", Timeout: 90, About: "Processes with parent, owner, path and command line", Params: []Param{
		{Name: "Limit", Pattern: `^[0-9]{1,3}$`, Default: "100", Desc: "Rows, 1-500."},
		{Name: "Sort", Pattern: `^(cpu|memory|start|pid)$`, Default: "cpu", Desc: "Sort order."},
	}},
	{Tool: "listening_ports", Suffix: "net", Script: "net", Timeout: 60, About: "Listening and established sockets with owning process", Params: []Param{
		{Name: "Scope", Pattern: `^(listen|established|all)$`, Default: "all", Desc: "Which sockets."},
	}},
	{Tool: "read_file", Suffix: "read", Script: "read", Timeout: 60, About: "Read part of a file under the allowed paths", Params: []Param{
		{Name: "Path", Pattern: winPathPattern, Default: "", Desc: "Absolute path, validated again on the host."},
		{Name: "FileOffset", Pattern: `^[0-9]{1,15}$`, Default: "0", Desc: "Byte offset in the file."},
		{Name: "Length", Pattern: `^[0-9]{1,6}$`, Default: "16384", Desc: "Bytes, at most 16384."},
	}},
	{Tool: "tail_file", Suffix: "tail", Script: "tail", Timeout: 60, About: "Last lines of a file under the allowed paths", Params: []Param{
		{Name: "Path", Pattern: winPathPattern, Default: "", Desc: "Absolute path, validated again on the host."},
		{Name: "Lines", Pattern: `^[0-9]{1,4}$`, Default: "200", Desc: "Lines, 1-2000."},
	}},
	{Tool: "list_dir", Suffix: "dir", Script: "dir", Timeout: 60, About: "List a directory under the allowed paths", Params: []Param{
		{Name: "Path", Pattern: winPathPattern, Default: "", Desc: "Absolute path, validated again on the host."},
		{Name: "Sort", Pattern: `^(name|modified|created)$`, Default: "name", Desc: "Sort order."},
	}},
	{Tool: "event_log", Suffix: "events", Script: "events", Timeout: 120, About: "Windows event log query", Params: []Param{
		{Name: "Channel", Pattern: `^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,127}$`, Default: "System", Desc: "Event channel, e.g. Security or Microsoft-Windows-Windows Defender/Operational."},
		{Name: "Ids", Pattern: `^([0-9]{1,5}(,[0-9]{1,5}){0,19})?$`, Default: "", Desc: "Up to 20 event IDs, comma-separated."},
		{Name: "Since", Pattern: `^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$`, Default: "", Desc: "Earliest time, UTC."},
		{Name: "Until", Pattern: `^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$`, Default: "", Desc: "Latest time, UTC."},
		{Name: "MaxEvents", Pattern: `^[0-9]{1,3}$`, Default: "100", Desc: "Events, 1-500."},
		{Name: "Order", Pattern: `^(newest|oldest)$`, Default: "newest", Desc: "Order."},
		{Name: "Contains", Pattern: `^[A-Za-z0-9 ._:@\\/-]{0,128}$`, Default: "", Desc: "Case-insensitive text filter on the event."},
	}},
	{Tool: "services", Suffix: "services", Script: "services", Timeout: 60, About: "Services with state, start mode, path and account", Params: []Param{
		{Name: "State", Pattern: `^(all|running|stopped|auto-stopped|non-microsoft)$`, Default: "all", Desc: "Filter."},
	}},
	{Tool: "scheduled_tasks", Suffix: "tasks", Script: "tasks", Timeout: 120, About: "Scheduled tasks with actions, triggers and principal", Params: []Param{
		{Name: "IncludeMicrosoft", Pattern: `^(true|false)$`, Default: "false", Desc: "Include tasks under \\Microsoft\\."},
	}},
	{Tool: "autoruns", Suffix: "autoruns", Script: "autoruns", Timeout: 120, About: "Persistence: Run keys, Winlogon, IFEO, startup folders, WMI subscriptions, odd services"},
	{Tool: "local_accounts", Suffix: "accounts", Script: "accounts", Timeout: 60, About: "Local users, privileged groups, logon sessions"},
	{Tool: "defender_status", Suffix: "defender", Script: "defender", Timeout: 60, About: "Defender health, exclusions, recent detections", Params: []Param{
		{Name: "MaxDetections", Pattern: `^[0-9]{1,3}$`, Default: "50", Desc: "Detections, 1-500."},
	}},
	{Tool: "iis_overview", Suffix: "iis", Script: "iis", Timeout: 60, About: "IIS sites, bindings, paths, log folders, app pools, worker children"},
	{Tool: "incident_snapshot", Suffix: "snapshot", Script: "snapshot", Timeout: 900, S3Output: true,
		About:    "Incident snapshot: every read-only tool above plus files changed in the last N hours, written to the evidence bucket",
		Includes: []string{"overview", "ps", "net", "autoruns", "tasks", "services", "accounts", "defender", "iis", "events"},
		Params: []Param{
			{Name: "Reason", Pattern: `^([A-Za-z0-9][A-Za-z0-9 _.,:#/()+=@-]{2,199})?$`, Default: "", Desc: "Incident or ticket ID and why (required; checked by the server too)."},
			{Name: "Hours", Pattern: `^[0-9]{1,3}$`, Default: "24", Desc: "List files changed in the last N hours (1-168)."},
		}},
}

// ByTool returns the document for an MCP tool.
func ByTool(tool string) (Doc, bool) {
	for _, d := range Docs {
		if d.Tool == tool {
			return d, true
		}
	}
	return Doc{}, false
}

// AllParams is the document's parameter list, common ones first.
func (d Doc) AllParams() []Param { return append(append([]Param(nil), commonParams...), d.Params...) }

// Param returns the named parameter.
func (d Doc) Param(name string) (Param, bool) {
	for _, p := range d.AllParams() {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// Name is the SSM document name for prefix.
func (d Doc) Name(prefix string) string { return prefix + d.Suffix }

type ssmParam struct {
	Type              string `json:"type"`
	Description       string `json:"description"`
	Default           string `json:"default"`
	AllowedPattern    string `json:"allowedPattern"`
	InterpolationType string `json:"interpolationType"`
}

type ssmDoc struct {
	SchemaVersion string              `json:"schemaVersion"`
	Description   string              `json:"description"`
	Parameters    map[string]ssmParam `json:"parameters"`
	MainSteps     []ssmStep           `json:"mainSteps"`
}

type ssmStep struct {
	Action       string           `json:"action"`
	Name         string           `json:"name"`
	Precondition map[string][]any `json:"precondition"`
	Inputs       map[string]any   `json:"inputs"`
}

// Content renders the document JSON. It is deterministic: the same binary
// always produces the same bytes, and so the same hash.
func (d Doc) Content() ([]byte, error) {
	common, err := scripts.ReadFile("scripts/common.ps1")
	if err != nil {
		return nil, err
	}
	body, err := scripts.ReadFile("scripts/" + d.Script + ".ps1")
	if err != nil {
		return nil, err
	}
	var inc strings.Builder
	for _, name := range d.Includes {
		b, err := scripts.ReadFile("scripts/" + name + ".ps1")
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&inc, "function Get-SshMcpSnap%s {\n%s\n}\n", strings.ToUpper(name[:1])+name[1:], strings.TrimRight(string(b), "\n"))
	}
	src := strings.ReplaceAll(string(common)+"\n"+inc.String()+string(body), "\r\n", "\n")
	params := map[string]ssmParam{}
	for _, p := range d.AllParams() {
		params[p.Name] = ssmParam{Type: "String", Description: p.Desc, Default: p.Default, AllowedPattern: p.Pattern, InterpolationType: "ENV_VAR"}
	}
	doc := ssmDoc{
		SchemaVersion: SchemaVersion,
		Description:   "ssh-mcp read-only tool: " + d.About + ". Generated; do not edit (the server pins its hash).",
		Parameters:    params,
		MainSteps: []ssmStep{{
			Action:       "aws:runPowerShellScript",
			Name:         "run",
			Precondition: map[string][]any{"StringEquals": {"platformType", "Windows"}},
			Inputs: map[string]any{
				"timeoutSeconds": fmt.Sprint(d.Timeout),
				"runCommand":     strings.Split(strings.TrimRight(src, "\n"), "\n"),
			},
		}},
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// Hash is the hex SHA-256 of Content, as SSM reports it (DocumentHash,
// DocumentHashType Sha256).
func (d Doc) Hash() (string, error) {
	c, err := d.Content()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// ValidPrefix reports whether p can prefix a document name. AWS reserves
// AWS-, Amazon- and AmazonEC2 names.
func ValidPrefix(p string) bool {
	if !prefixRe.MatchString(p) {
		return false
	}
	l := strings.ToLower(p)
	return !strings.HasPrefix(l, "aws") && !strings.HasPrefix(l, "amazon")
}

var prefixRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,64}$`)

// Tools lists the MCP tool names with a Windows document, sorted.
func Tools() []string {
	out := make([]string, 0, len(Docs))
	for _, d := range Docs {
		out = append(out, d.Tool)
	}
	sort.Strings(out)
	return out
}

// WriteDocuments writes <name>.json for every document plus hashes.txt
// ("<sha256>  <name>" lines) into dir, and returns the hashes text.
func WriteDocuments(dir, prefix string) (string, error) {
	if !ValidPrefix(prefix) {
		return "", fmt.Errorf("invalid prefix %q", prefix)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var sums strings.Builder
	for _, d := range Docs {
		c, err := d.Content()
		if err != nil {
			return "", err
		}
		h, err := d.Hash()
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, d.Name(prefix)+".json"), c, 0o644); err != nil {
			return "", err
		}
		fmt.Fprintf(&sums, "%s  %s\n", h, d.Name(prefix))
	}
	if err := os.WriteFile(filepath.Join(dir, "hashes.txt"), []byte(sums.String()), 0o644); err != nil {
		return "", err
	}
	return sums.String(), nil
}
