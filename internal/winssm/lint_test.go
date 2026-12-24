package winssm

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// banned lists PowerShell that could change a host, run arbitrary code or
// reach the network. Scripts are read-only by construction; this test keeps
// them that way.
var banned = []*regexp.Regexp{
	regexp.MustCompile(`\{\{`), // SSM text substitution; parameters must come from $env:SSM_*
	regexp.MustCompile(`(?i)\b(Invoke-Expression|iex|Invoke-Command|Start-Process|Start-Job|Add-Type|Invoke-WmiMethod|Invoke-WebRequest|Invoke-RestMethod|Invoke-Item)\b`),
	regexp.MustCompile(`(?i)-ComObject|-EncodedCommand|\[scriptblock\]|ScriptBlock\]::Create|\bcmd(\.exe)?\b\s*/c|powershell(\.exe)?\s+-|Net\.WebClient|DownloadString|DownloadFile`),
	regexp.MustCompile(`(?i)\b(IO\.)?(File|Directory|FileInfo|DirectoryInfo)\]::(WriteAll|AppendAll|Delete|Move|Copy|Replace|Create|Encrypt|Decrypt|SetAttributes|SetLastWriteTime|SetCreationTime)\w*\(`),
	regexp.MustCompile(`(?i)FileAccess\]::(Write|ReadWrite)|FileMode\]::(Create|CreateNew|Append|Truncate|OpenOrCreate)`),
	regexp.MustCompile(`(?i)\.(Delete|Kill|MoveTo|CopyTo|Encrypt|Decrypt|Refresh\(\)\s*;\s*\.Put|Put)\(`),
	regexp.MustCompile(`(^|[\s;(|])&\s*[$'"\w({]`), // call operator
}

// verbRe finds cmdlets with a changing verb; allowedVerbNoun lists the
// harmless ones the scripts use (and the scripts' own helpers).
var (
	verbRe          = regexp.MustCompile(`(?i)\b(Set|New|Remove|Stop|Restart|Start|Suspend|Resume|Clear|Rename|Move|Copy|Export|Register|Unregister|Enable|Disable|Install|Uninstall|Update|Reset|Mount|Dismount|Format|Grant|Revoke|Block|Unblock|Add|Write|Limit|Out|Invoke)-([A-Za-z]+)`)
	allowedVerbNoun = map[string]bool{"set-strictmode": true, "new-object": true, "out-line": true, "out-json": true, "out-key": true, "write-page": true, "write-output": true, "invoke-cimmethod": true}
	methodRe        = regexp.MustCompile(`(?i)-MethodName\s+(\w+)`)
)

func lintLine(code string) []string {
	var hits []string
	for _, re := range banned {
		if re.MatchString(code) {
			hits = append(hits, re.String())
		}
	}
	for _, m := range verbRe.FindAllStringSubmatch(code, -1) {
		if !allowedVerbNoun[strings.ToLower(m[1]+"-"+m[2])] {
			hits = append(hits, m[0])
		}
	}
	if strings.Contains(strings.ToLower(code), "invoke-cimmethod") {
		m := methodRe.FindStringSubmatch(code)
		if m == nil || !strings.EqualFold(m[1], "GetOwner") {
			hits = append(hits, "Invoke-CimMethod other than GetOwner")
		}
	}
	if strings.Contains(strings.ToLower(code), "new-object") && strings.Contains(strings.ToLower(code), "-comobject") {
		hits = append(hits, "COM object")
	}
	return hits
}

func TestScriptsAreReadOnly(t *testing.T) {
	ents, err := scripts.ReadDir("scripts")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, _ := scripts.ReadFile("scripts/" + e.Name())
		for i, line := range strings.Split(string(b), "\n") {
			code := line
			if j := strings.Index(code, "#"); j >= 0 && !strings.Contains(code[:j], "'") {
				code = code[:j] // comment
			}
			for _, h := range lintLine(code) {
				t.Errorf("%s:%d: banned construct %q: %s", e.Name(), i+1, h, strings.TrimSpace(line))
			}
		}
		if e.Name() != "common.ps1" && !strings.Contains(string(b), "Write-Page") {
			t.Errorf("%s never calls Write-Page", e.Name())
		}
	}
}

func TestLintCatchesWrites(t *testing.T) {
	bad := []string{
		"Set-ItemProperty -Path HKLM:\\x -Name y -Value 1",
		"Invoke-Expression $env:SSM_Path",
		"iex $x",
		"& $cmd",
		"Remove-Item -LiteralPath $p",
		"Stop-Service W3SVC",
		"Add-MpPreference -ExclusionPath C:\\",
		"[System.IO.File]::WriteAllText($p, 'x')",
		"$f = [System.IO.File]::Open($p, [System.IO.FileMode]::Create)",
		"Invoke-CimMethod -InputObject $p -MethodName Terminate",
		"Write-Host 'x' {{ Path }}",
		"(New-Object Net.WebClient).DownloadString('http://x')",
		"New-Item -ItemType File x",
	}
	for _, s := range bad {
		if len(lintLine(s)) == 0 {
			t.Errorf("lint misses: %s", s)
		}
	}
}

var paramCallRe = regexp.MustCompile(`Get-SshMcpParam -Name '([A-Za-z]+)' -Pattern '([^']*)' -Default '([^']*)'`)

// The pattern in the script, in the document and on the server must be the
// same string, and every default must satisfy it (SSM checks defaults).
func TestScriptParamsMatchDocuments(t *testing.T) {
	common, _ := scripts.ReadFile("scripts/common.ps1")
	for _, d := range Docs {
		body, err := scripts.ReadFile("scripts/" + d.Script + ".ps1")
		if err != nil {
			t.Fatalf("%s: %v", d.Tool, err)
		}
		seen := map[string]bool{}
		for _, m := range paramCallRe.FindAllStringSubmatch(string(common)+string(body), -1) {
			p, ok := d.Param(m[1])
			if !ok {
				t.Errorf("%s: script reads undeclared parameter %s", d.Tool, m[1])
				continue
			}
			if p.Pattern != m[2] || p.Default != m[3] {
				t.Errorf("%s/%s: script pattern/default %q/%q != document %q/%q", d.Tool, m[1], m[2], m[3], p.Pattern, p.Default)
			}
			seen[m[1]] = true
		}
		for _, p := range d.AllParams() {
			if !regexp.MustCompile(p.Pattern).MatchString(p.Default) {
				t.Errorf("%s/%s: default %q does not match %s", d.Tool, p.Name, p.Default, p.Pattern)
			}
			if !strings.HasPrefix(p.Pattern, "^") || !strings.HasSuffix(p.Pattern, "$") {
				t.Errorf("%s/%s: pattern not anchored", d.Tool, p.Name)
			}
			if p.Name != "Contract" && !seen[p.Name] {
				t.Errorf("%s: parameter %s is declared but the script never reads it", d.Tool, p.Name)
			}
		}
	}
}

func TestDocumentsRender(t *testing.T) {
	names := map[string]bool{}
	for _, d := range Docs {
		c, err := d.Content()
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(c, &doc); err != nil {
			t.Fatalf("%s: %v", d.Tool, err)
		}
		if doc["schemaVersion"] != "2.2" {
			t.Fatalf("%s: schema", d.Tool)
		}
		for name, p := range doc["parameters"].(map[string]any) {
			pm := p.(map[string]any)
			if pm["interpolationType"] != "ENV_VAR" || pm["allowedPattern"] == "" {
				t.Errorf("%s/%s: needs ENV_VAR and allowedPattern", d.Tool, name)
			}
		}
		h1, _ := d.Hash()
		h2, _ := d.Hash()
		if h1 != h2 || len(h1) != 64 {
			t.Fatalf("%s: hash not stable", d.Tool)
		}
		if names[d.Suffix] {
			t.Fatalf("duplicate document %s", d.Suffix)
		}
		names[d.Suffix] = true
		if len(c) > 64*1024 {
			t.Errorf("%s: document %d bytes exceeds SSM's 64 KB limit", d.Tool, len(c))
		}
	}
}

func TestValidPrefix(t *testing.T) {
	for _, ok := range []string{"ssh-mcp-win-", "corp.ssh-mcp_"} {
		if !ValidPrefix(ok) {
			t.Errorf("%s should be valid", ok)
		}
	}
	for _, bad := range []string{"AWS-", "aws-x", "Amazon-", "a", "has space-", "x/y-"} {
		if ValidPrefix(bad) {
			t.Errorf("%s should be invalid", bad)
		}
	}
}
