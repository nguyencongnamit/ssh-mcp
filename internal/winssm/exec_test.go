package winssm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

// fakeAWS writes a shell script that records its argv and answers
// send-command and get-command-invocation with canned JSON.
func fakeAWS(t *testing.T, status, stdout, stderr string) (bin, logFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake aws CLI is a POSIX shell script")
	}
	dir := t.TempDir()
	logFile = filepath.Join(dir, "argv")
	inv, _ := json.Marshal(map[string]any{"Status": status, "ResponseCode": map[bool]int{true: 0, false: 1}[status == "Success"], "StandardOutputContent": stdout, "StandardErrorContent": stderr})
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '" + logFile + "'\necho '--' >> '" + logFile + "'\n" +
		"case \"$2\" in\n" +
		"send-command) echo '{\"Command\":{\"CommandId\":\"0b5e7c1a-1111-2222-3333-444455556666\"}}' ;;\n" +
		"get-command-invocation) cat <<'JSON'\n" + string(inv) + "\nJSON\n;;\n" +
		"*) echo unexpected >&2; exit 3 ;;\nesac\n"
	bin = filepath.Join(dir, "aws")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, logFile
}

var win = inventory.Host{ID: "i-0aaaaaaaaaaaaaaa1", OS: "windows", Transport: "ssm", Region: "us-east-1", Profile: "ir-readonly"}

func TestRunSendsPinnedDocument(t *testing.T) {
	bin, log := fakeAWS(t, "Success", "line1\n", "")
	r := &Runner{AWSBin: bin, Poll: time.Millisecond}
	c, err := Normalize("read_file", json.RawMessage(`{"path":"C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex261209.log","length":999999}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Run(context.Background(), win, c, "ssh-mcp call=7 id=bot:x\n")
	if err != nil || res.Output != "line1\n" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	b, _ := os.ReadFile(log)
	argv := string(b)
	hash, _ := c.Doc.Hash()
	for _, want := range []string{"--document-name\nssh-mcp-win-read\n", "--document-hash\n" + hash + "\n", "--document-hash-type\nSha256\n",
		"--instance-ids\ni-0aaaaaaaaaaaaaaa1\n", "--region\nus-east-1\n", "--profile\nir-readonly\n", "ssh-mcp call=7 id=bot:x_\n"} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv lacks %q:\n%s", want, argv)
		}
	}
	if !strings.Contains(argv, `"Length":["16384"]`) || !strings.Contains(argv, `"Path":["C:\\inetpub\\logs\\LogFiles\\W3SVC1\\u_ex261209.log"]`) || !strings.Contains(argv, `"Contract":["1"]`) {
		t.Errorf("parameters wrong:\n%s", argv)
	}
	if strings.Contains(argv, "AWS-RunPowerShellScript") {
		t.Fatal("must never use AWS-RunPowerShellScript")
	}
}

func TestRunReportsScriptRefusal(t *testing.T) {
	bin, _ := fakeAWS(t, "Failed", "", "At line:1\nssh-mcp: path denied by the host floor policy\n+ CategoryInfo")
	r := &Runner{AWSBin: bin, Poll: time.Millisecond}
	c, _ := Normalize("list_dir", json.RawMessage(`{"path":"C:\\Windows"}`))
	_, err := r.Run(context.Background(), win, c, "x")
	if err == nil || !strings.Contains(err.Error(), "ssh-mcp: path denied by the host floor policy") || strings.Contains(err.Error(), "CategoryInfo") {
		t.Fatalf("err=%v", err)
	}
}

func TestRunRefusesNonWindowsAndBadIDs(t *testing.T) {
	r := &Runner{AWSBin: "/nonexistent"}
	c, _ := Normalize("host_overview", nil)
	for _, h := range []inventory.Host{
		{ID: "i-0aaaaaaaaaaaaaaa1"},
		{ID: "web-1", OS: "windows"},
		{ID: "i-0aaaaaaaaaaaaaaa1", OS: "windows", Region: "us-east-1; rm"},
		{ID: "i-0aaaaaaaaaaaaaaa1", OS: "windows", Profile: "--endpoint-url=http://x"},
	} {
		if _, err := r.Run(context.Background(), h, c, "x"); err == nil {
			t.Errorf("host %+v accepted", h)
		}
	}
	if _, err := (&Runner{Prefix: "AWS-"}).Run(context.Background(), win, c, "x"); err == nil {
		t.Error("AWS- prefix accepted")
	}
}

func TestNormalize(t *testing.T) {
	ok := map[string]string{
		"host_overview":   `{}`,
		"ps":              `{"limit":9999,"sort":"memory"}`,
		"listening_ports": `{"scope":"listen"}`,
		"tail_file":       `{"path":"C:\\inetpub\\logs\\x.log","lines":50}`,
		"list_dir":        `{"path":"C:\\inetpub","sort":"modified"}`,
		"event_log":       `{"channel":"Microsoft-Windows-Windows Defender/Operational","ids":[1116,1117,5007],"since":"2026-12-09T00:00:00+07:00","max_events":50,"contains":"w3wp.exe"}`,
		"services":        `{"state":"non-microsoft"}`,
		"scheduled_tasks": `{"include_microsoft":true}`,
		"autoruns":        `{"cursor":20000}`,
		"local_accounts":  ``,
		"defender_status": `{"max_detections":10}`,
		"iis_overview":    `{}`,
	}
	for tool, raw := range ok {
		c, err := Normalize(tool, json.RawMessage(raw))
		if err != nil {
			t.Errorf("%s %s: %v", tool, raw, err)
			continue
		}
		if c.Params["Contract"] != "1" {
			t.Errorf("%s: no contract", tool)
		}
	}
	c, _ := Normalize("event_log", json.RawMessage(ok["event_log"]))
	if c.Params["Since"] != "2026-12-08T17:00:00Z" || c.Params["Ids"] != "1116,1117,5007" {
		t.Errorf("event params %v", c.Params)
	}
	if c, _ := Normalize("ps", json.RawMessage(ok["ps"])); c.Params["Limit"] != "500" {
		t.Errorf("ps limit not clamped: %v", c.Params)
	}
	bad := map[string]string{
		"journal":         `{}`,
		"ps":              `{"sort":"cpu;whoami"}`,
		"read_file":       `{"path":"\\\\?\\C:\\Windows\\System32\\config\\SAM"}`,
		"tail_file":       `{"path":"C:\\x\\..\\Windows\\System32\\config\\SAM"}`,
		"list_dir":        `{"path":"C:\\x","extra":1}`,
		"event_log":       `{"channel":"Security' ; Remove-Item C:\\ -Recurse #"}`,
		"services":        `{"state":"$(Stop-Service W3SVC)"}`,
		"host_overview":   `{"cursor":-1}`,
		"listening_ports": `{"scope":"all","x":1}`,
	}
	for tool, raw := range bad {
		if _, err := Normalize(tool, json.RawMessage(raw)); err == nil {
			t.Errorf("%s %s accepted", tool, raw)
		}
	}
	if _, err := Normalize("event_log", json.RawMessage(`{"since":"yesterday"}`)); err == nil {
		t.Error("bad since accepted")
	}
	ids := make([]int, 21)
	b, _ := json.Marshal(map[string]any{"ids": ids})
	if _, err := Normalize("event_log", b); err == nil {
		t.Error("21 ids accepted")
	}
	if _, err := Normalize("event_log", json.RawMessage(`{"contains":"a'b"}`)); err == nil {
		t.Error("quote in contains accepted")
	}
}
