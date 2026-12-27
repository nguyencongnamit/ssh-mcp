//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

type execBed struct {
	e     *HelperExecutor
	ca    *ca.CA
	other *ca.CA
	dir   string
	floor pathpolicy.Policy
}

func newExecBed(t *testing.T) *execBed {
	t.Helper()
	tmp := t.TempDir()
	dir, _ := filepath.EvalSymlinks(tmp)
	mk := func(name string) *ca.CA {
		if _, err := ca.GenerateFile(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		c, err := ca.LoadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	b := &execBed{ca: mk("ca"), other: mk("other"), dir: dir}
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "logs", "app.log"), []byte("hello from the log\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("not for you\n"), 0o644)
	// The host floor allows only the logs directory.
	b.floor = pathpolicy.Policy{Allow: []string{filepath.Join(dir, "logs") + "/"}, Deny: pathpolicy.Default().Deny}
	cfg := &Config{SSHCA: filepath.Join(dir, "ca.pub"), Floor: filepath.Join(dir, "no-floor.json"), RootSocket: filepath.Join(dir, "root.sock")}
	_ = os.WriteFile(cfg.SSHCA, []byte(b.ca.PublicKey()), 0o644)
	b.e = &HelperExecutor{
		Cfg: cfg,
		New: func(pathpolicy.Policy) *helper.Helper {
			h := helper.New(b.floor)
			h.CheckBinOwner = false
			return h
		},
		ReadRoot: func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) },
	}
	return b
}

// task builds a task carrying a certificate from c that allows paths.
func (b *execBed) task(t *testing.T, c *ca.CA, tool, args string, paths []string) *agentproto.Task {
	t.Helper()
	pol, _ := json.Marshal(pathpolicy.Policy{Allow: paths})
	c.Paths = string(pol)
	eph, err := c.IssueLive("test", "")
	if err != nil {
		t.Fatal(err)
	}
	return &agentproto.Task{Tool: tool, Args: json.RawMessage(args), TimeoutSec: 10, Auth: authOf(eph.Cert)}
}

func authOf(c *ssh.Certificate) string {
	return strings.TrimSpace("publickey " + c.Type() + " " + strings.TrimSpace(strings.TrimPrefix(string(ssh.MarshalAuthorizedKey(c)), c.Type())))
}

func TestExecutorFloorAndCertificate(t *testing.T) {
	b := newExecBed(t)
	ctx := context.Background()
	everything := []string{b.dir + "/"}
	logFile := filepath.Join(b.dir, "logs", "app.log")

	// Allowed by both the floor and the certificate.
	out, err := b.e.RunText(ctx, b.task(t, b.ca, "read_file", `{"path":"`+logFile+`"}`, everything))
	if err != nil || !strings.Contains(out, "hello from the log") {
		t.Fatalf("allowed read: %v %q", err, out)
	}

	cases := []struct {
		name string
		task *agentproto.Task
		cfg  func(*Config)
	}{
		{"path outside the local floor (server allows it)", b.task(t, b.ca, "read_file", `{"path":"`+filepath.Join(b.dir, "secret.txt")+`"}`, everything), nil},
		{"path the certificate does not allow", b.task(t, b.ca, "read_file", `{"path":"`+logFile+`"}`, []string{"/nowhere/"}), nil},
		{"certificate from another CA", b.task(t, b.other, "read_file", `{"path":"`+logFile+`"}`, everything), nil},
		{"no certificate", &agentproto.Task{Tool: "ps", Args: json.RawMessage(`{}`), TimeoutSec: 5}, nil},
		{"extra argument", b.task(t, b.ca, "ps", `{"sort":"cpu","shell":"id"}`, everything), nil},
		{"invalid argument", b.task(t, b.ca, "journal", `{"since":"$(id)"}`, everything), nil},
		{"path traversal", b.task(t, b.ca, "read_file", `{"path":"`+b.dir+`/logs/../secret.txt"}`, everything), nil},
		{"incident mode off locally", b.task(t, b.ca, "incident_snapshot", `{"reason":"INC-1 test"}`, everything), func(c *Config) { c.IncidentMode = false }},
		{"memory capture off locally", b.task(t, b.ca, "memory_capture", `{"reason":"INC-1 test"}`, everything), func(c *Config) { c.IncidentMode, c.MemoryCapture = true, false }},
		{"unknown tool", b.task(t, b.ca, "sandbox_exec", `{"command":"id"}`, everything), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := *b.e.Cfg
			defer func() { *b.e.Cfg = saved }()
			if tc.cfg != nil {
				tc.cfg(b.e.Cfg)
			}
			out, err := b.e.RunText(ctx, tc.task)
			if err == nil {
				t.Fatalf("ran: %q", out)
			}
			if !isRefusal(err) {
				t.Fatalf("not a refusal: %v", err)
			}
			if strings.Contains(out, "not for you") {
				t.Fatal("leaked the file")
			}
		})
	}
}

func TestExecutorRefusesSFTPCertificate(t *testing.T) {
	b := newExecBed(t)
	b.ca.Paths = `{"allow":["/"]}`
	eph, err := b.ca.IssueSFTP("test", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.e.RunText(context.Background(), &agentproto.Task{Tool: "ps", Args: json.RawMessage(`{}`), TimeoutSec: 5, Auth: authOf(eph.Cert)})
	if !isRefusal(err) {
		t.Fatalf("sftp certificate: %v", err)
	}
}

func TestExecutorRootToolWithoutRootHelper(t *testing.T) {
	b := newExecBed(t)
	b.e.Cfg.IncidentMode = true
	_, err := b.e.RunText(context.Background(), b.task(t, b.ca, "net_connections", `{}`, []string{"/"}))
	want := "root"
	if runtime.GOOS == "darwin" {
		want = "not on the macOS agent"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("root tool with no root helper: %v", err)
	}
}

func TestConfig(t *testing.T) {
	good := `{"server":"https://ssh-mcp.example.test:8443","server_ca":"/etc/ssh-mcp/agent-ca.pem","host":"web-1"}`
	c, err := ParseConfig([]byte(good))
	if err != nil || c.HeartbeatMinutes != 5 || c.Journal.Enabled || c.IncidentMode || c.MemoryCapture {
		t.Fatalf("defaults: %v %+v", err, c)
	}
	for name, bad := range map[string]string{
		"http server":       `{"server":"http://x:1","server_ca":"/a","host":"h"}`,
		"server with path":  `{"server":"https://x:1/api","server_ca":"/a","host":"h"}`,
		"no CA":             `{"server":"https://x:1","host":"h"}`,
		"bad host":          `{"server":"https://x:1","server_ca":"/a","host":"../h"}`,
		"unknown field":     `{"server":"https://x:1","server_ca":"/a","host":"h","exec":true}`,
		"memory no inc":     `{"server":"https://x:1","server_ca":"/a","host":"h","memory_capture":true}`,
		"relative path":     `{"server":"https://x:1","server_ca":"ca.pem","host":"h"}`,
		"journal too long":  `{"server":"https://x:1","server_ca":"/a","host":"h","journal":{"enabled":true,"hours":1000}}`,
		"heartbeat too low": `{"server":"https://x:1","server_ca":"/a","host":"h","heartbeat_minutes":-1}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestJournalRing(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	j := &Journal{Dir: t.TempDir(), Hours: 2, MaxMB: 1, Now: func() time.Time { return now }}
	_ = j.Append([]Event{{Kind: "exec", PID: 1, Comm: "old"}})
	now = now.Add(time.Hour)
	_ = j.Append([]Event{{Kind: "exec", PID: 2, Comm: "mid"}, {Kind: "net", Remote: "198.51.100.7:443"}})
	now = now.Add(2 * time.Hour)
	_ = j.Append([]Event{{Kind: "login", User: "deploy"}})
	if err := j.Prune(); err != nil {
		t.Fatal(err)
	}
	out, _ := j.Read(0, "", 1<<20)
	if strings.Contains(out, `"old"`) || !strings.Contains(out, "deploy") || !strings.Contains(out, `"mid"`) {
		t.Fatalf("after prune: %s", out)
	}
	out, _ = j.Read(0, "net", 1<<20)
	if !strings.Contains(out, "198.51.100.7") || strings.Contains(out, "deploy") {
		t.Fatalf("kind filter: %s", out)
	}
	if _, err := j.Read(0, "files", 1<<20); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, err := j.Read(100, "", 1<<20); err == nil {
		t.Fatal("hours beyond the ring accepted")
	}
	// The size cap drops the oldest segments.
	big := make([]Event, 0, 4000)
	for i := 0; i < 4000; i++ {
		big = append(big, Event{Kind: "exec", Cmdline: strings.Repeat("x", 300)})
	}
	now = now.Add(time.Hour)
	_ = j.Append(big)
	_ = j.Prune()
	segs, _ := j.segments()
	var total int64
	for _, s := range segs {
		fi, _ := os.Stat(s)
		total += fi.Size()
	}
	if total > 1<<20 {
		t.Fatalf("journal is %d bytes, cap 1 MiB", total)
	}
	if errors.Is(nil, errNoJournal) {
		t.Fatal()
	}
}
