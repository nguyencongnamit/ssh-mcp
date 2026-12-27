package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

type fakeWinSys struct{}

func (fakeWinSys) Overview() (string, error) {
	return "hostname: iis-1\nos: Windows 10.0 build 20348\n", nil
}
func (fakeWinSys) Processes() ([]WinProc, error) {
	return []WinProc{{PID: 4, PPID: 0, Threads: 150, Exe: "System"}, {PID: 812, PPID: 4, Threads: 3, Exe: "w3wp\x1b[2J.exe"}}, nil
}
func (fakeWinSys) Sockets() ([]WinSocket, error) {
	return []WinSocket{{Proto: "tcp", State: "listen", Local: "0.0.0.0:80", PID: 812}}, nil
}
func (fakeWinSys) Services() ([]WinService, error)             { return nil, nil }
func (fakeWinSys) LogInfo(string) WinLogInfo                   { return WinLogInfo{} }
func (fakeWinSys) Events(WinEventQuery) ([]WinEventRaw, error) { return nil, nil }
func (fakeWinSys) RegValues(string) ([]WinRegValue, error)     { return nil, os.ErrNotExist }
func (fakeWinSys) RegSubkeys(string) ([]string, error)         { return nil, os.ErrNotExist }
func (fakeWinSys) ReadDir(string) ([]fs.DirEntry, error)       { return nil, os.ErrNotExist }
func (fakeWinSys) Env(string) string                           { return "" }
func (fakeWinSys) Users() ([]WinUser, error)                   { return nil, nil }
func (fakeWinSys) Groups([]string) []WinGroup                  { return nil }
func (fakeWinSys) Sessions() ([]WinSession, error)             { return nil, nil }
func (fakeWinSys) Tasks() ([]WinTask, error)                   { return nil, nil }
func (fakeWinSys) ReadFileMax(string, int64) ([]byte, error)   { return nil, os.ErrNotExist }
func (fakeWinSys) StatFile(string) (fs.FileInfo, error)        { return nil, os.ErrNotExist }
func (fakeWinSys) WMISubscriptions() ([]WinWMIObject, error)   { return nil, nil }

// winBed maps C:\ to a temporary directory.
func winBed(t *testing.T) (*WinExecutor, *ca.CA, *ca.CA, string) {
	t.Helper()
	tmp := t.TempDir()
	root, _ := filepath.EvalSymlinks(tmp)
	drive := filepath.Join(root, "c")
	for _, d := range []string{`inetpub/logs/logfiles/w3svc1`, `windows/temp`, `users/admin`} {
		_ = os.MkdirAll(filepath.Join(drive, filepath.FromSlash(d)), 0o755)
	}
	_ = os.WriteFile(filepath.Join(drive, "inetpub/logs/logfiles/w3svc1/u_ex261225.log"), []byte("#Fields: date time\n2026-12-25 GET /\n2026-12-25 POST /upload.aspx\n"), 0o644)
	_ = os.WriteFile(filepath.Join(drive, "users/admin/secret.txt"), []byte("not for you\n"), 0o644)
	// In memory: Windows reports 0666 for any writable file, which the
	// key file loader rightly refuses.
	mk := func() *ca.CA {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return ca.New(s)
	}
	good, other := mk(), mk()
	cfg := &Config{SSHCA: filepath.Join(root, "ca.pub")}
	_ = os.WriteFile(cfg.SSHCA, []byte(good.PublicKey()), 0o644)
	e := &WinExecutor{Cfg: cfg, Sys: fakeWinSys{}, Floor: pathpolicy.DefaultWindows(),
		ReadRoot: func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) },
		OSPath: func(win string) string {
			// C:\inetpub\x -> <drive>/inetpub/x (case kept as given, lower on disk here)
			rest := strings.ToLower(strings.ReplaceAll(win[3:], `\`, "/"))
			return filepath.Join(drive, filepath.FromSlash(rest))
		}}
	return e, good, other, drive
}

func winTask(t *testing.T, c *ca.CA, tool, args string, paths string) *agentproto.Task {
	t.Helper()
	// The Linux policy allows everything: only the Windows one may count.
	c.Paths = `{"allow":["/"]}`
	ext := map[string]string{}
	if paths != "" {
		ext[ca.WinPathsExtension] = paths
	}
	eph, err := c.IssueLiveExt("test", "", ext)
	if err != nil {
		t.Fatal(err)
	}
	line := "publickey " + eph.Cert.Type() + " " + strings.TrimSpace(strings.TrimPrefix(string(ssh.MarshalAuthorizedKey(eph.Cert)), eph.Cert.Type()))
	return &agentproto.Task{Tool: tool, Args: json.RawMessage(args), TimeoutSec: 10, Auth: line}
}

func TestWinExecutor(t *testing.T) {
	e, good, other, drive := winBed(t)
	ctx := context.Background()
	all := `{"allow":["/c/"]}`
	log := `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261225.log`

	out, err := e.RunText(ctx, winTask(t, good, "tail_file", `{"path":"`+jsonEsc(log)+`","lines":1}`, all))
	if err != nil || out != "2026-12-25 POST /upload.aspx\n" {
		t.Fatalf("tail: %v %q", err, out)
	}
	out, err = e.RunText(ctx, winTask(t, good, "read_file", `{"path":"`+jsonEsc(log)+`"}`, all))
	if err != nil || !strings.Contains(out, "#Fields") {
		t.Fatalf("read: %v %q", err, out)
	}
	out, err = e.RunText(ctx, winTask(t, good, "list_dir", `{"path":"C:\\inetpub\\logs\\LogFiles\\W3SVC1"}`, all))
	if err != nil || !strings.Contains(out, "u_ex261225.log") {
		t.Fatalf("list: %v %q", err, out)
	}
	out, err = e.RunText(ctx, winTask(t, good, "ps", `{}`, all))
	if err != nil || !strings.Contains(out, "w3wp?[2J.exe") || strings.Contains(out, "\x1b") {
		t.Fatalf("ps (control characters must not pass): %v %q", err, out)
	}

	if runtime.GOOS != "windows" {
		// A symbolic link inside an allowed directory, pointing out of it.
		_ = os.Symlink(filepath.Join(drive, "users/admin/secret.txt"), filepath.Join(drive, "windows/temp/link.txt"))
	}
	for name, task := range map[string]*agentproto.Task{
		"outside the floor (certificate allows C:\\)": winTask(t, good, "read_file", `{"path":"C:\\users\\admin\\secret.txt"}`, all),
		"certificate does not allow":                  winTask(t, good, "read_file", `{"path":"`+jsonEsc(log)+`"}`, `{"allow":["/d/"]}`),
		"no Windows path policy on the certificate":   winTask(t, good, "read_file", `{"path":"`+jsonEsc(log)+`"}`, ""),
		"certificate from another CA":                 winTask(t, other, "read_file", `{"path":"`+jsonEsc(log)+`"}`, all),
		"no certificate":                              {Tool: "ps", Args: json.RawMessage(`{}`)},
		"dot segments":                                winTask(t, good, "read_file", `{"path":"C:\\inetpub\\..\\users\\admin\\secret.txt"}`, all),
		"UNC":                                         winTask(t, good, "read_file", `{"path":"\\\\server\\share\\x"}`, all),
		"device path":                                 winTask(t, good, "read_file", `{"path":"\\\\?\\C:\\users\\admin\\secret.txt"}`, all),
		"alternate data stream":                       winTask(t, good, "read_file", `{"path":"C:\\inetpub\\x.log:hidden"}`, all),
		"8.3 short name":                              winTask(t, good, "read_file", `{"path":"C:\\USERS\\ADMIN~1\\secret.txt"}`, all),
		"extra argument":                              winTask(t, good, "ps", `{"limit":5,"shell":"cmd"}`, all),
		"negative offset":                             winTask(t, good, "read_file", `{"path":"`+jsonEsc(log)+`","offset":-5}`, all),
		"tool not on the Windows agent":               winTask(t, good, "journal", `{}`, all),
		"evidence tool":                               winTask(t, good, "incident_snapshot", `{"reason":"INC-1 x"}`, all),
		"link inside an allowed directory":            winTask(t, good, "read_file", `{"path":"C:\\windows\\temp\\link.txt"}`, all),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := e.RunText(ctx, task)
			if err == nil || strings.Contains(out, "not for you") {
				t.Fatalf("ran: %q", out)
			}
			if name != "link inside an allowed directory" || runtime.GOOS != "windows" {
				if !isRefusalAny(err) && !strings.Contains(err.Error(), "no such file") {
					t.Fatalf("not a refusal: %v", err)
				}
			}
		})
	}
	if err := e.RunStream(ctx, winTask(t, good, "incident_snapshot", `{}`, all), nil); err == nil {
		t.Fatal("stream on the Windows agent")
	}
	if ov, ports := e.Inventory(ctx); !strings.Contains(ov, "iis-1") || ports == "" {
		t.Fatalf("inventory %q %q", ov, ports)
	}
}

func jsonEsc(s string) string { return strings.ReplaceAll(s, `\`, `\\`) }
