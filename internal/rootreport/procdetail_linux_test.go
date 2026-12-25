//go:build linux

package rootreport

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func sleeper(t *testing.T, bin string, env []string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if env == nil {
		env = []string{"PATH=/usr/bin:/bin"} // not the caller's environment
	}
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(100 * time.Millisecond) // let exec finish
	return cmd
}

func fileSHA(t *testing.T, p string) string {
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	_, _ = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

func procAsk(t *testing.T, pid int) (protocol.RootStatus, string) {
	c := testCA(t)
	e, _ := c.IssueLive("x", "")
	return ask(t, reporter(c), protocol.ToolProcDetail, fmt.Sprintf(`{"pid":%d}`, pid), authInfo(e.Cert))
}

func TestProcDetailEnvNamesNeverValues(t *testing.T) {
	sleep, _ := exec.LookPath("sleep")
	cmd := sleeper(t, sleep, []string{"SECRET_TOKEN=hunter2-value-xyz", "PATH=/usr/bin", "LD_PRELOAD=/tmp/x.so"}, "30")
	st, out := procAsk(t, cmd.Process.Pid)
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	for _, want := range []string{"SECRET_TOKEN", "LD_PRELOAD", "PATH", fileSHA(t, sleep), "sleep 30", fmt.Sprintf("%d ", os.Getpid())} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"hunter2", "/tmp/x.so", "/usr/bin "} {
		if strings.Contains(out, leak) {
			t.Errorf("environment value leaked (%q):\n%s", leak, out)
		}
	}
}

func TestProcDetailDeletedBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	implant := filepath.Join(dir, ".implant")
	b, _ := os.ReadFile(self)
	if err := os.WriteFile(implant, b, 0o755); err != nil {
		t.Fatal(err)
	}
	want := fileSHA(t, implant)
	cmd := sleeper(t, implant, nil, "--sleep")
	if err := os.Remove(implant); err != nil {
		t.Fatal(err)
	}
	st, out := procAsk(t, cmd.Process.Pid)
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(out, "deleted:") || !strings.Contains(out, "(deleted)") || !strings.Contains(out, want) {
		t.Errorf("deleted binary not reported with its hash %s:\n%s", want, out)
	}
}

func TestProcDetailCapsHugeCmdline(t *testing.T) {
	sh, _ := exec.LookPath("sh")
	long := strings.Repeat("A", 3*maxCmdline)
	cmd := sleeper(t, sh, nil, "-c", "sleep 30", "x", long)
	st, out := procAsk(t, cmd.Process.Pid)
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "cmdline:") {
			line = l
		}
	}
	if !strings.HasSuffix(line, "[truncated]") || strings.Count(line, "A") > maxCmdline || strings.Count(line, "A") < maxCmdline/2 {
		t.Errorf("cmdline not capped (%d A's):\n%s", strings.Count(line, "A"), out)
	}
}

func TestProcDetailSockets(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	c, _ := net.Dial("tcp", l.Addr().String())
	defer c.Close()
	st, out := procAsk(t, os.Getpid())
	if !st.OK || !strings.Contains(out, "socket:") || !strings.Contains(out, l.Addr().String()) {
		t.Errorf("own sockets not mapped:\n%s", out)
	}
}

func TestProcDetailUnknownPID(t *testing.T) {
	st, _ := procAsk(t, protocol.MaxPID)
	if st.OK || !st.Refused {
		t.Errorf("%+v", st)
	}
}

// Once /proc/PID is open, a recycled PID cannot swap in another process:
// reads through the old directory fail.
func TestProcDirDoesNotFollowReuse(t *testing.T) {
	sleep, _ := exec.LookPath("sleep")
	cmd := exec.Command(sleep, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := New(nil)
	d, err := r.openProc(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if _, err := d.stat(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if _, err := d.stat(); err == nil {
		t.Fatal("stat through a dead process's directory still worked")
	}
}

func TestParseStatOddComm(t *testing.T) {
	s, err := parseStat([]byte("42 (a) b) (c) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0"))
	if err != nil || s.comm != "a) b) (c" || s.ppid != 7 || s.startTicks != 12345 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := parseStat([]byte("42 no parens")); err == nil {
		t.Fatal("malformed stat accepted")
	}
}

func TestEnvNames(t *testing.T) {
	n, odd := envNames([]byte("A=1\x00B_2=secret\x00=x\x00bad-name=1\x00A=2\x00\x00"))
	if strings.Join(n, ",") != "A,B_2" || odd != 2 {
		t.Fatalf("%v %d", n, odd)
	}
}

func TestStartTimeBounded(t *testing.T) {
	boot := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := startTime(boot, 150*clkTck); !got.Equal(boot.Add(150 * time.Second)) {
		t.Fatalf("got %v", got)
	}
	if !startTime(boot, ^uint64(0)).IsZero() || !startTime(time.Time{}, 1).IsZero() {
		t.Fatal("out-of-range ticks gave a time")
	}
}
