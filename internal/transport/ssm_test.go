package transport

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

// fakeAWS mimics `aws ssm start-session`: like the real CLI it starts a
// long-lived child (session-manager-plugin) that holds the session, prints
// the plugin's session line, then relays stdin to stdout like a tunnel.
// `aws ssm terminate-session` records its arguments. The plugin stand-in
// ignores SIGTERM, as a wedged plugin would.
const fakeAWS = `#!/bin/sh
dir=$(dirname "$0")
case "$1 $2" in
"ssm start-session")
  sh -c 'trap "" TERM; while :; do sleep 1; done' &
  echo $! > "$dir/plugin.pid"
  printf '\nStarting session with SessionId: botrole-0a1b2c3d4e5f60718\n'
  printf 'SSH-2.0-FakeTunnel\r\n'
  cat
  ;;
"ssm terminate-session")
  echo "$*" >> "$dir/terminated"
  ;;
*) echo "unexpected: $*" >&2; exit 9;;
esac
`

func fakeSSM(t *testing.T) (*SSM, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "aws")
	if err := os.WriteFile(bin, []byte(fakeAWS), 0o755); err != nil {
		t.Fatal(err)
	}
	return &SSM{AWSBin: bin, Grace: 300 * time.Millisecond}, dir
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func pluginPID(t *testing.T, dir string) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		if b, err := os.ReadFile(filepath.Join(dir, "plugin.pid")); err == nil && len(b) > 1 {
			pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
			if err == nil {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fake plugin never started")
	return 0
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if !alive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("session-manager-plugin stand-in (pid %d) survived Close", pid)
}

var testHost = inventory.Host{ID: "i-0123456789abcdef0", Region: "xx-test-1", Profile: "fixture"}

// Each call's session must be gone when the call finishes: the CLI, the
// plugin it started, and the SSM session itself (TerminateSession).
func TestSSMCloseEndsTheWholeSession(t *testing.T) {
	s, dir := fakeSSM(t)
	c, err := s.Dial(context.Background(), testHost)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "SSH-") {
			break
		}
	}
	if _, err := c.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if line, _ := br.ReadString('\n'); line != "ping\n" {
		t.Fatalf("tunnel relay: %q", line)
	}
	if got := c.(*procConn).SessionID(); got != "botrole-0a1b2c3d4e5f60718" {
		t.Fatalf("session id: %q", got)
	}
	plugin := pluginPID(t, dir)
	start := time.Now()
	c.Close()
	waitGone(t, plugin)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("Close took %v", took)
	}
	s.Wait()
	b, _ := os.ReadFile(filepath.Join(dir, "terminated"))
	want := "ssm terminate-session --session-id botrole-0a1b2c3d4e5f60718 --region xx-test-1 --profile fixture\n"
	if string(b) != want {
		t.Fatalf("terminate-session: got %q, want %q", b, want)
	}
	c.Close() // idempotent
}

// A call that times out cancels its context; the session must end too.
func TestSSMContextCancelEndsTheSession(t *testing.T) {
	s, dir := fakeSSM(t)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := s.Dial(ctx, testHost)
	if err != nil {
		t.Fatal(err)
	}
	// Read until the session line has been seen, as the SSH handshake would.
	buf := make([]byte, 256)
	seen := ""
	for !strings.Contains(seen, "SSH-") {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		seen += string(buf[:n])
	}
	plugin := pluginPID(t, dir)
	cancel()
	waitGone(t, plugin)
	<-c.(*procConn).done
	s.Wait()
	if b, _ := os.ReadFile(filepath.Join(dir, "terminated")); !strings.Contains(string(b), "botrole-0a1b2c3d4e5f60718") {
		t.Fatalf("no terminate-session after cancel: %q", b)
	}
}

// A sequential sweep must not accumulate sessions.
func TestSSMSequentialSweepLeavesNothingBehind(t *testing.T) {
	s, dir := fakeSSM(t)
	var plugins []int
	for i := 0; i < 5; i++ {
		os.Remove(filepath.Join(dir, "plugin.pid"))
		c, err := s.Dial(context.Background(), testHost)
		if err != nil {
			t.Fatal(err)
		}
		plugins = append(plugins, pluginPID(t, dir))
		c.Close()
	}
	for _, p := range plugins {
		waitGone(t, p)
	}
	s.Wait()
}

func TestSessionIDIsValidated(t *testing.T) {
	for line, want := range map[string]string{
		"Starting session with SessionId: botrole-0a1b2c3d4e5f60718\n":    "botrole-0a1b2c3d4e5f60718",
		"Starting session with SessionId: --profile=x\n":                  "",
		"Starting session with SessionId: a;rm -rf /\n":                   "",
		"SSH-2.0-x\r\nStarting session with SessionId: late-0000000001\n": "",
	} {
		c := &procConn{}
		sn := &sessionSniffer{r: strings.NewReader(line), c: c}
		buf := make([]byte, 8) // small reads: the line spans several
		for {
			if _, err := sn.Read(buf); err != nil {
				break
			}
		}
		if got := c.SessionID(); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}
