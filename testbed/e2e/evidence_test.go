//go:build e2e

package e2e

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// inTarget runs a command in the target container.
func inTarget(t *testing.T, user string, args ...string) (string, error) {
	t.Helper()
	full := append([]string{"compose", "-f", filepath.Join(bedDir(t), "docker-compose.yml"), "exec", "-T", "-u", user, "target"}, args...)
	b, err := exec.Command("docker", full...).CombinedOutput()
	return string(b), err
}

// The root helper sees owners of every socket; agent-ro's own
// listening_ports cannot name a root process.
func TestMCPNetConnections(t *testing.T) {
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "net_connections", map[string]any{"host": "web-1"})
	expect(t, "net_connections", out, false, isErr, []string{"LISTEN", ":22", "/sshd/root", "<untrusted-output"}, nil)

	out, isErr = call(t, cs, "listening_ports", map[string]any{"host": "web-1"})
	expect(t, "listening_ports (agent-ro view)", out, false, isErr, []string{":22"}, []string{"sshd"})

	// The tool is denied to an identity whose rule does not grant it.
	logs := session(t, "log-bot")
	out, isErr = call(t, logs, "net_connections", map[string]any{"host": "web-1"})
	expect(t, "net_connections not granted", out, true, isErr, []string{"refused"}, nil)
}

// proc_detail hashes the binary a root process really runs.
func TestMCPProcDetail(t *testing.T) {
	sum, err := inTarget(t, "root", "sha256sum", "/usr/sbin/sshd")
	if err != nil {
		t.Fatal(err)
	}
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "proc_detail", map[string]any{"host": "web-1", "pid": 1})
	expect(t, "proc_detail", out, false, isErr, []string{"/usr/sbin/sshd", strings.Fields(sum)[0], "env names:", "user:"}, []string{"deleted:"})
	out, isErr = call(t, cs, "proc_detail", map[string]any{"host": "web-1", "pid": 4194304})
	expect(t, "proc_detail missing pid", out, true, isErr, []string{"no process"}, nil)
}

// Only agent-ro may open the root helper's socket.
func TestRootSocketPermissions(t *testing.T) {
	out, err := inTarget(t, "root", "stat", "-c", "%a %U %G", "/run/ssh-mcp/root.sock")
	if err != nil || strings.TrimSpace(out) != "660 root agent-ro" {
		t.Fatalf("root.sock: %q %v", out, err)
	}
	out, _ = inTarget(t, "root", "id", "-nG", "agent-sftp")
	if strings.Contains(out, "agent-ro") {
		t.Fatalf("agent-sftp is in agent-ro's group: %s", out)
	}
	// The helper process keeps only the capabilities it needs.
	out, err = inTarget(t, "root", "sh", "-c", `for p in /proc/[0-9]*; do if grep -q -- '--root-report' $p/cmdline 2>/dev/null; then grep -E '^Cap(Eff|Bnd)|^NoNewPrivs|^Seccomp:' $p/status; break; fi; done`)
	if err != nil {
		t.Fatal(err)
	}
	// CAP_DAC_READ_SEARCH(2) CAP_NET_ADMIN(12) CAP_NET_RAW(13) CAP_SYS_PTRACE(19) = 0x83004
	for _, want := range []string{"CapEff:\t0000000000083004", "CapBnd:\t0000000000083004", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(out, want) {
			t.Errorf("root helper status lacks %q:\n%s", want, out)
		}
	}
}
