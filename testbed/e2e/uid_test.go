//go:build e2e

package e2e

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func composeOut(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose"}, args...)...)
	cmd.Dir = bedDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The bootstrap gives each account a fixed uid == gid from the reserved
// range and skips ids already in use: the target image holds 61000 with an
// account and 61001 with a file under /srv.
func TestReservedIDs(t *testing.T) {
	for user, want := range map[string]string{"agent-ro": "61002", "agent-sftp": "61003"} {
		if got := composeOut(t, "exec", "-T", "target", "id", "-u", user); got != want {
			t.Errorf("%s uid %s, want %s", user, got, want)
		}
		if got := composeOut(t, "exec", "-T", "target", "id", "-g", user); got != want {
			t.Errorf("%s gid %s, want %s", user, got, want)
		}
	}
}

// Migration of a host bootstrapped before fixed ids, in a throwaway copy of
// the target image (usermod runs in a private pid namespace, which needs
// CAP_SYS_ADMIN and a fresh /proc).
func TestUIDMigration(t *testing.T) {
	root := filepath.Dir(bedDir(t))
	cmd := exec.Command("docker", "run", "--rm", "--cap-add", "SYS_ADMIN",
		"--security-opt", "apparmor=unconfined", "--security-opt", "systempaths=unconfined",
		"-v", filepath.Join(root, "deploy")+":/deploy:ro",
		"-v", filepath.Join(bedDir(t), "target", "uid-migration-test.sh")+":/uid-migration-test.sh:ro",
		"ssh-mcp-testbed-target", "bash", "/uid-migration-test.sh")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "uid migration ok") {
		t.Fatalf("migration test: %v\n%s", err, out)
	}
	t.Log(tail(string(out), 3))
}

// A process outside any ssh-mcp session running under agent-ro's uid (what
// a container's redis looks like on a host with a shared uid) makes the
// helper warn; the server records it with the call, and the agent's output
// is unchanged.
func TestSharedUIDWarning(t *testing.T) {
	composeOut(t, "exec", "-d", "-u", "agent-ro", "target", "sleep", "45")
	t.Cleanup(func() {
		_ = exec.Command("docker", "compose", "-f", filepath.Join(bedDir(t), "docker-compose.yml"), "exec", "-T", "target", "pkill", "-u", "agent-ro", "-x", "sleep").Run()
	})
	time.Sleep(500 * time.Millisecond)
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "host_overview", map[string]any{"host": "web-1"})
	expect(t, "host_overview", out, false, isErr, []string{"== disk =="}, []string{"WARNING", "shared with"})
	time.Sleep(500 * time.Millisecond)
	logs := composeOut(t, "logs", "--no-color", "server")
	if !strings.Contains(logs, "helper warning") || !strings.Contains(logs, "(agent-ro) is shared with 1 process(es)") || !strings.Contains(logs, " sleep") {
		t.Fatalf("no helper warning in the server log:\n%s", tail(logs, 20))
	}
}
