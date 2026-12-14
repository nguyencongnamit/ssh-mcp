package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeProc(t *testing.T, root string, pid, ppid, uid int, name string) {
	t.Helper()
	d := filepath.Join(root, fmt.Sprint(pid))
	must(t, os.MkdirAll(d, 0o755))
	st := fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t%d\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\n",
		name, pid, ppid, uid, uid, uid, uid, uid, uid, uid, uid)
	must(t, os.WriteFile(filepath.Join(d, "status"), []byte(st), 0o644))
}

func TestForeignProcessesUnderHelperUID(t *testing.T) {
	root := t.TempDir()
	const ro = 999
	fakeProc(t, root, 1, 0, 0, "systemd")
	// An ssh-mcp session: sshd (root) -> sshd-session (agent-ro) -> sh -> helper -> journalctl.
	fakeProc(t, root, 100, 1, 0, "sshd")
	fakeProc(t, root, 200, 100, 0, "sshd-session")
	fakeProc(t, root, 201, 200, ro, "sshd-session")
	fakeProc(t, root, 202, 201, ro, "sh")
	fakeProc(t, root, 203, 202, ro, "ssh-mcp-helper")
	fakeProc(t, root, 204, 203, ro, "journalctl")
	// agent-ro's systemd --user manager.
	fakeProc(t, root, 300, 1, ro, "systemd")
	fakeProc(t, root, 301, 300, ro, "(sd-pam)")
	// A container: containerd-shim (root) -> redis-server and postgres, uid 999.
	fakeProc(t, root, 400, 1, 0, "containerd-shim")
	fakeProc(t, root, 401, 400, ro, "redis-server")
	fakeProc(t, root, 402, 400, ro, "postgres")
	fakeProc(t, root, 403, 402, ro, "postgres")
	// A container process that names itself like a session program does not
	// get away with it unless its ancestry is sshd.
	fakeProc(t, root, 404, 400, ro, "(sd-pam)")
	// Another uid entirely.
	fakeProc(t, root, 500, 400, 1000, "node")

	got := ForeignProcesses(root, ro)
	var pids []string
	for _, p := range got {
		pids = append(pids, fmt.Sprintf("%d:%s", p.PID, p.Name))
	}
	if strings.Join(pids, ",") != "401:redis-server,402:postgres,403:postgres,404:(sd-pam)" {
		t.Fatalf("foreign processes: %v", pids)
	}
	w := SharedUIDWarning(root, ro, "agent-ro")
	for _, want := range []string{"uid 999 (agent-ro)", "4 process(es)", "pid 401 redis-server", "MIGRATE_IDS=1"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning missing %q: %s", want, w)
		}
	}
	if w := SharedUIDWarning(root, 61000, "agent-ro"); w != "" {
		t.Errorf("unexpected warning for a clean uid: %s", w)
	}
}

func TestSharedUIDWarningListsAtMostFive(t *testing.T) {
	root := t.TempDir()
	fakeProc(t, root, 1, 0, 0, "systemd")
	for i := 0; i < 8; i++ {
		fakeProc(t, root, 10+i, 1, 999, "worker")
	}
	if w := SharedUIDWarning(root, 999, "agent-ro"); !strings.Contains(w, "and 3 more") || strings.Count(w, "pid ") != 5 {
		t.Fatalf("got %s", w)
	}
}
