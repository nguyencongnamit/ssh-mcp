//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// persistence finds the planted crontab, key and preload line, and shows
// the key as a fingerprint only.
func TestMCPPersistence(t *testing.T) {
	fp, err := inTarget(t, "root", "ssh-keygen", "-lf", "/home/svc-backup/.ssh/authorized_keys")
	if err != nil {
		t.Fatal(fp, err)
	}
	body, _ := inTarget(t, "root", "cut", "-d", " ", "-f", "2", "/home/svc-backup/.ssh/authorized_keys")
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "persistence", map[string]any{"host": "web-1", "days": 30})
	expect(t, "persistence", out, false, isErr, []string{
		"# look first:", "user crontab /var/spool/cron", "svc-backup", "/tmp/.kworkerd",
		strings.Fields(fp)[1], `comment="implant@testbed"`, "has 1 authorized key(s) but no login shell",
		"/etc/ld.so.preload loads", "libc.so.6",
	}, []string{strings.TrimSpace(body), "$6$"})
}

func inServer(t *testing.T, args ...string) (string, error) {
	t.Helper()
	full := append([]string{"compose", "-f", filepath.Join(bedDir(t), "docker-compose.yml"), "exec", "-T", "-u", "root", "server"}, args...)
	b, err := exec.Command("docker", full...).CombinedOutput()
	return string(b), err
}

var objectRe = regexp.MustCompile(`object: file://(\S+)\nsha256: ([0-9a-f]{64})`)

// incident_snapshot finds all five pieces of the planted intrusion
// (implant.sh) and stores an archive whose hash matches what it reported.
func TestMCPIncidentSnapshot(t *testing.T) {
	fp, err := inTarget(t, "root", "ssh-keygen", "-lf", "/home/svc-backup/.ssh/authorized_keys")
	if err != nil {
		t.Fatal(fp, err)
	}
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "incident_snapshot", map[string]any{"host": "web-1", "reason": "INC-0001 e2e planted implant", "hours": 2})
	expect(t, "incident_snapshot", out, false, isErr, []string{
		"runs a DELETED binary: /var/tmp/.kworkerd (deleted)", // 1. process from a deleted binary
		"-> 10.247.71.10:4444 by ",                            // 2. outbound connection to the test bed listener
		"user crontab /var/spool/cron",                        // 3. user crontab
		"svc-backup has 1 authorized key(s)",                  // 4. authorized_keys entry
		"/etc/ld.so.preload loads",                            // 5. ld.so.preload line
		"reason: INC-0001 e2e planted implant", "state:  complete", "<untrusted-output",
	}, []string{"testbed-not-a-secret"})

	m := objectRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no object in:\n%s", out)
	}
	got, err := inServer(t, "sha256sum", m[1])
	if err != nil || strings.Fields(got)[0] != m[2] {
		t.Fatalf("stored archive hash %q, reported %s (%v)", got, m[2], err)
	}
	side, _ := inServer(t, "cat", m[1]+".sha256")
	if !strings.HasPrefix(side, m[2]+"  ") {
		t.Fatalf("sidecar %q", side)
	}
	// The key is in the archive as a fingerprint, the token nowhere.
	listing, err := inServer(t, "tar", "-xzOf", m[1], "persistence.txt")
	if err != nil || !strings.Contains(listing, strings.Fields(fp)[1]) {
		t.Fatalf("fingerprint not in persistence.txt (%v)", err)
	}
	all, _ := inServer(t, "tar", "-xzOf", m[1])
	if strings.Contains(all, "testbed-not-a-secret") || strings.Contains(all, "$6$") {
		t.Fatal("secret in the archive")
	}
}

func TestMCPIncidentSnapshotRefusals(t *testing.T) {
	cs := session(t, "ops-bot")
	for _, c := range []struct {
		host   string
		reason any
		want   string
	}{
		{"web-2", "INC-0001 expired entry", "expired at 2026-01-01T00:00:00Z"},
		{"web-1", nil, "reason"},
		{"web-1", "x;id", "reason"},
	} {
		args := map[string]any{"host": c.host}
		if c.reason != nil {
			args["reason"] = c.reason
		}
		out, isErr := call(t, cs, "incident_snapshot", args)
		expect(t, "incident_snapshot "+c.host, out, true, isErr, []string{c.want}, nil)
	}
	out, isErr := call(t, session(t, "log-bot"), "incident_snapshot", map[string]any{"host": "web-1", "reason": "INC-0001 not mine"})
	expect(t, "incident_snapshot as log-bot", out, true, isErr, []string{"refused"}, nil)
}

// consoleApprove approves request id through the real console, as a second
// person would.
func consoleApprove(t *testing.T, id string) {
	t.Helper()
	pw, err := os.ReadFile(filepath.Join(bedDir(t), "state", "console.password"))
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body url.Values) (int, string) {
		req, _ := http.NewRequest(method, "http://127.0.0.1:18473"+path, strings.NewReader(body.Encode()))
		req.SetBasicAuth("admin", strings.TrimSpace(string(pw)))
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, page := do("GET", "/approvals", nil)
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if code != 200 || m == nil || !strings.Contains(page, "/approvals/"+id+"/approve") {
		t.Fatalf("approvals page %d", code)
	}
	if code, body := do("POST", "/approvals/"+id+"/approve", url.Values{"csrf": {m[1]}}); code != http.StatusSeeOther {
		t.Fatalf("approve: %d %s", code, body)
	}
}

var requestRe = regexp.MustCompile(`request #([0-9]+) is waiting`)

// memory_capture: refused until a second person approves in the console,
// then streams the (fake) image to the sink, verified end to end.
func TestMCPMemoryCapture(t *testing.T) {
	cs := session(t, "ops-bot")
	args := map[string]any{"host": "web-1", "reason": "INC-0001 e2e memory"}
	out, isErr := call(t, cs, "memory_capture", args)
	m := requestRe.FindStringSubmatch(out)
	if !isErr || m == nil {
		t.Fatalf("first call should open a request:\n%s", out)
	}
	consoleApprove(t, m[1])
	out, isErr = call(t, cs, "memory_capture", args)
	expect(t, "memory_capture", out, false, isErr, []string{"approved by console:admin", "state:  complete"}, []string{"testbed-fake-memory-image"})
	o := objectRe.FindStringSubmatch(out)
	if o == nil {
		t.Fatalf("no object:\n%s", out)
	}
	img, err := exec.Command("sh", filepath.Join(bedDir(t), "target", "fake-avml.sh"), "--compress", "/dev/stdout").Output()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(img)
	if o[2] != hex.EncodeToString(sum[:]) {
		t.Fatalf("reported %s, image is %x", o[2], sum)
	}
	got, _ := inServer(t, "sha256sum", o[1])
	if strings.Fields(got)[0] != o[2] {
		t.Fatalf("stored %q", got)
	}
	// Single use.
	out, _ = call(t, cs, "memory_capture", args)
	if requestRe.FindStringSubmatch(out) == nil {
		t.Fatalf("approval reused:\n%s", out)
	}
}

// sandbox.evidence_paths: /opt and /var/www are mirrored (deny list still
// applies); /home shows each readable .ssh with authorized_keys only.
func TestMCPSandboxEvidencePaths(t *testing.T) {
	cs := session(t, "ops-bot")
	run := func(cmd string) (string, bool) {
		return call(t, cs, "sandbox_exec", map[string]any{"host": "web-1", "command": cmd})
	}
	out, isErr := run(`grep -rlE 'shell_exec|system\(' /targets/web-1/var/www/ /targets/web-1/opt/`)
	expect(t, "web shell hunt", out, false, isErr, []string{"/targets/web-1/var/www/html/uploads/thumb.php"}, nil)
	out, isErr = run("ls -a /targets/web-1/opt/app; cat /targets/web-1/opt/app/.env 2>&1")
	expect(t, "deny list in /opt", out, false, isErr, []string{"run.sh", "No such file"}, []string{"fake-opt-secret"})
	out, isErr = run("ls -a /targets/web-1/home/deploy /targets/web-1/home/deploy/.ssh; cat /targets/web-1/home/deploy/.ssh/authorized_keys")
	expect(t, "home_ssh", out, false, isErr, []string{".ssh", "authorized_keys", "ssh-ed25519", "implant@testbed"},
		[]string{"bash_history", "id_ed25519", "fake-deploy-private-key"})
	out, isErr = run("cat /targets/web-1/home/deploy/.bash_history /targets/web-1/home/deploy/.ssh/id_ed25519 2>&1; ls /targets/web-1/home/svc-backup/.ssh 2>&1")
	expect(t, "rest of /home hidden", out, false, isErr, []string{"No such file"}, []string{"deploy-history", "fake-deploy-private-key", "authorized_keys"})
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
	out, err = inTarget(t, "root", "sh", "-c", `p=$(pgrep -o -f '^/usr/local/libexec/ssh-mcp-helper --root-report ') && grep -E '^Cap(Eff|Bnd)|^NoNewPrivs|^Seccomp:' /proc/$p/status`)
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
