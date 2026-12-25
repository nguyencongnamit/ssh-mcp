//go:build e2e

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The check-in agent route. web-1 (SSH) and web-1a (agent) are the same
// container, so every tool must give the same answer over both routes;
// web-3 is an agent-only host with no inbound port.

func inSvc(t *testing.T, svc, user string, args ...string) (string, error) {
	t.Helper()
	full := append([]string{"compose", "-f", filepath.Join(bedDir(t), "docker-compose.yml"), "exec", "-T", "-u", user, svc}, args...)
	b, err := exec.Command("docker", full...).CombinedOutput()
	return string(b), err
}

func TestAgentListHosts(t *testing.T) {
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "list_hosts", map[string]any{})
	if isErr {
		t.Fatal(out)
	}
	line := func(id string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, id+"\t") {
				return l
			}
		}
		t.Fatalf("no %s in:\n%s", id, out)
		return ""
	}
	for id, want := range map[string][]string{
		"web-1":  {"route=ssh", "trust=agent-ro"},
		"web-1a": {"route=agent", "routes=agent", "trust=agent+root-report", "last_check_in=2"},
		"web-3":  {"route=agent", "routes=agent", "trust=agent+root-report", "last_check_in=2"},
	} {
		l := line(id)
		for _, w := range want {
			if !strings.Contains(l, w) {
				t.Errorf("%s: missing %q in %q", id, w, l)
			}
		}
	}
	if strings.Contains(line("web-3"), "ssh") {
		t.Errorf("agent-only web-3 offers SSH: %q", line("web-3"))
	}
}

var (
	wrapperRe = regexp.MustCompile(`<untrusted-output host="[^"]*"`)
	// How each transport prefixes a refusal from the host (the reason
	// after it must match).
	errPrefixRe = regexp.MustCompile(`error: (helper failed \(exit \d+\): |refused by target helper: |agent: )*(ssh-mcp-helper: )?`)
	// Values that change between two reads of the same machine.
	volatileRe = regexp.MustCompile(`(?m)(up \d+[^,\n]*|load average[^\n]*|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z)`)
)

func normalise(s string) string {
	s = wrapperRe.ReplaceAllString(s, `<untrusted-output host="X"`)
	s = strings.ReplaceAll(s, "web-1a", "web-1")
	s = errPrefixRe.ReplaceAllString(s, "error: ")
	return volatileRe.ReplaceAllString(s, "~")
}

// Same machine, same answers, same refusals, over SSH and over the agent.
func TestAgentRouteParity(t *testing.T) {
	cs := session(t, "ops-bot")
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"read_file", map[string]any{"path": "/var/log/app/app.log"}},
		{"read_file", map[string]any{"path": "/etc/app/app.conf"}},
		{"tail_file", map[string]any{"path": "/var/log/app/app.log", "lines": 2}},
		{"list_dir", map[string]any{"path": "/var/log/app"}},
		{"persistence", map[string]any{"days": 30}},
		{"proc_detail", map[string]any{"pid": 1}},
		// Refusals.
		{"read_file", map[string]any{"path": "/etc/shadow"}},
		{"read_file", map[string]any{"path": "/etc/app/.env"}},
		{"read_file", map[string]any{"path": "/var/log/app/link-to-root"}},
		{"read_file", map[string]any{"path": "/var/log/app/../../etc/shadow"}},
		{"list_dir", map[string]any{"path": "/root"}},
		{"proc_detail", map[string]any{"pid": 4194304}},
	} {
		t.Run(fmt.Sprintf("%s %v", c.tool, c.args), func(t *testing.T) {
			a := map[string]any{"host": "web-1"}
			b := map[string]any{"host": "web-1a"}
			for k, v := range c.args {
				a[k], b[k] = v, v
			}
			viaSSH, errSSH := call(t, cs, c.tool, a)
			viaAgent, errAgent := call(t, cs, c.tool, b)
			if errSSH != errAgent || normalise(viaSSH) != normalise(viaAgent) {
				t.Fatalf("routes differ (isError %v / %v)\n--- ssh:\n%s\n--- agent:\n%s", errSSH, errAgent, viaSSH, viaAgent)
			}
		})
	}
}

var s3ObjectRe = regexp.MustCompile(`object: s3://evidence/(\S+)\nsha256: ([0-9a-f]{64})`)

// The planted intrusion is found on the agent-only host, and the evidence
// goes from the host straight to the bucket: the hash MinIO holds is the
// one reported, the sidecar is there, and the server's directory sink got
// nothing.
func TestAgentImplantDetectionAndEvidence(t *testing.T) {
	cs := session(t, "ops-bot")
	out, isErr := call(t, cs, "incident_snapshot", map[string]any{"host": "web-3", "reason": "INC-0001 e2e agent route", "hours": 2})
	expect(t, "incident_snapshot over the agent", out, false, isErr, []string{
		"runs a DELETED binary: /var/tmp/.kworkerd (deleted)",
		"-> 10.247.71.10:4444 by ",
		"user crontab /var/spool/cron",
		"svc-backup has 1 authorized key(s)",
		"/etc/ld.so.preload loads",
		"reason: INC-0001 e2e agent route", "state:  complete", "<untrusted-output",
	}, []string{"testbed-not-a-secret"})
	m := s3ObjectRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no s3 object in:\n%s", out)
	}
	if !strings.HasPrefix(m[1], "agent/") {
		t.Errorf("key %q outside the agent prefix", m[1])
	}
	mc := func(args ...string) string {
		t.Helper()
		o, err := inSvc(t, "minio", "minio", append([]string{"mc", "--insecure"}, args...)...)
		if err != nil {
			t.Fatalf("mc %v: %v\n%s", args, err, o)
		}
		return o
	}
	sum := mc("cat", "bed/evidence/"+m[1]+".sha256")
	if !strings.HasPrefix(sum, m[2]+"  ") {
		t.Fatalf("sidecar %q, reported %s", sum, m[2])
	}
	cmd := exec.Command("docker", "compose", "-f", filepath.Join(bedDir(t), "docker-compose.yml"), "exec", "-T", "minio", "mc", "--insecure", "cat", "bed/evidence/"+m[1])
	obj, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(obj); hex.EncodeToString(h[:]) != m[2] {
		t.Fatalf("object hash %x, reported %s", h, m[2])
	}
	zr, err := gzip.NewReader(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		files++
		if bytes.Contains(body, []byte("testbed-not-a-secret")) || bytes.Contains(body, []byte("$6$")) {
			t.Fatalf("secret in %s", h.Name)
		}
	}
	if files < 5 {
		t.Fatalf("archive has %d files", files)
	}
	if o, _ := inServer(t, "sh", "-c", "find /var/lib/ssh-mcp/data/evidence -path '*web-3*' -type f 2>/dev/null | wc -l"); strings.TrimSpace(o) != "0" {
		t.Fatalf("evidence for web-3 passed through the server: %s", o)
	}
}

// web-3 has no listening socket of any kind, and nothing reaches it over
// SSH: it has no address, so there is nothing for the server to dial.
func TestAgentOnlyHostHasNoInboundPort(t *testing.T) {
	out, err := inSvc(t, "agenthost", "root", "ss", "-H", "-tuwln")
	if err != nil {
		t.Fatal(err, out)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		// Docker's embedded DNS resolver lives in every container's
		// network namespace on 127.0.0.11; it is not part of the host.
		if l != "" && !strings.Contains(l, "127.0.0.11:") {
			t.Errorf("listening socket on the agent-only host: %s", l)
		}
	}
	pid, _ := inSvc(t, "agenthost", "root", "pgrep", "-u", "agent-ro", "-f", "ssh-mcp-agent run")
	if strings.TrimSpace(pid) == "" {
		t.Fatal("agent not running as agent-ro")
	}
	if o, _ := inSvc(t, "agenthost", "root", "pgrep", "-x", "sshd"); strings.TrimSpace(o) != "" {
		t.Fatal("sshd running on the agent-only host")
	}
	cs := session(t, "ops-bot")
	o, isErr := call(t, cs, "sandbox_exec", map[string]any{"host": "web-3", "command": "ls /mirror"})
	expect(t, "sandbox_exec on an agent-only host", o, true, isErr, []string{"agent"}, nil)
}

// The evidence journal (on for web-3 only) records the planted beacon's
// connection; recent_activity is not offered over SSH.
func TestAgentRecentActivity(t *testing.T) {
	cs := session(t, "ops-bot")
	var out string
	deadline := time.Now().Add(40 * time.Second)
	for {
		o, isErr := call(t, cs, "recent_activity", map[string]any{"host": "web-3", "hours": 1, "kind": "net"})
		out = o
		if !isErr && strings.Contains(o, "10.247.71.10:4444") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("beacon not in the journal:\n%s", out)
		}
		time.Sleep(3 * time.Second)
	}
	o, isErr := call(t, cs, "recent_activity", map[string]any{"host": "web-1a", "hours": 1})
	expect(t, "journal off on web-1a", o, true, isErr, []string{"journal"}, nil)
	o, isErr = call(t, cs, "recent_activity", map[string]any{"host": "web-1", "hours": 1})
	expect(t, "not over SSH", o, true, isErr, []string{"agent"}, nil)
}

// Incident mode off in the host's own floor wins over the server's policy:
// web-1a allows memory capture locally, web-3 does not.
func TestAgentLocalFloorWins(t *testing.T) {
	cs := session(t, "ops-bot")
	o, isErr := call(t, cs, "memory_capture", map[string]any{"host": "web-3", "reason": "INC-0001 e2e local floor"})
	expect(t, "memory_capture off locally", o, true, isErr, []string{"memory"}, nil)
}
