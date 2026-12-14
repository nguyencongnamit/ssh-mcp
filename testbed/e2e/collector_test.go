//go:build e2e

package e2e

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// compose runs docker compose in the test bed and returns its output.
func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose"}, args...)...)
	cmd.Dir = bedDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// keyBlob returns the base64 key material of the first key in a target file.
func keyBlob(t *testing.T, path string) string {
	t.Helper()
	line := compose(t, "exec", "-T", "target", "cat", path)
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "AAAA") {
			if _, err := base64.StdEncoding.DecodeString(f); err == nil {
				return f
			}
		}
	}
	t.Fatalf("no key in %s: %q", path, line)
	return ""
}

func TestMCPCollectorTools(t *testing.T) {
	cs := session(t, "ops-bot")
	h := map[string]any{"host": "web-1"}

	out, isErr := call(t, cs, "packages", h)
	expect(t, "packages", out, false, isErr, []string{"name\tversion\tarch\tmanager\n", "\nopenssh-server\t"}, []string{"unavailable"})

	out, isErr = call(t, cs, "sshd_effective", h)
	expect(t, "sshd_effective", out, false, isErr,
		[]string{"# source: root-report", "# version: OpenSSH_", "\npasswordauthentication no\n", "\nauthorizedkeysfile ", "\nexposeauthinfo "},
		[]string{"PRIVATE KEY", "unavailable"})

	alice, bob := keyBlob(t, "/home/alice/.ssh/authorized_keys"), keyBlob(t, "/home/bob/.ssh/authorized_keys")
	out, isErr = call(t, cs, "authorized_keys", h)
	expect(t, "authorized_keys", out, false, isErr,
		[]string{`"source":"root-report"`, `"user":"alice"`, `"user":"bob"`, `"type":"ssh-ed25519"`, `"fingerprint":"SHA256:`,
			`"comment":"alice@example.test"`, `"options":["from=\"203.0.113.0/24\"","no-pty"]`, `"kind":"summary"`},
		[]string{alice, bob, alice[20:60], bob[20:60], `"error"`})

	out, isErr = call(t, cs, "auth_summary", map[string]any{"host": "web-1", "since_seconds": 7 * 24 * 3600})
	expect(t, "auth_summary", out, false, isErr,
		[]string{`"user": "alice"`, `"method": "publickey"`, `"source": "203.0.113.10"`, `"user": "bob"`, `"source": "192.0.2.20"`,
			`"key": "198.51.100.7"`, `"count": 6`, `"total": 7`, `"invalid_user_attempts"`, `"/usr/bin/systemctl status nginx"`,
			`"program": "useradd"`, `.1.gz"`},
		[]string{`"skipped": "denied`, `"truncated": true`})

	out, isErr = call(t, cs, "reboot_required", h)
	expect(t, "reboot_required", out, false, isErr,
		[]string{`"reboot_required": true`, `"reboot_required_file": true`, `"linux-image-fixture"`, `"running_kernel": "`}, nil)
}

// Without the root report service, sshd_effective answers "unavailable"
// (not an error) and authorized_keys falls back to what agent-ro can read.
func TestMCPCollectorWithoutRootReports(t *testing.T) {
	cs := session(t, "ops-bot")
	h := map[string]any{"host": "web-1"}
	compose(t, "exec", "-T", "target", "pkill", "-x", "-f", "/usr/local/libexec/ssh-mcp-helper --root-reports")
	t.Cleanup(func() {
		compose(t, "exec", "-d", "target", "/usr/local/libexec/ssh-mcp-helper", "--root-reports")
		time.Sleep(time.Second)
	})
	time.Sleep(500 * time.Millisecond)

	out, isErr := call(t, cs, "sshd_effective", h)
	expect(t, "sshd_effective without root", out, false, isErr,
		[]string{"# source: agent-ro", "# version: OpenSSH_", "# unavailable: sshd -T needs root", "ROOT_REPORTS=1"}, nil)

	out, isErr = call(t, cs, "authorized_keys", h)
	expect(t, "authorized_keys without root", out, false, isErr,
		[]string{`"source":"agent-ro"`, `"comment":"alice@example.test"`, `"user":"bob"`, `"error":"permission denied"`},
		[]string{`"comment":"bob@example.test"`})
}

// The root report socket is root:agent-ro 0660, and the service refuses
// anything but the two report names.
func TestRootReportSocket(t *testing.T) {
	out := compose(t, "exec", "-T", "target", "stat", "-c", "%U:%G %a", "/run/ssh-mcp/reports.sock")
	if strings.TrimSpace(out) != "root:agent-ro 660" {
		t.Fatalf("socket ownership/mode: %q", out)
	}
	// The helper is the only client agent-ro has, and its requests are the
	// typed tools; a raw request naming a report is just an unknown tool.
	out2, code := helperCall(t, nil, `{"tool":"sshd_effective","args":{"report":"read_file"}}`)
	if code != 2 {
		t.Fatalf("extra argument accepted (exit %d): %s", code, out2)
	}
}
