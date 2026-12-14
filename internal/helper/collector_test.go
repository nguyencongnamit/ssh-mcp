package helper

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// ------------------------------------------------------------------ packages

func TestPackagesDpkgAndRPM(t *testing.T) {
	f := newFixture(t)
	f.fakeBin(t, "dpkg-query", `for a in "$@"; do echo "ARG:$a" >&2; done
printf 'ii \tzlib1g\t1:1.2.13.dfsg-1\tamd64\n'
printf 'rc \tremoved-pkg\t1.0\tamd64\n'
printf 'ii \tbash\t5.2.15-2+b7\tamd64\n'
printf 'hi \theld-pkg\t2.0\tall\n'`)
	f.fakeBin(t, "rpm", `printf 'openssl\t1:3.0.8-1.amzn2023\tx86_64\n'`)
	out, err := f.run(t, protocol.ToolPackages, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	want := "name\tversion\tarch\tmanager\n" +
		"bash\t5.2.15-2+b7\tamd64\tdpkg\n" +
		"held-pkg\t2.0\tall\tdpkg\n" +
		"openssl\t1:3.0.8-1.amzn2023\tx86_64\trpm\n" +
		"zlib1g\t1:1.2.13.dfsg-1\tamd64\tdpkg\n"
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestPackagesArgvIsFixed(t *testing.T) {
	f := newFixture(t)
	// The fakes report their own argv as the package name.
	f.fakeBin(t, "dpkg-query", `printf 'ii \targc=%s,%s\tv\ta\n' "$#" "$1"`)
	f.fakeBin(t, "rpm", `printf 'argc=%s,%s,%s\tv\ta\n' "$#" "$1" "$2"`)
	out, err := f.run(t, protocol.ToolPackages, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "argc=2,-W\t") || !strings.Contains(out, "argc=3,-qa,--queryformat\t") {
		t.Fatalf("unexpected argv:\n%s", out)
	}
	if _, err := f.run(t, protocol.ToolPackages, `{"name":"x; id"}`); err == nil {
		t.Fatal("packages accepted an argument")
	}
}

func TestPackagesUnavailable(t *testing.T) {
	f := newFixture(t)
	out, err := f.run(t, protocol.ToolPackages, `{}`)
	if err != nil || !strings.Contains(out, "# unavailable") {
		t.Fatalf("got %q, %v", out, err)
	}
}

// ------------------------------------------------------------ sshd_effective

// fakeSSHD mimics OpenSSH 8.9: -V is not an option, prints usage with the
// version and exits 1; -T as non-root cannot load the host keys.
const fakeSSHD89 = `case "$1" in
-V) echo "unknown option -- V" >&2; echo "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022" >&2; echo "usage: sshd [-46DdeiqTt]" >&2; exit 1;;
-T) echo "sshd: no hostkeys available -- exiting." >&2; exit 1;;
*) echo "unexpected argv: $*" >&2; exit 9;;
esac`

const fakeSSHDOK = `case "$1" in
-V) echo "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13" >&2; exit 0;;
-T) printf 'port 22\npasswordauthentication no\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\naddressfamily any\n';;
*) exit 9;;
esac`

func noReports(f *fixture) { f.h.ReportSocket = filepath.Join(f.root, "no-such.sock") }

func TestSSHDEffectiveUnavailableIsNotAFailure(t *testing.T) {
	f := newFixture(t)
	noReports(f)
	f.fakeBin(t, "sshd", fakeSSHD89)
	out, err := f.run(t, protocol.ToolSSHDEffective, `{}`)
	if err != nil {
		t.Fatalf("unavailable must not fail the call: %v", err)
	}
	for _, want := range []string{"# source: agent-ro", "# version: OpenSSH_8.9p1", "# unavailable: sshd -T needs root", "no hostkeys available", "ROOT_REPORTS=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestSSHDEffectiveAsAgent(t *testing.T) {
	f := newFixture(t)
	noReports(f)
	f.fakeBin(t, "sshd", fakeSSHDOK)
	out, err := f.run(t, protocol.ToolSSHDEffective, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	want := "# source: agent-ro\n# version: OpenSSH_9.6p1\naddressfamily any\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\npasswordauthentication no\nport 22\n"
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

// testPeerUID exercises the real SO_PEERCRED check on Linux (CI) and
// disables it elsewhere.
func testPeerUID() int {
	if runtime.GOOS == "linux" {
		return os.Getuid()
	}
	return -1
}

// startReports runs a ReportServer on a short socket path (macOS limits
// Unix socket paths to 104 bytes).
func startReports(t *testing.T, f *fixture) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "smr")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "r.sock")
	l, err := net.Listen("unix", sock)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := &ReportServer{Helper: f.h, AllowUID: testPeerUID()}
	go func() { _ = srv.Serve(ctx, l) }()
	f.h.ReportSocket = sock
}

func TestSSHDEffectiveThroughRootReports(t *testing.T) {
	f := newFixture(t)
	f.fakeBin(t, "sshd", fakeSSHDOK)
	startReports(t, f)
	out, err := f.run(t, protocol.ToolSSHDEffective, `{}`)
	if err != nil || !strings.HasPrefix(out, "# source: root-report\n# version: OpenSSH_9.6p1\n") || !strings.Contains(out, "\nport 22\n") {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestRootReportsAnswerOnlyKnownReports(t *testing.T) {
	f := newFixture(t)
	f.fakeBin(t, "sshd", fakeSSHDOK)
	startReports(t, f)
	for _, req := range []string{"read_file /etc/shadow", "sshd_effective; id", "authorized_keys -f /etc/shadow", strings.Repeat("A", 200)} {
		c, err := net.Dial("unix", f.h.ReportSocket)
		must(t, err)
		fmt.Fprintf(c, "%s\n", req)
		var b bytes.Buffer
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = b.ReadFrom(c)
		c.Close()
		if strings.Contains(b.String(), "port 22") || strings.Contains(b.String(), `"kind"`) {
			t.Errorf("%q answered with a report:\n%s", req, b.String())
		}
	}
}

func TestRootReportsRefuseOtherPeers(t *testing.T) {
	f := newFixture(t)
	f.fakeBin(t, "sshd", fakeSSHDOK)
	startReports(t, f)
	// Rebuild the server with a uid that is not ours: the connection must be
	// closed unanswered, and the helper must fall back to agent-ro.
	dir, err := os.MkdirTemp("/tmp", "smr")
	must(t, err)
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "r.sock")
	l, err := net.Listen("unix", sock)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = (&ReportServer{Helper: f.h, AllowUID: os.Getuid() + 4242}).Serve(ctx, l) }()
	f.h.ReportSocket = sock
	out, err := f.run(t, protocol.ToolSSHDEffective, `{}`)
	if err != nil || !strings.HasPrefix(out, "# source: agent-ro") {
		t.Fatalf("got %q, %v", out, err)
	}
}

// ----------------------------------------------------------- authorized_keys

type akFixture struct {
	*fixture
	edPub  ssh.PublicKey
	rsaPub ssh.PublicKey
}

func newAKFixture(t *testing.T) *akFixture {
	f := newFixture(t)
	noReports(f)
	sys := filepath.Join(f.root, "sys")
	f.h.SysRoot = sys
	uid := os.Getuid()
	home := func(u string) string { return filepath.Join(f.root, "home", u) }
	passwd := fmt.Sprintf("root:x:0:0:root:/nonexistent-root:/bin/bash\n"+
		"alice:x:%d:%d::%s:/bin/bash\nbob:x:%d:%d::%s:/bin/bash\ncarol:x:%d:%d::%s:/bin/sh\n"+
		"svc:x:%d:%d::/nonexistent:/usr/sbin/nologin\n+@netgroup::::::\nbroken-line\n",
		uid, uid, home("alice"), uid, uid, home("bob"), uid, uid, home("carol"), uid, uid)
	must(t, os.MkdirAll(filepath.Join(sys, "etc"), 0o755))
	must(t, os.WriteFile(filepath.Join(sys, "etc", "passwd"), []byte(passwd), 0o644))

	edRaw, _, _ := ed25519.GenerateKey(rand.Reader)
	edPub, _ := ssh.NewPublicKey(edRaw)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	rsaPub, _ := ssh.NewPublicKey(&rk.PublicKey)
	line := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

	for _, u := range []string{"alice", "bob", "carol"} {
		must(t, os.MkdirAll(filepath.Join(home(u), ".ssh"), 0o700))
	}
	ak := "# a comment line\n\n" +
		`from="203.0.113.0/24",no-pty ` + line(edPub) + " alice@laptop.example\n" +
		"-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
		line(rsaPub) + "\n"
	must(t, os.WriteFile(filepath.Join(home("alice"), ".ssh", "authorized_keys"), []byte(ak), 0o600))
	// bob: a symlink pointing at another file is not followed.
	must(t, os.WriteFile(filepath.Join(f.root, "elsewhere"), []byte(line(edPub)+"\n"), 0o644))
	must(t, os.Symlink(filepath.Join(f.root, "elsewhere"), filepath.Join(home("bob"), ".ssh", "authorized_keys")))
	// carol: unreadable.
	must(t, os.WriteFile(filepath.Join(home("carol"), ".ssh", "authorized_keys2"), []byte(line(edPub)+"\n"), 0o000))
	return &akFixture{fixture: f, edPub: edPub, rsaPub: rsaPub}
}

func parseJSONL(t *testing.T, out string) []map[string]any {
	t.Helper()
	var recs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON lines: %q (%v)", l, err)
		}
		recs = append(recs, m)
	}
	return recs
}

func TestAuthorizedKeysNeverPrintsKeyMaterial(t *testing.T) {
	f := newAKFixture(t)
	f.fakeBin(t, "sshd", fakeSSHD89)
	out, err := f.run(t, protocol.ToolAuthorizedKeys, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []ssh.PublicKey{f.edPub, f.rsaPub} {
		b64 := base64.StdEncoding.EncodeToString(k.Marshal())
		if strings.Contains(out, b64) || strings.Contains(out, b64[:24]) {
			t.Fatalf("key material in output:\n%s", out)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "b3BlbnNzaC1rZXkt") {
		t.Fatalf("invalid line echoed:\n%s", out)
	}
	recs := parseJSONL(t, out)
	var keys, invalid, errs []map[string]any
	for _, r := range recs {
		switch r["kind"] {
		case "key":
			keys = append(keys, r)
		case "invalid":
			invalid = append(invalid, r)
		case "error":
			errs = append(errs, r)
		}
	}
	if recs[0]["kind"] != "meta" || recs[0]["source"] != "agent-ro" || recs[len(recs)-1]["kind"] != "summary" {
		t.Fatalf("bad framing:\n%s", out)
	}
	if len(keys) != 2 {
		t.Fatalf("want 2 keys, got %d:\n%s", len(keys), out)
	}
	ed := keys[0]
	if ed["user"] != "alice" || ed["type"] != "ssh-ed25519" || ed["fingerprint"] != ssh.FingerprintSHA256(f.edPub) ||
		ed["comment"] != "alice@laptop.example" || ed["bits"] != float64(256) || ed["line"] != float64(3) {
		t.Errorf("ed25519 record wrong: %v", ed)
	}
	if opts, _ := ed["options"].([]any); len(opts) != 2 || opts[0] != `from="203.0.113.0/24"` || opts[1] != "no-pty" {
		t.Errorf("options wrong: %v", ed["options"])
	}
	if r := keys[1]; r["type"] != "ssh-rsa" || r["bits"] != float64(2048) || r["comment"] != "" {
		t.Errorf("rsa record wrong: %v", r)
	}
	if len(invalid) != 2 {
		t.Errorf("want the two private-key lines reported as invalid, got %v", invalid)
	}
	var sawLink, sawPerm bool
	for _, e := range errs {
		sawLink = sawLink || (e["user"] == "bob" && e["error"] == "is a symlink; not followed")
		sawPerm = sawPerm || (e["user"] == "carol" && e["error"] == "permission denied")
	}
	if !sawLink {
		t.Errorf("symlinked authorized_keys not refused:\n%s", out)
	}
	if os.Getuid() != 0 && !sawPerm {
		t.Errorf("unreadable file not reported:\n%s", out)
	}
	if sum := recs[len(recs)-1]; sum["keys"] != float64(2) || !strings.Contains(fmt.Sprint(sum["note"]), "root report") {
		t.Errorf("summary wrong: %v", sum)
	}
}

func TestAuthorizedKeysUsesSSHDConfigThroughRootReports(t *testing.T) {
	f := newAKFixture(t)
	f.fakeBin(t, "sshd", `case "$1" in -T) printf 'authorizedkeysfile %%h/.ssh/authorized_keys2\nauthorizedkeyscommand /usr/bin/fetch-keys\n';; *) exit 1;; esac`)
	startReports(t, f.fixture)
	out, err := f.run(t, protocol.ToolAuthorizedKeys, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	recs := parseJSONL(t, out)
	if recs[0]["source"] != "root-report" || recs[0]["authorized_keys_command"] != "/usr/bin/fetch-keys" {
		t.Fatalf("meta wrong: %v", recs[0])
	}
	for _, r := range recs {
		if r["kind"] == "key" {
			t.Fatalf("authorized_keys (not configured) was read: %v", r)
		}
	}
}

func TestExpandAuthorizedKeysFile(t *testing.T) {
	a := account{name: "alice", uid: 1001, home: "/home/alice"}
	cases := map[string]string{
		".ssh/authorized_keys":           "/home/alice/.ssh/authorized_keys",
		"%h/.ssh/keys":                   "/home/alice/.ssh/keys",
		"/etc/ssh/keys/%u":               "/etc/ssh/keys/alice",
		"/etc/ssh/keys/%U":               "/etc/ssh/keys/1001",
		"/etc/ssh/100%%/%u":              "/etc/ssh/100%/alice",
		"%h/../../etc/shadow":            "/etc/shadow", // cleaned; still opened as a key file, never echoed
		"/etc/ssh/keys/%u/../../../root": "/etc/root",
	}
	for in, want := range cases {
		if got, ok := expandAuthorizedKeysFile(in, a); !ok || got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"%x/keys", "keys%"} {
		if _, ok := expandAuthorizedKeysFile(bad, a); ok {
			t.Errorf("%q should be skipped", bad)
		}
	}
}

// ----------------------------------------------------------- reboot_required

func TestRebootRequired(t *testing.T) {
	f := newFixture(t)
	sys := filepath.Join(f.root, "sys")
	f.h.SysRoot = sys
	write := func(p, s string) {
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(sys, p)), 0o755))
		must(t, os.WriteFile(filepath.Join(sys, p), []byte(s), 0o644))
	}
	write("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n")
	write("/boot/vmlinuz-6.8.0-45-generic", "")
	write("/boot/vmlinuz-6.8.0-49-generic", "")
	write("/boot/vmlinuz-6.8.0-9-generic", "")
	write("/lib/modules/6.8.0-100-generic/modules.dep", "")
	must(t, os.MkdirAll(filepath.Join(sys, "lib/modules/6.9.0-1-leftover-empty-dir"), 0o755))
	write("/etc/debian_version", "12.8\n")

	get := func() rebootReport {
		out, err := f.run(t, protocol.ToolRebootRequired, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		var r rebootReport
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v:\n%s", err, out)
		}
		return r
	}
	r := get()
	if r.RebootRequiredFile || r.RunningKernel != "6.8.0-45-generic" || r.NewestInstalledKernel != "6.8.0-100-generic" ||
		r.KernelUpdatePending == nil || !*r.KernelUpdatePending || !r.RebootRequired || len(r.InstalledKernels) != 4 {
		t.Fatalf("kernel comparison wrong: %+v", r)
	}
	write("/run/reboot-required", "*** System restart required ***\n")
	write("/run/reboot-required.pkgs", "linux-image-6.8.0-100-generic\nlibc6\nlibc6\n")
	write("/proc/sys/kernel/osrelease", "6.8.0-100-generic\n")
	r = get()
	if !r.RebootRequiredFile || !r.RebootRequired || *r.KernelUpdatePending ||
		strings.Join(r.Packages, ",") != "linux-image-6.8.0-100-generic,libc6" {
		t.Fatalf("reboot-required file not reported: %+v", r)
	}
}

func TestRebootRequiredInContainer(t *testing.T) {
	f := newFixture(t)
	f.h.SysRoot = filepath.Join(f.root, "empty")
	out, err := f.run(t, protocol.ToolRebootRequired, `{}`)
	if err != nil || !strings.Contains(out, `"kernel_update_pending": null`) || !strings.Contains(out, `"reboot_required": false`) {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"6.8.0-49-generic", "6.8.0-45-generic", 1},
		{"6.8.0-100-generic", "6.8.0-99-generic", 1},
		{"6.1.112-122.189.amzn2023.x86_64", "6.1.115-126.197.amzn2023.x86_64", -1},
		{"5.15.0-1", "5.15.0-1", 0},
		{"6.10.0", "6.9.12", 1},
		{"6.8.0-49-generic", "6.8.0-49-lowlatency", -1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
