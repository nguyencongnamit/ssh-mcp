//go:build linux

package rootreport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// The test binary doubles as the per-request child and as a seccomp probe.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--root-report-conn":
			r := New(nil) // no CA: any request is refused by the child itself
			r.DropCaps = nil
			uid, _ := strconv.Atoi(os.Getenv("SSH_MCP_AGENT_UID"))
			if err := ServeConn(context.Background(), r, uid); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			os.Exit(0)
		case "--sleep":
			// A planted process for proc_detail tests (a copy of this
			// binary, independent of the system's coreutils).
			time.Sleep(30 * time.Second)
			os.Exit(0)
		case "--narrow-probe":
			// As under the unit: no CAP_SETPCAP, memory caps present.
			start := append(append([]uintptr(nil), CapsReport...), CapsMemory...)
			if err := setCaps(start); err != nil {
				if errors.Is(err, errNoAllThreads) {
					os.Exit(3)
				}
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			before, _ := EffectiveCaps()
			var report uint64
			for _, c := range CapsReport {
				report |= 1 << c
			}
			if err := NarrowCaps(CapsReport); err != nil {
				fmt.Fprintln(os.Stderr, "narrow:", err)
				os.Exit(1)
			}
			caps, _ := EffectiveCaps()
			if caps != before&report {
				fmt.Fprintf(os.Stderr, "caps after narrow: %x, want %x\n", caps, before&report)
				os.Exit(1)
			}
			os.Exit(0)
		case "--drop-caps-probe":
			if err := DropAllCaps(); err != nil {
				if errors.Is(err, errNoAllThreads) {
					os.Exit(3)
				}
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if caps, err := EffectiveCaps(); err != nil || caps != 0 {
				fmt.Fprintf(os.Stderr, "effective caps after drop: %x %v\n", caps, err)
				os.Exit(1)
			}
			os.Exit(0)
		case "--seccomp-probe":
			// syscall.Exit skips exit hooks: coverage would try to write
			// files, which the filter refuses.
			syscall.Exit(seccompProbe(os.Args[2]))
		}
	}
	os.Exit(m.Run())
}

func testCA(t *testing.T) *ca.CA {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	c := ca.New(s)
	c.Paths = `{"allow":["/var/log/"],"deny":[]}`
	return c
}

func authInfo(cert *ssh.Certificate) string {
	return "publickey " + cert.Type() + " " + base64.StdEncoding.EncodeToString(cert.Marshal()) + "\n"
}

func reporter(c *ca.CA) *Reporter {
	r := New([]byte(c.PublicKey()))
	r.DropCaps = nil
	r.CheckBinOwner = false
	return r
}

func ask(t *testing.T, r *Reporter, tool, args, auth string) (protocol.RootStatus, string) {
	t.Helper()
	line, _ := json.Marshal(protocol.RootRequest{Tool: tool, Args: json.RawMessage(args), Auth: auth})
	var out bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(append(line, '\n')), &out}
	if err := r.Serve(context.Background(), rw); err != nil {
		t.Fatalf("serve: %v", err)
	}
	br := bufio.NewReader(&out)
	st, err := protocol.ReadStatus(br)
	if err != nil {
		t.Fatalf("status: %v (%q)", err, out.String())
	}
	rest, _ := io.ReadAll(br)
	return st, string(rest)
}

func grant(t *testing.T, c *ca.CA, g protocol.Grant) string {
	t.Helper()
	js, _ := json.Marshal(g)
	e, err := c.IssueLiveExt("test", "", map[string]string{protocol.IncidentExtension: string(js)})
	if err != nil {
		t.Fatal(err)
	}
	return authInfo(e.Cert)
}

func TestServeNeedsAValidCertificate(t *testing.T) {
	c := testCA(t)
	r := reporter(c)
	other := testCA(t)
	foreign, _ := other.IssueLive("x", "")
	for name, auth := range map[string]string{
		"none":       "",
		"garbage":    "publickey ssh-ed25519 AAAA\n",
		"foreign CA": authInfo(foreign.Cert),
	} {
		st, _ := ask(t, r, protocol.ToolNetConnections, `{}`, auth)
		if st.OK || !st.Refused || !strings.Contains(st.Error, "certificate") {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// A certificate edited after signing (validity extended).
	e, _ := c.IssueLive("x", "")
	e.Cert.ValidBefore = uint64(time.Now().Add(24 * time.Hour).Unix())
	st, _ := ask(t, r, protocol.ToolNetConnections, `{}`, authInfo(e.Cert))
	if st.OK {
		t.Error("tampered certificate accepted")
	}
}

func TestServeRefusesBadRequests(t *testing.T) {
	c := testCA(t)
	r := reporter(c)
	e, _ := c.IssueLive("x", "")
	auth := authInfo(e.Cert)
	for _, tc := range []struct{ tool, args string }{
		{protocol.ToolReadFile, `{"path":"/etc/shadow"}`},
		{"sh", `{}`},
		{protocol.ToolNetConnections, `{"x":1}`},
		{protocol.ToolProcDetail, `{"pid":"1"}`},
		{protocol.ToolProcDetail, `{"pid":-4}`},
	} {
		st, _ := ask(t, r, tc.tool, tc.args, auth)
		if st.OK || !st.Refused {
			t.Errorf("%s %s: %+v", tc.tool, tc.args, st)
		}
	}
	// Oversize line.
	var out bytes.Buffer
	big := bytes.Repeat([]byte("a"), protocol.MaxRootRequestBytes+10)
	_ = r.Serve(context.Background(), struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(big), &out})
	if !strings.Contains(out.String(), `"refused":true`) {
		t.Errorf("oversize: %s", out.String())
	}
}

func TestIncidentGrantChecks(t *testing.T) {
	c := testCA(t)
	r := reporter(c)
	plain, _ := c.IssueLive("x", "")
	future := time.Now().Add(time.Hour).Unix()
	snap := `{"reason":"INC-42 web shell"}`
	cases := map[string]struct {
		tool, args, auth, want string
	}{
		"no grant (incident mode off)": {protocol.ToolIncidentSnapshot, snap, authInfo(plain.Cert), "incident mode"},
		"expired":                      {protocol.ToolIncidentSnapshot, snap, grant(t, c, protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Reason: "INC-42 web shell", Until: time.Now().Add(-time.Minute).Unix(), Call: 7}), "expired"},
		"other tool":                   {protocol.ToolIncidentSnapshot, snap, grant(t, c, protocol.Grant{Tool: protocol.ToolMemoryCapture, Reason: "INC-42 web shell", Until: future, Call: 7, Approver: "a"}), "is for"},
		"other reason":                 {protocol.ToolIncidentSnapshot, snap, grant(t, c, protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Reason: "INC-41", Until: future, Call: 7}), "reason"},
		"no call id":                   {protocol.ToolIncidentSnapshot, snap, grant(t, c, protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Reason: "INC-42 web shell", Until: future}), "call"},
		"missing reason":               {protocol.ToolIncidentSnapshot, `{}`, grant(t, c, protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Until: future, Call: 7}), "reason is required"},
		"memory without approver":      {protocol.ToolMemoryCapture, `{"reason":"INC-42 web shell"}`, grant(t, c, protocol.Grant{Tool: protocol.ToolMemoryCapture, Reason: "INC-42 web shell", Until: future, Call: 7}), "second person"},
	}
	for name, tc := range cases {
		st, _ := ask(t, r, tc.tool, tc.args, tc.auth)
		if st.OK || !st.Refused || !strings.Contains(st.Error, tc.want) {
			t.Errorf("%s: %+v (want %q)", name, st, tc.want)
		}
	}
}

func TestNetConnectionsShowsOwner(t *testing.T) {
	c := testCA(t)
	r := reporter(c)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cl, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	e, _ := c.IssueLive("x", "")
	st, out := ask(t, r, protocol.ToolNetConnections, `{}`, authInfo(e.Cert))
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	me := fmt.Sprintf("%d/", os.Getpid())
	var est, lis bool
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, l.Addr().String()) && strings.Contains(line, me) {
			est = est || strings.Contains(line, "ESTABLISHED")
			lis = lis || strings.Contains(line, "LISTEN")
		}
	}
	if !est || !lis {
		t.Errorf("own listener/connection with pid not found:\n%s", out)
	}
}

func TestListenerChecksPeer(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "root.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lst := &Listener{L: l, AgentUID: os.Getuid() + 1, Self: self, ChildArg: "--root-report-conn", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go func() { _ = lst.Serve(ctx) }()
	st := dialStatus(t, sock)
	if st.OK || !st.Refused || !strings.Contains(st.Error, "only agent-ro") {
		t.Fatalf("stranger: %+v", st)
	}
}

func TestListenerRunsChildPerRequest(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "root.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lst := &Listener{L: l, AgentUID: os.Getuid(), Self: self, ChildArg: "--root-report-conn", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go func() { _ = lst.Serve(ctx) }()
	// The child (this test binary, with no CA) checks the peer itself and
	// then refuses the certificate: proof it ran and answered.
	st := dialStatus(t, sock)
	if st.OK || !strings.Contains(st.Error, "certificate") {
		t.Fatalf("child answer: %+v", st)
	}
}

func dialStatus(t *testing.T, sock string) protocol.RootStatus {
	t.Helper()
	c, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = c.Write([]byte(`{"tool":"net_connections","auth":"publickey x y"}` + "\n"))
	st, err := protocol.ReadStatus(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestListenPathPermissions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown the socket")
	}
	p := filepath.Join(t.TempDir(), "s", "root.sock")
	l, err := ListenPath(p, 4242)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil || st.Mode&0o777 != 0o660 || st.Gid != 4242 || st.Uid != 0 {
		t.Fatalf("socket mode %o owner %d:%d (%v)", st.Mode&0o777, st.Uid, st.Gid, err)
	}
}

func TestOpenNoFollow(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(root+"/etc", 0o755))
	must(os.MkdirAll(root+"/home/u/.ssh", 0o700))
	must(os.WriteFile(root+"/etc/shadow", []byte("root:$6$secret"), 0o600))
	must(os.WriteFile(root+"/home/u/.bashrc", []byte("alias ll='ls -l'\n"), 0o644))
	must(os.Symlink("/etc/shadow", root+"/home/u/.profile"))      // absolute link
	must(os.Symlink("../../etc", root+"/home/u/.config"))         // linked directory
	must(os.Symlink(root+"/etc", root+"/home/u/.ssh/linked-dir")) // link out of the tree
	must(syscall.Mkfifo(root+"/home/u/.zshrc", 0o644))
	must(os.Link(root+"/home/u/.bashrc", root+"/home/u/.bash_login"))

	if b, _, _, err := readNoFollow(root, "/home/u/.bashrc", 1024, nil); err != nil || !strings.Contains(string(b), "alias") {
		t.Errorf("plain file: %v", err)
	}
	for _, p := range []string{"/home/u/.profile", "/home/u/.config/shadow", "/home/u/.ssh/linked-dir/shadow"} {
		if b, _, _, err := readNoFollow(root, p, 1024, nil); err == nil || strings.Contains(string(b), "secret") {
			t.Errorf("%s followed a symlink: %q %v", p, b, err)
		}
	}
	if _, _, _, err := readNoFollow(root, "/home/u/.zshrc", 1024, nil); err == nil {
		t.Error("FIFO opened")
	}
	if _, _, _, err := readNoFollow(root, "/home/u/../../etc/shadow", 1024, nil); err == nil {
		t.Error("dot-dot path accepted")
	}
	uid := uint32(os.Getuid())
	if _, _, _, err := readNoFollow(root, "/home/u/.bashrc", 1024, []uint32{uid + 1}); err == nil {
		t.Error("file owned by someone else read")
	}
	if _, _, _, err := readNoFollow(root, "/home/u/.bash_login", 1024, []uint32{uid}); err == nil || !strings.Contains(err.Error(), "hard link") {
		t.Errorf("hard-linked file read: %v", err)
	}
	b, _, cut, err := readNoFollow(root, "/home/u/.bashrc", 5, nil)
	if err != nil || len(b) != 5 || !cut {
		t.Errorf("cap: %q %v %v", b, cut, err)
	}
}

// seccompProbe installs the filter and reports which calls were refused.
func seccompProbe(dir string) int {
	if err := InstallSeccomp(); err != nil {
		fmt.Println("install:", err)
		return 3
	}
	res := map[string]string{}
	if _, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); err != nil {
		res["inet"] = err.Error()
	}
	if _, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0); err != nil {
		res["inet6"] = err.Error()
	}
	if fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); err == nil {
		unix.Close(fd)
		res["unix"] = "ok"
	}
	if err := unix.Mkdir(dir+"/new", 0o755); err != nil {
		res["mkdir"] = err.Error()
	}
	if err := unix.Unlink(dir + "/keep"); err != nil {
		res["unlink"] = err.Error()
	}
	if err := unix.Unshare(unix.CLONE_NEWUSER); err != nil {
		res["unshare"] = err.Error()
	}
	if err := unix.Rename(dir+"/keep", dir+"/moved"); err != nil {
		res["rename"] = err.Error()
	}
	if f, err := os.Open(dir + "/keep"); err == nil {
		f.Close()
		res["read"] = "ok"
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
	return 0
}

func TestSeccompFilter(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/keep", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	out, err := (&execCmd{self, []string{"--seccomp-probe", dir}}).run()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	var res map[string]string
	if err := json.Unmarshal([]byte(jsonLine(out)), &res); err != nil {
		t.Fatalf("probe output %q", out)
	}
	want := map[string]string{
		"inet": unix.EACCES.Error(), "inet6": unix.EACCES.Error(), "unix": "ok", "read": "ok",
		"mkdir": unix.EPERM.Error(), "unlink": unix.EPERM.Error(), "unshare": unix.EPERM.Error(), "rename": unix.EPERM.Error(),
	}
	for k, v := range want {
		if res[k] != v {
			t.Errorf("%s: got %q, want %q", k, res[k], v)
		}
	}
	if _, err := os.Stat(dir + "/keep"); err != nil {
		t.Error("file removed despite the filter")
	}
	if _, err := os.Stat(dir + "/new"); !errors.Is(err, os.ErrNotExist) {
		t.Error("directory created despite the filter")
	}
}

func jsonLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "{") {
			return l
		}
	}
	return ""
}

func TestNarrowCapsWithoutSetpcap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	self, _ := os.Executable()
	out, err := exec.Command(self, "--narrow-probe").CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ee.ExitCode() == 3:
		t.Skip("cgo build (race detector)")
	default:
		t.Fatalf("%v: %s", err, out)
	}
}

func TestDropAllCaps(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// In a child: dropping capabilities in this process would change what
	// every later test can read in /proc.
	self, _ := os.Executable()
	out, err := exec.Command(self, "--drop-caps-probe").CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ee.ExitCode() == 3:
		t.Skip("cgo build (race detector): capability changes are tested in the e2e suite")
	default:
		t.Fatalf("%v: %s", err, out)
	}
}
