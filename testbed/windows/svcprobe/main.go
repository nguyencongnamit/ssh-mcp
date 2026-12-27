//go:build windows

// Command svcprobe checks the Windows agent's tools under the agent's real
// service account. CI installs the agent with deploy/windows/install-agent.ps1
// (account, restricted service SID, read grants), points the same service at
// this binary and starts it: every tool then runs through the agent's own
// executor (agent.WinExecutor over agent.Win32) with the agent's token.
// Results go to the directory given with -out, one line per check, and a
// final "ok" or "FAILED" line.
//
//	svcprobe gen DIR   write a throwaway agent CA (PEM) and SSH CA key for the installer
//	svcprobe           run the checks (as a service, or in a console)
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows/svc"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

const outDir = `C:\svcprobe-out`

func gen(dir string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "svcprobe throwaway CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	if err := os.WriteFile(filepath.Join(dir, "ssh-mcp-ca.pub"), ssh.MarshalAuthorizedKey(sp), 0o644); err != nil {
		return err
	}
	// A throwaway release key, so the installer registers the SYSTEM
	// self-update task.
	rel, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, err := x509.MarshalPKIXPublicKey(rel)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "release.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pk}), 0o644)
}

type checker struct {
	b      strings.Builder
	failed bool
}

func (c *checker) check(name string, ok bool, detail string) {
	state := "pass"
	if !ok {
		state, c.failed = "FAIL", true
	}
	fmt.Fprintf(&c.b, "%s %s: %s\n", state, name, strings.ReplaceAll(detail, "\n", " | "))
}

func run() string {
	var c checker
	defer func() {
		if r := recover(); r != nil {
			c.check("no panic", false, fmt.Sprint(r))
		}
	}()
	u, err := user.Current()
	c.check("account", err == nil && strings.EqualFold(u.Username, `NT SERVICE\ssh-mcp-agent`), fmt.Sprint(u.Username, err))

	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	authority := ca.New(s)
	authority.HelperPath = "x"
	authority.Paths = `{"allow":["/"]}`
	caFile := filepath.Join(outDir, "ca.pub")
	_ = os.WriteFile(caFile, []byte(authority.PublicKey()), 0o644)
	e := &agent.WinExecutor{Cfg: &agent.Config{SSHCA: caFile, IncidentMode: true}, Sys: agent.Win32{}, Floor: pathpolicy.DefaultWindows(),
		ReadRoot: func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }}
	task := func(tool, args string) *agentproto.Task {
		ext := map[string]string{ca.WinPathsExtension: `{"allow":["/c/"]}`}
		if tool == protocol.ToolIncidentSnapshot {
			g, _ := json.Marshal(protocol.Grant{Tool: tool, Reason: "CI-1 service account check", Until: time.Now().Add(time.Hour).Unix(), Call: 1})
			ext[protocol.IncidentExtension] = string(g)
		}
		eph, err := authority.IssueLiveExt("svcprobe", "", ext)
		if err != nil {
			panic(err)
		}
		line := "publickey " + eph.Cert.Type() + " " + strings.TrimSpace(strings.TrimPrefix(string(ssh.MarshalAuthorizedKey(eph.Cert)), eph.Cert.Type()))
		return &agentproto.Task{Tool: tool, Args: json.RawMessage(args), TimeoutSec: 600, Auth: line}
	}
	ctx := context.Background()
	text := func(tool, args string, want ...string) string {
		t0 := time.Now()
		out, err := e.RunText(ctx, task(tool, args))
		_ = os.WriteFile(filepath.Join(outDir, tool+".txt"), []byte(out), 0o644)
		ok := err == nil
		missing := ""
		for _, w := range want {
			if !strings.Contains(out, w) {
				ok, missing = false, missing+" missing "+w
			}
		}
		c.check(tool+" "+args, ok, fmt.Sprintf("%v, %d bytes, err=%v%s", time.Since(t0).Round(time.Millisecond), len(out), err, missing))
		return out
	}
	text("host_overview", `{}`, "hostname")
	text("ps", `{"Sort":"pid","Limit":"500"}`, `"name":"System"`)
	text("listening_ports", `{}`, `"state":"listen"`)
	text("services", `{}`, `"name":"EventLog"`)
	text("event_log", `{"Channel":"Security","MaxEvents":"5"}`, `"id":`)
	text("event_log", `{"Channel":"System","MaxEvents":"5"}`, `"id":`)
	out := text("autoruns", `{}`, `"kind":"wmi"`)
	c.check("autoruns: WMI readable", !strings.Contains(out, `"where":"wmi"`), "no unreadable wmi row")
	text("local_accounts", `{}`, `"kind":"user"`)
	text("defender_status", `{}`)
	text("scheduled_tasks", `{"IncludeMicrosoft":"true"}`, `"path":"\\Microsoft\\`)
	text("iis_overview", `{}`, `"kind":"site"`, `"kind":"pool"`)
	text("list_dir", `{"path":"C:\\inetpub\\wwwroot"}`, "iisstart.htm")
	text("read_file", `{"path":"C:\\inetpub\\wwwroot\\iisstart.htm"}`, "IIS")

	t0 := time.Now()
	var buf bytes.Buffer
	err = e.RunStream(ctx, task(protocol.ToolIncidentSnapshot, `{"reason":"CI-1 service account check","hours":24}`), &buf)
	c.check("incident_snapshot stream", err == nil && buf.Len() > 0, fmt.Sprintf("%v, %d bytes, err=%v", time.Since(t0).Round(time.Millisecond), buf.Len(), err))
	name, _ := evidence.Name("ci-win", time.Now(), 1, protocol.ToolIncidentSnapshot, "tar.gz")
	res, rerr := evidence.Receive(ctx, &evidence.Dir{Path: outDir}, name, &buf, protocol.MaxSnapshotBytes, true)
	ok := rerr == nil && res.Complete && strings.Contains(res.Summary, "ssh-mcp incident snapshot (windows agent)") && strings.Contains(res.Summary, "events/Security.jsonl")
	detail := fmt.Sprint(rerr)
	if res != nil {
		detail = fmt.Sprintf("complete=%v bytes=%d sha256=%s problem=%s err=%v", res.Complete, res.Bytes, res.SHA256, res.Problem, rerr)
		_ = os.WriteFile(filepath.Join(outDir, "SUMMARY.txt"), []byte(res.Summary), 0o644)
	}
	c.check("incident_snapshot archive", ok, detail)
	if c.failed {
		c.b.WriteString("FAILED\n")
	} else {
		c.b.WriteString("ok\n")
	}
	return c.b.String()
}

type handler struct{}

func (handler) Execute(_ []string, _ <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.Running}
	_ = os.WriteFile(filepath.Join(outDir, "result.txt"), []byte(run()), 0o644)
	st <- svc.Status{State: svc.StopPending}
	return false, 0
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "gen" {
		if err := gen(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if is, _ := svc.IsWindowsService(); is {
		_ = svc.Run("ssh-mcp-agent", handler{})
		return
	}
	r := run()
	fmt.Print(r)
	if strings.HasSuffix(r, "FAILED\n") {
		os.Exit(1)
	}
}
