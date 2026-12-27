//go:build darwin

// agentprobe runs every macOS agent tool through the agent's own executor,
// as whatever user starts it (CI: sudo -u _sshmcpagent, the installed
// agent's user), with a throwaway in-process CA, the macOS floor and the
// real commands. It prints pass/FAIL lines and exits 1 on any failure.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

func main() {
	failed := false
	check := func(name string, ok bool, detail string) {
		state := "pass"
		if !ok {
			state, failed = "FAIL", true
		}
		fmt.Printf("%s %s: %s\n", state, name, strings.ReplaceAll(detail, "\n", " | "))
	}
	want := "_sshmcpagent"
	if len(os.Args) > 1 {
		want = os.Args[1]
	}
	u, err := user.Current()
	check("user", err == nil && u.Username == want, fmt.Sprint(u.Username, " ", err))

	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	authority := ca.New(s)
	authority.HelperPath = "x"
	authority.Paths = `{"allow":["/etc/","/var/log/","/Library/","/System/Library/"]}`
	dir, err := os.MkdirTemp("", "agentprobe")
	if err != nil {
		check("temp dir", false, err.Error())
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	caFile := filepath.Join(dir, "ca.pub")
	_ = os.WriteFile(caFile, []byte(authority.PublicKey()), 0o600)
	e := &agent.HelperExecutor{
		Cfg:      &agent.Config{SSHCA: caFile, Floor: "/etc/ssh-mcp/helper-policy.json"},
		New:      func(p pathpolicy.Policy) *helper.Helper { return helper.New(p) },
		ReadRoot: func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) },
	}
	task := func(tool, args string) *agentproto.Task {
		eph, err := authority.IssueLive("agentprobe", "")
		if err != nil {
			panic(err)
		}
		line := "publickey " + eph.Cert.Type() + " " + strings.TrimSpace(strings.TrimPrefix(string(ssh.MarshalAuthorizedKey(eph.Cert)), eph.Cert.Type()))
		return &agentproto.Task{Tool: tool, Args: json.RawMessage(args), TimeoutSec: 60, Auth: line}
	}
	ctx := context.Background()
	run := func(tool, args string, wants ...string) {
		t0 := time.Now()
		out, err := e.RunText(ctx, task(tool, args))
		ok, missing := err == nil, ""
		for _, w := range wants {
			if !strings.Contains(out, w) {
				ok, missing = false, missing+" missing "+w
			}
		}
		check(tool+" "+args, ok, fmt.Sprintf("%v, %d bytes, err=%v%s", time.Since(t0).Round(time.Millisecond), len(out), err, missing))
		if tool == "listening_ports" || tool == "host_overview" {
			fmt.Println(indent(out, 12))
		}
	}
	run("host_overview", `{}`, "ProductVersion", "hw.memsize")
	run("ps", `{"limit":10}`, "ELAPSED ARGS")
	run("listening_ports", `{}`, "proto\tlocal")
	run("read_file", `{"path":"/etc/hosts"}`, "localhost")
	run("tail_file", `{"path":"/var/log/install.log","lines":5}`)
	run("list_dir", `{"path":"/System/Library/LaunchDaemons"}`, ".plist")
	run("list_dir", `{"path":"/Library/LaunchDaemons"}`, "org.ssh-mcp.agent.plist")
	// Refusals: the floor, and tools the macOS agent does not run.
	for tool, args := range map[string]string{"read_file": `{"path":"/etc/master.passwd"}`, "journal": `{}`, "persistence": `{}`} {
		_, err := e.RunText(ctx, task(tool, args))
		check("refused "+tool, err != nil, fmt.Sprint(err))
	}
	if failed {
		fmt.Println("FAILED")
		os.Exit(1)
	}
	fmt.Println("ok")
}

func indent(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = append(lines[:n], "...")
	}
	return "    " + strings.Join(lines, "\n    ")
}
