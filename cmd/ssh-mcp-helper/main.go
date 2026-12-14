// Command ssh-mcp-helper is installed on each target host at
// /usr/local/libexec/ssh-mcp-helper and forced by sshd for both agent users:
//
//	agent-ro:   ForceCommand /usr/local/libexec/ssh-mcp-helper
//	            sshd passes the client's command in SSH_ORIGINAL_COMMAND; the
//	            helper treats it as a JSON request, never as shell input.
//	agent-sftp: ForceCommand /usr/local/libexec/ssh-mcp-helper --sftp
//	            a read-only SFTP server that hides every path the policy denies.
//
// Optionally, on hosts that enable the Docker tools, systemd runs
//
//	ssh-mcp-helper --docker-proxy
//
// as a user in the docker group, on a socket only agent-ro can open (see
// deploy/ssh-mcp-docker-proxy.socket). It is not reachable over SSH.
//
// On hosts that enable the root report service (ROOT_REPORTS=1), systemd
// runs
//
//	ssh-mcp-helper --root-reports
//
// as root with only CAP_DAC_READ_SEARCH, on a socket only agent-ro can open
// (deploy/ssh-mcp-reports.socket). It answers exactly two fixed reports,
// sshd_effective and authorized_keys, and takes no arguments.
//
// In both modes the effective path policy is the host floor (built-in, or
// /etc/ssh-mcp/helper-policy.json) intersected with the policy the server
// put in the CA-signed certificate (read via ExposeAuthInfo). A session
// without that certificate policy is refused.
//
// Exit codes: 0 tool ran (its own exit status, if non-zero, is in the
// output), 2 request refused (invalid or denied by path policy), 1 failure.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/dockerproxy"
	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

const (
	agentUser       = "agent-ro"
	localPolicyFile = "/etc/ssh-mcp/helper-policy.json"
	caFile          = "/etc/ssh/ssh-mcp-ca.pub"
)

var version = "dev"

func main() {
	sftpMode := false
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version":
			fmt.Println(version)
			return
		case "--sftp":
			sftpMode = true
		case "--docker-proxy":
			if os.Geteuid() == 0 || os.Getuid() == 0 {
				fail(1, "refusing to run as root")
			}
			if err := dockerProxy(); err != nil {
				fail(1, "docker proxy: %v", err)
			}
			return
		case "--root-reports":
			if err := rootReports(); err != nil {
				fail(1, "root reports: %v", err)
			}
			return
		default:
			fail(2, "unknown argument")
		}
	}
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		fail(1, "refusing to run as root")
	}
	floor, err := loadPolicy()
	if err != nil {
		fail(1, "policy: %v", err)
	}
	certPaths, err := helper.LoadCertPolicy(caFile)
	if err != nil {
		fail(2, "%v", err)
	}
	h := helper.New(floor)
	h.CertPaths = certPaths

	if sftpMode {
		if err := h.ServeSFTP(stdio{}); err != nil {
			fail(1, "sftp: %v", err)
		}
		return
	}

	line, ok := os.LookupEnv("SSH_ORIGINAL_COMMAND")
	if !ok {
		fail(2, "no request (interactive login is not allowed)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := h.Run(ctx, line, os.Stdout); err != nil {
		if errors.Is(err, protocol.ErrInvalid) || errors.Is(err, helper.ErrDenied) {
			fail(2, "%v", err)
		}
		fail(1, "%v", err)
	}
}

// dockerProxy serves the read-only Docker API on the socket systemd passes
// (LISTEN_FDS), or on dockerproxy.DefaultListen when started by hand.
func dockerProxy() error {
	var l net.Listener
	var err error
	if os.Getenv("LISTEN_FDS") == "1" && os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		l, err = net.FileListener(os.NewFile(3, "systemd-socket"))
	} else {
		l, err = net.Listen("unix", dockerproxy.DefaultListen)
	}
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           dockerproxy.New(dockerproxy.DefaultUpstream).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// rootReports serves the root report service on the socket systemd passes,
// or creates helper.DefaultReportSocket (root:agent-ro 0660) when started by
// hand, as the test bed does.
func rootReports() error {
	ro, err := user.Lookup(agentUser)
	if err != nil {
		return fmt.Errorf("look up %s: %w", agentUser, err)
	}
	uid, err := strconv.Atoi(ro.Uid)
	if err != nil {
		return err
	}
	var l net.Listener
	if os.Getenv("LISTEN_FDS") == "1" && os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		l, err = net.FileListener(os.NewFile(3, "systemd-socket"))
	} else {
		l, err = listenReportSocket(ro)
	}
	if err != nil {
		return err
	}
	srv := &helper.ReportServer{
		Helper:   helper.New(pathpolicy.Default()),
		AllowUID: uid,
		Logf:     func(f string, a ...any) { fmt.Fprintf(os.Stderr, "ssh-mcp-helper: "+f+"\n", a...) },
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return srv.Serve(ctx, l)
}

func listenReportSocket(ro *user.User) (net.Listener, error) {
	sock := helper.DefaultReportSocket
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(sock) // stale socket from an earlier run
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", sock)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(ro.Gid)
	if err == nil {
		err = os.Chown(sock, 0, gid)
	}
	if err == nil {
		err = os.Chmod(sock, 0o660)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func fail(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, "ssh-mcp-helper: "+format+"\n", a...)
	os.Exit(code)
}

type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }

func loadPolicy() (pathpolicy.Policy, error) {
	fi, err := os.Stat(localPolicyFile)
	if errors.Is(err, os.ErrNotExist) {
		return pathpolicy.Default(), nil
	}
	if err != nil {
		return pathpolicy.Policy{}, err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return pathpolicy.Policy{}, fmt.Errorf("%s is group/world-writable", localPolicyFile)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return pathpolicy.Policy{}, fmt.Errorf("%s is not root-owned", localPolicyFile)
	}
	b, err := os.ReadFile(localPolicyFile)
	if err != nil {
		return pathpolicy.Policy{}, err
	}
	var p pathpolicy.Policy
	if err := protocol.DecodeStrict(b, &p); err != nil {
		return pathpolicy.Policy{}, err
	}
	// The built-in deny list always applies, even if the local file omits it.
	p.Deny = append(p.Deny, pathpolicy.Default().Deny...)
	if len(p.Allow) == 0 {
		return pathpolicy.Policy{}, errors.New("allow list is empty")
	}
	return p, nil
}
