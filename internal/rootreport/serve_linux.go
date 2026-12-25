//go:build linux

package rootreport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Listener accepts connections and runs each request in a fresh child
// process (Self with ChildArg, the connection as fd 3). A child reads,
// drops its capabilities, answers and exits, so nothing one request did can
// affect the next.
type Listener struct {
	L        *net.UnixListener
	AgentUID int
	Self     string // "/proc/self/exe"
	ChildArg string // "--root-report-conn"
	Max      int    // concurrent requests, default 2
	Log      *slog.Logger
}

// Serve accepts until ctx ends.
func (l *Listener) Serve(ctx context.Context) error {
	max := l.Max
	if max <= 0 {
		max = 2
	}
	sem := make(chan struct{}, max)
	var wg sync.WaitGroup
	go func() { <-ctx.Done(); l.L.Close() }()
	for {
		c, err := l.L.AcceptUnix()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		f, err := c.File()
		c.Close()
		if err != nil {
			continue
		}
		uid, err := PeerUID(f)
		if err != nil || uid != l.AgentUID {
			_ = protocol.WriteStatus(f, protocol.RootStatus{Refused: true, Error: "only agent-ro may use the root helper"})
			f.Close()
			l.Log.Warn("root helper: refused peer", "uid", uid, "err", err)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = protocol.WriteStatus(f, protocol.RootStatus{Error: "root helper busy; try again shortly"})
			f.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer f.Close()
			l.child(ctx, f)
		}()
	}
}

func (l *Listener) child(ctx context.Context, f *os.File) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Hour) // memory capture bound
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Self, l.ChildArg)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "SSH_MCP_AGENT_UID=" + strconv.Itoa(l.AgentUID)}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		l.Log.Error("root helper: request failed", "err", err)
	}
}

// ServeConn is the child side: fd 3 is the connection.
func ServeConn(ctx context.Context, r *Reporter, agentUID int) error {
	f := os.NewFile(3, "conn")
	if f == nil {
		return errors.New("no connection on fd 3")
	}
	defer f.Close()
	uid, err := PeerUID(f)
	if err != nil || uid != agentUID {
		_ = protocol.WriteStatus(f, protocol.RootStatus{Refused: true, Error: "only agent-ro may use the root helper"})
		return fmt.Errorf("peer uid %d is not agent-ro (%v)", uid, err)
	}
	_ = f.SetDeadline(time.Now().Add(4 * time.Hour))
	return r.Serve(ctx, f)
}

// ListenPath creates the socket at path (when systemd does not pass one),
// owned by root and group gid, mode 0660.
func ListenPath(path string, gid int) (*net.UnixListener, error) {
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	if err := os.Chown(path, 0, gid); err != nil {
		l.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// SystemdListener returns the socket systemd passed (LISTEN_FDS=1), or nil.
func SystemdListener() (*net.UnixListener, error) {
	if os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, nil
	}
	l, err := net.FileListener(os.NewFile(3, "systemd-socket"))
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, errors.New("systemd passed a socket that is not a unix stream socket")
	}
	return ul, nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i > 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "/"
}
