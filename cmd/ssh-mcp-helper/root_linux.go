//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/rootreport"
)

// avmlPath is where bootstrap (MEMORY_CAPTURE=1) installs AVML.
const avmlPath = "/usr/local/libexec/ssh-mcp-avml"

func agentIDs() (int, int, error) {
	u, err := user.Lookup("agent-ro")
	if err != nil {
		return 0, 0, fmt.Errorf("agent-ro: %w", err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid == 0 {
		return 0, 0, fmt.Errorf("agent-ro has unusable ids %s:%s", u.Uid, u.Gid)
	}
	return uid, gid, nil
}

func memoryInstalled() bool {
	fi, err := os.Stat(avmlPath)
	return err == nil && fi.Mode().IsRegular()
}

// rootReport is the listener: ssh-mcp-helper --root-report [socket-path].
func rootReport(args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("--root-report must be started as root (by systemd)")
	}
	uid, gid, err := agentIDs()
	if err != nil {
		return err
	}
	l, err := rootreport.SystemdListener()
	if err != nil {
		return err
	}
	if l == nil {
		path := protocol.DefaultRootSocket
		if len(args) > 0 {
			path = args[0]
		}
		if l, err = rootreport.ListenPath(path, gid); err != nil {
			return err
		}
	}
	keep := rootreport.CapsReport
	if memoryInstalled() {
		keep = append(append([]uintptr(nil), keep...), rootreport.CapsMemory...)
	}
	if err := rootreport.LimitCaps(keep); err != nil {
		return fmt.Errorf("limit capabilities: %w", err)
	}
	if err := rootreport.InstallSeccomp(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	log.Info("root helper listening", "agent_uid", uid, "memory_capture", memoryInstalled())
	return (&rootreport.Listener{L: l, AgentUID: uid, Self: "/proc/self/exe", ChildArg: "--root-report-conn", Log: log}).Serve(ctx)
}

// rootReportConn answers one request on fd 3 (started by rootReport).
func rootReportConn() error {
	if err := rootreport.InstallSeccomp(); err != nil {
		return err
	}
	uid, _, err := agentIDs()
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	r := rootreport.New(ca)
	if memoryInstalled() {
		r.AVML = avmlPath
	}
	r.Narrow = func(tool string) error {
		if tool == protocol.ToolMemoryCapture {
			return nil
		}
		return rootreport.NarrowCaps(rootreport.CapsReport)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return rootreport.ServeConn(ctx, r, uid)
}
