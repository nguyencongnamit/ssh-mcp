//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
)

func updaterPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("update runs as root (ssh-mcp-agent-update.service; on macOS the org.ssh-mcp.agent-update job)")
	}
	return nil
}

func restartAgent(ctx context.Context) error {
	if runtime.GOOS == "darwin" {
		return exec.CommandContext(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+launchdLabel).Run()
	}
	return exec.CommandContext(ctx, "systemctl", "restart", "ssh-mcp-agent.service").Run()
}

// launchdLabel is the macOS agent's launchd job (deploy/macos).
const launchdLabel = "org.ssh-mcp.agent"

// stopAgent is not needed on Linux: a running binary can be replaced.
var stopAgent func(context.Context) error
