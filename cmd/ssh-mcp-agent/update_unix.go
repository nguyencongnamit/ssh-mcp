//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

func updaterPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("update runs as root (ssh-mcp-agent-update.service)")
	}
	return nil
}

func restartAgent(ctx context.Context) error {
	return exec.CommandContext(ctx, "systemctl", "restart", "ssh-mcp-agent.service").Run()
}

// stopAgent is not needed on Linux: a running binary can be replaced.
var stopAgent func(context.Context) error
