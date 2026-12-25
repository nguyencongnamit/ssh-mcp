//go:build windows

package main

import "golang.org/x/sys/windows"

// privileged reports whether the agent runs as SYSTEM: it must run as its
// own virtual service account (NT SERVICE\ssh-mcp-agent).
func privileged() bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err != nil || u.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}

const privilegedHint = "refusing to run as SYSTEM: install with deploy/windows/install-agent.ps1 (virtual account NT SERVICE\\ssh-mcp-agent)"
