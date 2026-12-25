//go:build windows

package main

import (
	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func newExecutor(cfg *agent.Config) agent.Executor {
	floor := pathpolicy.DefaultWindows()
	if b, err := agent.ReadProtectedFile(cfg.Floor, 1<<20); err == nil {
		var p pathpolicy.Policy
		if protocol.DecodeStrict(b, &p) == nil && len(p.Allow) > 0 {
			p.Deny = append(p.Deny, pathpolicy.DefaultWindows().Deny...)
			floor = p
		}
	}
	return &agent.WinExecutor{Cfg: cfg, Sys: agent.Win32{}, Floor: floor}
}
