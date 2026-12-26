//go:build unix

package main

import "github.com/nguyencongnamit/ssh-mcp/internal/agent"

func newExecutor(cfg *agent.Config) agent.Executor { return &agent.HelperExecutor{Cfg: cfg} }
