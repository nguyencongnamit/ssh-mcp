//go:build !windows

package main

import "os"

func privileged() bool { return os.Geteuid() == 0 }

const privilegedHint = "refusing to run as root: run as the agent-ro user (see deploy/ssh-mcp-agent.service)"
