//go:build !windows && !darwin

package agent

import "github.com/nguyencongnamit/ssh-mcp/internal/protocol"

// DefaultConfigPath is the root-owned local configuration and floor.
const DefaultConfigPath = "/etc/ssh-mcp/agent.json"

var platformDefaults = defaults{
	Config: DefaultConfigPath, SSHCA: "/etc/ssh/ssh-mcp-ca.pub", Floor: "/etc/ssh-mcp/helper-policy.json",
	RootSocket: protocol.DefaultRootSocket, DisableFile: "/etc/ssh-mcp/agent.disabled", StateDir: "/var/lib/ssh-mcp-agent",
}
