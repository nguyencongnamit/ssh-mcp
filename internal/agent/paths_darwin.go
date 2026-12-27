//go:build darwin

package agent

import "github.com/nguyencongnamit/ssh-mcp/internal/protocol"

// DefaultConfigPath is the root-owned local configuration and floor.
const DefaultConfigPath = "/etc/ssh-mcp/agent.json"

// macOS: the state directory lives under /var/db (system state, owned by
// the agent's user); there is no root helper socket.
var platformDefaults = defaults{
	Config: DefaultConfigPath, SSHCA: "/etc/ssh-mcp/ssh-mcp-ca.pub", Floor: "/etc/ssh-mcp/helper-policy.json",
	RootSocket: protocol.DefaultRootSocket, DisableFile: "/etc/ssh-mcp/agent.disabled", StateDir: "/var/db/ssh-mcp-agent",
}
