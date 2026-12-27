//go:build windows

package agent

// DefaultConfigPath is the configuration, writable only by Administrators
// and SYSTEM (install-agent.ps1 sets the ACL).
const DefaultConfigPath = `C:\ProgramData\ssh-mcp\agent.json`

var platformDefaults = defaults{
	Config: DefaultConfigPath, SSHCA: `C:\ProgramData\ssh-mcp\ssh-mcp-ca.pub`, Floor: `C:\ProgramData\ssh-mcp\windows-policy.json`,
	RootSocket: `\\.\pipe\ssh-mcp-root-unused`, DisableFile: `C:\ProgramData\ssh-mcp\agent.disabled`, StateDir: `C:\ProgramData\ssh-mcp-agent`,
}
