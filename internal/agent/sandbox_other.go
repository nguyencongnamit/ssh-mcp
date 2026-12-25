//go:build !linux

package agent

// ReadRootOwned reads the agent's configuration.
func ReadRootOwned(path string) ([]byte, error) { return readProtected(path) }

// SandboxReport is Linux-only.
func SandboxReport() string { return "n/a" }
