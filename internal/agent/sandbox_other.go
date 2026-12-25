//go:build !linux

package agent

// SandboxReport is Linux-only.
func SandboxReport() string { return "n/a" }
