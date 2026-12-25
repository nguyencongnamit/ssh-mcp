//go:build unix

package agent

import "github.com/nguyencongnamit/ssh-mcp/internal/helper"

// ReadProtectedFile reads a file only root can change: root-owned and not
// writable by group or others.
func ReadProtectedFile(path string, max int64) ([]byte, error) {
	return helper.RootOwnedFile(path, max)
}
