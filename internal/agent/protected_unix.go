//go:build unix && !linux

package agent

import "github.com/nguyencongnamit/ssh-mcp/internal/helper"

func readProtected(path string) ([]byte, error) { return helper.RootOwnedFile(path, 1<<20) }
