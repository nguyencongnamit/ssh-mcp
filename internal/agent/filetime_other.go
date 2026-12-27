//go:build !windows

package agent

import (
	"io/fs"
	"time"
)

// fileCreated is a file's creation time: Windows only (tests use the
// modification time alone).
func fileCreated(fs.FileInfo) time.Time { return time.Time{} }
