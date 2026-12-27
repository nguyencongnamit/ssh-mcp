//go:build windows

package agent

import (
	"io/fs"
	"syscall"
	"time"
)

// fileCreated is a file's creation time.
func fileCreated(fi fs.FileInfo) time.Time {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && d.CreationTime.Nanoseconds() > 0 {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}
