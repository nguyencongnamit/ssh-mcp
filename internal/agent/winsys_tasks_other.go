//go:build windows && !(amd64 || arm64)

package agent

import "errors"

// Tasks implements WinTasks. The COM calls assume the 64-bit VARIANT
// layout and calling convention, so other architectures report the gap.
func (Win32) Tasks() ([]WinTask, error) {
	return nil, errors.New("scheduled tasks are read on 64-bit Windows only")
}
