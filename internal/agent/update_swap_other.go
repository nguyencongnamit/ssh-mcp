//go:build !windows

package agent

import "os"

// swapIn keeps a copy of the installed binary as prev and moves the new one
// into place (a running binary may be replaced on Unix).
func swapIn(tmp, bin, prev string) error {
	if err := copyFile(bin, prev); err != nil {
		return err
	}
	return os.Rename(tmp, bin)
}
