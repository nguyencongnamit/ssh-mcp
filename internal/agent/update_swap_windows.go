//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// swapIn moves the installed binary to prev and the new one into place.
// Windows refuses to overwrite or delete a running image (the service's,
// and the updater's own) but lets it be renamed.
func swapIn(tmp, bin, prev string) error {
	f, err := os.Open(bin)
	if err != nil {
		return err
	}
	head := make([]byte, 4)
	_, err = io.ReadFull(f, head)
	f.Close()
	if err != nil || !isExecutable(head) {
		return errors.New("the installed binary is not an executable")
	}
	if err := os.Remove(prev); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove the older %s: %w", prev, err)
	}
	if err := os.Rename(bin, prev); err != nil {
		return err
	}
	if err := os.Rename(tmp, bin); err != nil {
		if rerr := os.Rename(prev, bin); rerr != nil {
			return fmt.Errorf("%w; and putting the old binary back failed: %v", err, rerr)
		}
		return err
	}
	return nil
}
