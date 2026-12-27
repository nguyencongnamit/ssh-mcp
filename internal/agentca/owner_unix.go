//go:build unix

package agentca

import (
	"fmt"
	"os"
	"syscall"
)

func checkOwner(fi os.FileInfo, path string) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by the server's user", path)
	}
	return nil
}
