//go:build unix

package helper

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// RootOwnedFile checks that path is a regular file owned by root and not
// writable by group or others, and returns its contents (at most max).
func RootOwnedFile(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is group/world-writable", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && !ownerCheckOff {
		return nil, fmt.Errorf("%s is not root-owned", path)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return os.ReadFile(path)
}

// ownerCheckOff is set only by tests that cannot create root-owned files.
var ownerCheckOff bool

// LoadFloor reads the host's path floor: the built-in default when path
// does not exist, otherwise the root-owned file, with the built-in deny
// list always added.
func LoadFloor(path string) (pathpolicy.Policy, error) {
	def := pathpolicy.Default()
	if runtime.GOOS == "darwin" {
		def = pathpolicy.DefaultDarwin()
	}
	b, err := RootOwnedFile(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return pathpolicy.Policy{}, err
	}
	var p pathpolicy.Policy
	if err := protocol.DecodeStrict(b, &p); err != nil {
		return pathpolicy.Policy{}, err
	}
	p.Deny = append(p.Deny, def.Deny...)
	if len(p.Allow) == 0 {
		return pathpolicy.Policy{}, errors.New("allow list is empty")
	}
	return p, nil
}
