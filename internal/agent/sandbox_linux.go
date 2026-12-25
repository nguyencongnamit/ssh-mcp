//go:build linux

package agent

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
)

// ReadRootOwned reads the agent's configuration: root-owned, not writable
// by anyone else, so the agent (running as agent-ro) cannot widen it.
func ReadRootOwned(path string) ([]byte, error) { return helper.RootOwnedFile(path, 1<<20) }

// SandboxReport says what confines this process, for the log and the
// heartbeat: no_new_privs, seccomp mode, effective and bounding
// capabilities, and whether binding a TCP socket is refused (systemd
// SocketBindDeny=any). The probe binds, never listens.
func SandboxReport() string {
	st := map[string]string{}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(l, ":")
			if ok {
				st[k] = strings.TrimSpace(v)
			}
		}
	}
	caps := func(k string) string {
		if st[k] == "0000000000000000" {
			return "none"
		}
		return st[k]
	}
	return fmt.Sprintf("nnp=%s seccomp=%s cap_eff=%s cap_bnd=%s bind=%s uid=%d",
		st["NoNewPrivs"], st["Seccomp"], caps("CapEff"), caps("CapBnd"), bindProbe(), os.Getuid())
}

func bindProbe() string {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return "socket-refused"
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return "refused"
	}
	return "allowed"
}
