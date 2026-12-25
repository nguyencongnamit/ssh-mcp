//go:build linux

package rootreport

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Capabilities the root helper may hold. Everything else is dropped from the
// bounding set at start, so neither the helper nor anything it runs (nft,
// iptables, last, AVML) can ever regain it.
var (
	// CapsReport read other users' /proc entries, their files, and the
	// firewall rule set.
	CapsReport = []uintptr{unix.CAP_DAC_READ_SEARCH, unix.CAP_SYS_PTRACE, unix.CAP_NET_ADMIN, unix.CAP_NET_RAW}
	// CapsMemory are added only on hosts that installed AVML: /proc/kcore
	// needs CAP_SYS_RAWIO, real /proc/iomem addresses need CAP_SYS_ADMIN.
	CapsMemory = []uintptr{unix.CAP_SYS_RAWIO, unix.CAP_SYS_ADMIN}
)

// errNoAllThreads is returned when the binary was built with cgo (tests
// under -race): capability changes then cannot reach every thread.
var errNoAllThreads = errors.New("capability changes need a CGO_ENABLED=0 build")

func allThreads(trap, a1, a2, a3 uintptr) error {
	_, _, e := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	if e == syscall.ENOTSUP {
		return errNoAllThreads
	}
	if e != 0 {
		return e
	}
	return nil
}

// LimitCaps drops every capability not in keep from the bounding set and
// sets permitted = effective = keep, inheritable and ambient empty, on all
// threads.
func LimitCaps(keep []uintptr) error {
	want := map[uintptr]bool{}
	for _, c := range keep {
		want[c] = true
	}
	for c := uintptr(0); c <= unix.CAP_LAST_CAP+8; c++ {
		if want[c] {
			continue
		}
		in, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, c, 0, 0, 0)
		if err == syscall.EINVAL {
			break // beyond this kernel's last capability
		}
		if err == nil && in == 0 {
			continue // already gone (systemd's CapabilityBoundingSet)
		}
		if err := allThreads(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); err != nil {
			if errors.Is(err, errNoAllThreads) {
				return err
			}
			if err == syscall.EINVAL { // beyond this kernel's last capability
				break
			}
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, err)
		}
	}
	return setCaps(keep)
}

// NarrowCaps sets permitted = effective = keep (only ever fewer), without
// touching the bounding set: dropping from that needs CAP_SETPCAP, which
// the unit does not grant. With NoNewPrivileges nothing regains them.
func NarrowCaps(keep []uintptr) error { return setCaps(keep) }

// DropAllCaps clears permitted, effective and inheritable on all threads.
// The root helper calls it after it has read what it needs and before it
// formats or sends anything.
func DropAllCaps() error { return setCaps(nil) }

func setCaps(keep []uintptr) error {
	hdr0 := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var cur [2]unix.CapUserData
	if err := unix.Capget(&hdr0, &cur[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	var lo, hi uint32
	for _, c := range keep {
		if c < 32 {
			lo |= 1 << c
		} else {
			hi |= 1 << (c - 32)
		}
	}
	// Keep only what is permitted now: capset can never add.
	lo &= cur[0].Permitted
	hi &= cur[1].Permitted
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{{Effective: lo, Permitted: lo}, {Effective: hi, Permitted: hi}}
	if err := allThreads(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	// Ambient capabilities would survive exec; there must be none.
	if err := allThreads(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0); err != nil && err != syscall.EINVAL {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	return nil
}

// EffectiveCaps returns the calling thread's effective capability mask.
func EffectiveCaps() (uint64, error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return 0, err
	}
	return uint64(data[0].Effective) | uint64(data[1].Effective)<<32, nil
}

// ------------------------------------------------------------------ seccomp

// BPF opcodes and seccomp return values (linux/filter.h, linux/seccomp.h).
const (
	bpfLdWAbs = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJgeK   = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	bpfRetK   = 0x06 // BPF_RET | BPF_K

	retKillProcess = 0x80000000
	retErrno       = 0x00050000
	retAllow       = 0x7fff0000

	offNr   = 0
	offArch = 4
	offArg0 = 16 // low 32 bits on little-endian
)

// socketDenied are address families the root helper and its children may
// never open: it has no network (AF_UNIX for its own socket and AF_NETLINK
// for nft remain).
var socketDenied = []uint32{unix.AF_INET, unix.AF_INET6, unix.AF_PACKET}

// filter builds the BPF program: kill on a foreign architecture, EPERM for
// the denied system calls, EACCES for network sockets, allow the rest.
func filter() []unix.SockFilter {
	var p []unix.SockFilter
	stmt := func(code uint16, k uint32) { p = append(p, unix.SockFilter{Code: code, K: k}) }
	jeq := func(k uint32, jt, jf uint8) { p = append(p, unix.SockFilter{Code: bpfJeqK, Jt: jt, Jf: jf, K: k}) }

	stmt(bpfLdWAbs, offArch)
	jeq(auditArch, 1, 0)
	stmt(bpfRetK, retKillProcess)
	stmt(bpfLdWAbs, offNr)
	if x32Bit != 0 { // amd64: refuse the x32 ABI outright
		p = append(p, unix.SockFilter{Code: bpfJgeK, Jt: 0, Jf: 1, K: x32Bit})
		stmt(bpfRetK, retErrno|uint32(unix.EPERM))
	}
	for _, nr := range deniedSyscalls {
		jeq(uint32(nr), 0, 1)
		stmt(bpfRetK, retErrno|uint32(unix.EPERM))
	}
	// socket(family, ...): refuse network families.
	jeq(uint32(unix.SYS_SOCKET), 0, uint8(2+2*len(socketDenied)))
	stmt(bpfLdWAbs, offArg0)
	for _, fam := range socketDenied {
		jeq(fam, 0, 1)
		stmt(bpfRetK, retErrno|uint32(unix.EACCES))
	}
	stmt(bpfRetK, retAllow)
	stmt(bpfRetK, retAllow)
	return p
}

// InstallSeccomp sets no_new_privs and installs the filter on every thread
// of the process (SECCOMP_FILTER_FLAG_TSYNC). Children inherit both.
func InstallSeccomp() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	prog := filter()
	fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, e := syscall.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fp)))
	runtime.KeepAlive(prog)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	return nil
}

// ------------------------------------------------------------------ peers

// PeerUID returns the uid of the process on the other end of a unix socket.
func PeerUID(f *os.File) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if cerr != nil {
		return -1, cerr
	}
	return int(cred.Uid), nil
}
