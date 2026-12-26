//go:build windows

package agent

import (
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 reads host state with Win32 calls only.
type Win32 struct{}

// Overview implements WinSys.
func (Win32) Overview() (string, error) {
	var b strings.Builder
	host, _ := os.Hostname()
	v := windows.RtlGetVersion()
	fmt.Fprintf(&b, "hostname: %s\nos: Windows %d.%d build %d\n", host, v.MajorVersion, v.MinorVersion, v.BuildNumber)
	up := time.Duration(windows.DurationSinceBoot())
	fmt.Fprintf(&b, "uptime: %s\n", up.Truncate(time.Second))
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r != 0 {
		fmt.Fprintf(&b, "memory: %d MiB total, %d MiB available (%d%% in use)\n", m.TotalPhys>>20, m.AvailPhys>>20, m.MemoryLoad)
	}
	drives, _ := windows.GetLogicalDrives()
	for i := 0; i < 26; i++ {
		if drives&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		var free, total, totalFree uint64
		if windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree) == nil && total > 0 {
			fmt.Fprintf(&b, "disk %s %d GiB total, %d GiB free (%d%% used)\n", root, total>>30, totalFree>>30, 100-totalFree*100/total)
		}
	}
	fmt.Fprintf(&b, "cpus: %d\n", numCPU())
	return b.String(), nil
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
