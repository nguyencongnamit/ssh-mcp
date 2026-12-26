//go:build windows

package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

// Every call here only reads. Handles are opened with query rights only
// (PROCESS_QUERY_LIMITED_INFORMATION, TOKEN_QUERY, SERVICE_QUERY_CONFIG,
// KEY_READ): the agent's account holds no write right that these could
// use, and none is asked for.

var (
	modIPHlp  = windows.NewLazySystemDLL("iphlpapi.dll")
	modWevt   = windows.NewLazySystemDLL("wevtapi.dll")
	modNetapi = windows.NewLazySystemDLL("netapi32.dll")
	modWTS    = windows.NewLazySystemDLL("wtsapi32.dll")

	procGetExtendedTCPTable = modIPHlp.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = modIPHlp.NewProc("GetExtendedUdpTable")

	procEvtQuery                 = modWevt.NewProc("EvtQuery")
	procEvtNext                  = modWevt.NewProc("EvtNext")
	procEvtRender                = modWevt.NewProc("EvtRender")
	procEvtClose                 = modWevt.NewProc("EvtClose")
	procEvtOpenPublisherMetadata = modWevt.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage         = modWevt.NewProc("EvtFormatMessage")
	procEvtOpenLog               = modWevt.NewProc("EvtOpenLog")
	procEvtGetLogInfo            = modWevt.NewProc("EvtGetLogInfo")

	procNetUserEnum             = modNetapi.NewProc("NetUserEnum")
	procNetLocalGroupGetMembers = modNetapi.NewProc("NetLocalGroupGetMembers")
	procWTSQuerySessionInfoW    = modWTS.NewProc("WTSQuerySessionInformationW")
)

// --- processes ----------------------------------------------------------

// Processes implements WinSys. One system-wide query gives every
// process's name, parent, start, CPU, memory and session, and another its
// image path, without opening it: the agent's account may not open other
// accounts' processes. Only the command line and the user need an open
// handle, so only they can be missing.
func (Win32) Processes() ([]WinProc, error) {
	var buf []byte
	need := uint32(1 << 20)
	for i := 0; ; i++ {
		buf = make([]byte, need)
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), need, &need)
		if err == nil {
			break
		}
		if err != windows.STATUS_INFO_LENGTH_MISMATCH || i > 5 {
			return nil, fmt.Errorf("process list: %w", err)
		}
		need += 64 << 10
	}
	dev := dosDevices()
	var out []WinProc
	for off := uint32(0); ; {
		e := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buf[off]))
		p := WinProc{PID: uint32(e.UniqueProcessID), PPID: uint32(e.InheritedFromUniqueProcessID), Threads: e.NumberOfThreads,
			Exe: e.ImageName.String(), Session: e.SessionID, MemBytes: uint64(e.WorkingSetSize),
			CPU: time.Duration(e.UserTime+e.KernelTime) * 100}
		if e.CreateTime > 0 {
			p.Start = time.Unix(0, (e.CreateTime-116444736000000000)*100)
		}
		if p.PID == 0 {
			p.Exe = "System Idle Process"
		}
		if p.PID > 4 {
			p.Path = imagePath(p.PID, dev)
			procDetails(&p)
		}
		out = append(out, p)
		if e.NextEntryOffset == 0 {
			break
		}
		off += e.NextEntryOffset
		if int(off) >= len(buf) {
			break
		}
	}
	return out, nil
}

type systemProcessIDInformation struct {
	ProcessID uintptr
	ImageName windows.NTUnicodeString
}

// imagePath asks the kernel for a process's image path by PID (no handle).
func imagePath(pid uint32, dev map[string]string) string {
	name := make([]uint16, 1024)
	info := systemProcessIDInformation{ProcessID: uintptr(pid)}
	info.ImageName.MaximumLength = uint16(len(name) * 2)
	info.ImageName.Buffer = &name[0]
	if windows.NtQuerySystemInformation(windows.SystemProcessIdInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil {
		return ""
	}
	nt := info.ImageName.String()
	for prefix, drive := range dev {
		if strings.HasPrefix(strings.ToLower(nt), strings.ToLower(prefix)+`\`) {
			return drive + nt[len(prefix):]
		}
	}
	return nt
}

// dosDevices maps \Device\HarddiskVolumeN to its drive letter.
func dosDevices() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 512)
	for c := 'A'; c <= 'Z'; c++ {
		d := string(c) + ":"
		dp, _ := windows.UTF16PtrFromString(d)
		if n, err := windows.QueryDosDevice(dp, &buf[0], uint32(len(buf))); err == nil && n > 0 {
			m[windows.UTF16ToString(buf[:n])] = d
		}
	}
	return m
}

// procDetails adds what needs a handle: the command line and the user.
func procDetails(p *WinProc) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID)
	if err != nil {
		p.Err = "cmd,user: " + err.Error()
		return
	}
	defer windows.CloseHandle(h)
	var miss []string
	if p.Path == "" {
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err == nil {
			p.Path = windows.UTF16ToString(buf[:n])
		}
	}
	var need uint32
	_ = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, nil, 0, &need)
	if need > 0 && need < 1<<20 {
		cb := make([]byte, need)
		if windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&cb[0]), need, &need) == nil {
			p.Cmd = (*windows.NTUnicodeString)(unsafe.Pointer(&cb[0])).String()
		} else {
			miss = append(miss, "cmd")
		}
	} else {
		miss = append(miss, "cmd")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err == nil {
		if tu, err := tok.GetTokenUser(); err == nil {
			if a, d, _, err := tu.User.Sid.LookupAccount(""); err == nil {
				p.User = d + `\` + a
			} else {
				p.User = tu.User.Sid.String()
			}
		}
		tok.Close()
	} else {
		miss = append(miss, "user")
	}
	if len(miss) > 0 {
		p.Err = strings.Join(miss, ",")
	}
}

// --- sockets ------------------------------------------------------------

const (
	afInet              = 2
	afInet6             = 23
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

func extTable(proc *windows.LazyProc, af, class uintptr) ([]byte, error) {
	var size uint32
	var buf []byte
	for i := 0; i < 8; i++ {
		var p uintptr
		if size > 0 {
			buf = make([]byte, size)
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		r, _, _ := proc.Call(p, uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		switch {
		case r == 0 && buf != nil:
			return buf, nil
		case r == 0:
			return nil, nil
		case syscall.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER:
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("socket table keeps growing")
}

var tcpStates = map[uint32]string{1: "closed", 2: "listen", 3: "syn_sent", 4: "syn_received", 5: "established", 6: "fin_wait1",
	7: "fin_wait2", 8: "close_wait", 9: "closing", 10: "last_ack", 11: "time_wait", 12: "delete_tcb"}

func hostPort(ip []byte, port []byte) string {
	return net.JoinHostPort(net.IP(ip).String(), strconv.Itoa(int(port[0])<<8|int(port[1])))
}

// rows checks a table's bounds and returns its rows.
func rows(b []byte, size int) [][]byte {
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || 4+n*size > len(b) {
		return nil
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = b[4+i*size : 4+(i+1)*size]
	}
	return out
}

// Sockets implements WinSys.
func (Win32) Sockets() ([]WinSocket, error) {
	le := binary.LittleEndian.Uint32
	var out []WinSocket
	b, err := extTable(procGetExtendedTCPTable, afInet, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, fmt.Errorf("tcp table: %w", err)
	}
	for _, r := range rows(b, 24) {
		out = append(out, WinSocket{Proto: "tcp", State: tcpStates[le(r[0:])], Local: hostPort(r[4:8], r[8:10]), Remote: hostPort(r[12:16], r[16:18]), PID: le(r[20:])})
	}
	if b, err = extTable(procGetExtendedTCPTable, afInet6, tcpTableOwnerPIDAll); err == nil {
		for _, r := range rows(b, 56) {
			out = append(out, WinSocket{Proto: "tcp6", State: tcpStates[le(r[48:])], Local: hostPort(r[0:16], r[20:22]), Remote: hostPort(r[24:40], r[44:46]), PID: le(r[52:])})
		}
	}
	if b, err = extTable(procGetExtendedUDPTable, afInet, udpTableOwnerPID); err == nil {
		for _, r := range rows(b, 12) {
			out = append(out, WinSocket{Proto: "udp", State: "bound", Local: hostPort(r[0:4], r[4:6]), PID: le(r[8:])})
		}
	}
	if b, err = extTable(procGetExtendedUDPTable, afInet6, udpTableOwnerPID); err == nil {
		for _, r := range rows(b, 28) {
			out = append(out, WinSocket{Proto: "udp6", State: "bound", Local: hostPort(r[0:16], r[20:22]), PID: le(r[24:])})
		}
	}
	for i := range out {
		if out[i].Remote == "0.0.0.0:0" || out[i].Remote == "[::]:0" || out[i].State == "listen" {
			out[i].Remote = ""
		}
	}
	return out, nil
}

// --- services -----------------------------------------------------------

var svcStates = map[uint32]string{1: "Stopped", 2: "Start Pending", 3: "Stop Pending", 4: "Running", 5: "Continue Pending", 6: "Pause Pending", 7: "Paused"}
var svcStarts = map[uint32]string{0: "Boot", 1: "System", 2: "Auto", 3: "Manual", 4: "Disabled"}

// Services implements WinSys.
func (Win32) Services() ([]WinService, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, fmt.Errorf("service manager: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	var need, n, resume uint32
	var buf []byte
	for {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err := windows.EnumServicesStatusEx(h, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL, p, uint32(len(buf)), &need, &n, &resume, nil)
		if err == nil {
			break
		}
		if err != windows.ERROR_MORE_DATA || need <= uint32(len(buf)) {
			return nil, fmt.Errorf("services: %w", err)
		}
		buf = make([]byte, need)
		resume = 0
	}
	if n == 0 {
		return nil, nil
	}
	ents := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), n)
	out := make([]WinService, 0, n)
	for _, e := range ents {
		s := WinService{Name: windows.UTF16PtrToString(e.ServiceName), Display: windows.UTF16PtrToString(e.DisplayName),
			State: svcStates[e.ServiceStatusProcess.CurrentState], PID: e.ServiceStatusProcess.ProcessId}
		name, _ := windows.UTF16PtrFromString(s.Name)
		sh, err := windows.OpenService(h, name, windows.SERVICE_QUERY_CONFIG)
		if err != nil {
			s.Err = "config: " + err.Error()
			out = append(out, s)
			continue
		}
		ms := &mgr.Service{Name: s.Name, Handle: sh}
		if c, err := ms.Config(); err == nil {
			s.Start, s.Delayed, s.Account, s.Path, s.Description = svcStarts[c.StartType], c.DelayedAutoStart, c.ServiceStartName, c.BinaryPathName, c.Description
		} else {
			s.Err = "config: " + err.Error()
		}
		windows.CloseServiceHandle(sh)
		out = append(out, s)
	}
	return out, nil
}

// --- event logs ---------------------------------------------------------

const (
	evtQueryChannelPath      = 0x1
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
	evtFormatMessageEvent    = 1
	evtOpenChannelPath       = 1
	evtLogFileSize           = 3
	evtLogNumberOfLogRecords = 5
)

func evtClose(h uintptr) {
	if h != 0 {
		procEvtClose.Call(h)
	}
}

func evtRender(ev uintptr) (string, error) {
	var used, props uint32
	r, _, err := procEvtRender.Call(0, ev, evtRenderEventXML, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return "", err
	}
	buf := make([]uint16, used/2+1)
	r, _, err = procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

func evtMessage(pub, ev uintptr) string {
	var used uint32
	r, _, err := procEvtFormatMessage.Call(pub, ev, 0, 0, 0, evtFormatMessageEvent, 0, 0, uintptr(unsafe.Pointer(&used)))
	if r == 0 && err != windows.ERROR_INSUFFICIENT_BUFFER || used == 0 || used > 1<<20 {
		return ""
	}
	buf := make([]uint16, used)
	if r, _, _ = procEvtFormatMessage.Call(pub, ev, 0, 0, 0, evtFormatMessageEvent, uintptr(used), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used))); r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

var providerRe = regexp.MustCompile(`<Provider Name=['"]([^'"]+)['"]`)

// Events implements WinEvents.
func (Win32) Events(q WinEventQuery) ([]WinEventRaw, error) {
	ch, err := windows.UTF16PtrFromString(q.Channel)
	if err != nil {
		return nil, err
	}
	xp, err := windows.UTF16PtrFromString(q.XPath)
	if err != nil {
		return nil, err
	}
	flags := uintptr(evtQueryChannelPath)
	if !q.Oldest {
		flags |= evtQueryReverseDirection
	}
	rs, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(xp)), flags)
	if rs == 0 {
		return nil, fmt.Errorf("query %s: %w", q.Channel, err)
	}
	defer evtClose(rs)
	pubs := map[string]uintptr{}
	defer func() {
		for _, h := range pubs {
			evtClose(h)
		}
	}()
	var out []WinEventRaw
	hs := make([]uintptr, 32)
	for len(out) < q.Max {
		var got uint32
		r, _, err := procEvtNext.Call(rs, uintptr(len(hs)), uintptr(unsafe.Pointer(&hs[0])), 10000, 0, uintptr(unsafe.Pointer(&got)))
		if r == 0 {
			if err == windows.ERROR_NO_MORE_ITEMS {
				break
			}
			return out, fmt.Errorf("read %s: %w", q.Channel, err)
		}
		for _, h := range hs[:got] {
			if len(out) < q.Max {
				if x, err := evtRender(h); err == nil {
					ev := WinEventRaw{XML: x}
					if m := providerRe.FindStringSubmatch(x); m != nil {
						pub, ok := pubs[m[1]]
						if !ok {
							pn, _ := windows.UTF16PtrFromString(m[1])
							pub, _, _ = procEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(pn)), 0, 0, 0)
							pubs[m[1]] = pub
						}
						if pub != 0 {
							ev.Msg = evtMessage(pub, h)
						}
					}
					out = append(out, ev)
				}
			}
			evtClose(h)
		}
	}
	return out, nil
}

// LogInfo implements WinEvents.
func (Win32) LogInfo(channel string) WinLogInfo {
	ch, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return WinLogInfo{Err: err.Error()}
	}
	h, _, err := procEvtOpenLog.Call(0, uintptr(unsafe.Pointer(ch)), evtOpenChannelPath)
	if h == 0 {
		return WinLogInfo{Err: err.Error()}
	}
	defer evtClose(h)
	get := func(id uintptr) uint64 {
		var v [16]byte
		var used uint32
		if r, _, _ := procEvtGetLogInfo.Call(h, id, 16, uintptr(unsafe.Pointer(&v[0])), uintptr(unsafe.Pointer(&used))); r == 0 {
			return 0
		}
		return binary.LittleEndian.Uint64(v[:8])
	}
	return WinLogInfo{Records: get(evtLogNumberOfLogRecords), Size: get(evtLogFileSize)}
}

// --- registry -----------------------------------------------------------

func openKey(key string) (registry.Key, error) {
	root, rest, _ := strings.Cut(key, `\`)
	var k registry.Key
	switch strings.ToUpper(root) {
	case "HKLM":
		k = registry.LOCAL_MACHINE
	case "HKU":
		k = registry.USERS
	default:
		return 0, fmt.Errorf("unknown registry root %q", root)
	}
	return registry.OpenKey(k, rest, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
}

var regTypes = map[uint32]string{registry.SZ: "sz", registry.EXPAND_SZ: "expand_sz", registry.MULTI_SZ: "multi_sz", registry.DWORD: "dword", registry.QWORD: "qword", registry.BINARY: "binary"}

// RegValues implements WinRegistry.
func (Win32) RegValues(key string) ([]WinRegValue, error) {
	k, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	var out []WinRegValue
	for _, n := range names {
		_, t, err := k.GetValue(n, nil)
		if err != nil {
			continue
		}
		v := WinRegValue{Name: n, Type: regTypes[t]}
		switch t {
		case registry.SZ, registry.EXPAND_SZ:
			v.Value, _, _ = k.GetStringValue(n)
		case registry.MULTI_SZ:
			ss, _, _ := k.GetStringsValue(n)
			v.Value = strings.Join(ss, "; ")
		case registry.DWORD, registry.QWORD:
			i, _, _ := k.GetIntegerValue(n)
			v.Value = strconv.FormatUint(i, 10)
		default:
			b, _, _ := k.GetBinaryValue(n)
			if len(b) > 64 {
				b = b[:64]
			}
			v.Value = fmt.Sprintf("%x", b)
		}
		out = append(out, v)
	}
	return out, nil
}

// RegSubkeys implements WinRegistry.
func (Win32) RegSubkeys(key string) ([]string, error) {
	k, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

// ReadDir implements WinRegistry.
func (Win32) ReadDir(path string) ([]fs.DirEntry, error) { return os.ReadDir(path) }

// Env implements WinRegistry.
func (Win32) Env(name string) string { return os.Getenv(name) }

// --- accounts -----------------------------------------------------------

type userInfo2 struct {
	Name, Password       *uint16
	PasswordAge, Priv    uint32
	HomeDir, Comment     *uint16
	Flags                uint32
	ScriptPath           *uint16
	AuthFlags            uint32
	FullName, UsrComment *uint16
	Parms, Workstations  *uint16
	LastLogon            uint32
	LastLogoff           uint32
	AcctExpires          uint32
	MaxStorage           uint32
	UnitsPerWeek         uint32
	LogonHours           *byte
	BadPwCount           uint32
	NumLogons            uint32
	LogonServer          *uint16
	CountryCode          uint32
	CodePage             uint32
}

type localGroupMembersInfo2 struct {
	SID           *windows.SID
	SIDUsage      uint32
	DomainAndName *uint16
}

const (
	nerrSuccess        = 0
	filterNormalAcct   = 2
	maxPreferredLength = 0xFFFFFFFF
	ufAccountDisable   = 0x2
	userPrivAdmin      = 2
)

// Users implements WinAccounts.
func (Win32) Users() ([]WinUser, error) {
	var out []WinUser
	var resume uint32
	for {
		var buf *byte
		var read, total uint32
		r, _, _ := procNetUserEnum.Call(0, 2, filterNormalAcct, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != nerrSuccess && syscall.Errno(r) != windows.ERROR_MORE_DATA {
			return out, fmt.Errorf("users: %w", syscall.Errno(r))
		}
		if buf != nil && read > 0 {
			for _, u := range unsafe.Slice((*userInfo2)(unsafe.Pointer(buf)), read) {
				w := WinUser{Name: windows.UTF16PtrToString(u.Name), Comment: windows.UTF16PtrToString(u.Comment),
					Enabled: u.Flags&ufAccountDisable == 0, Admin: u.Priv == userPrivAdmin,
					PasswordAge: time.Duration(u.PasswordAge) * time.Second, BadPasswords: u.BadPwCount, Logons: u.NumLogons}
				if u.LastLogon != 0 {
					w.LastLogon = time.Unix(int64(u.LastLogon), 0)
				}
				if sid, _, _, err := windows.LookupSID("", w.Name); err == nil {
					w.SID = sid.String()
				}
				out = append(out, w)
			}
		}
		if buf != nil {
			windows.NetApiBufferFree(buf)
		}
		if r == nerrSuccess {
			return out, nil
		}
	}
}

// Groups implements WinAccounts.
func (Win32) Groups(sids []string) []WinGroup {
	var out []WinGroup
	for _, s := range sids {
		g := WinGroup{SID: s}
		sid, err := windows.StringToSid(s)
		if err != nil {
			continue
		}
		name, _, _, err := sid.LookupAccount("")
		if err != nil {
			continue // the group does not exist on this edition
		}
		g.Name = name
		gn, _ := windows.UTF16PtrFromString(name)
		var buf *byte
		var read, total, resume uint32
		r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(gn)), 2, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != nerrSuccess {
			g.Err = syscall.Errno(r).Error()
		} else if buf != nil && read > 0 {
			for _, m := range unsafe.Slice((*localGroupMembersInfo2)(unsafe.Pointer(buf)), read) {
				g.Members = append(g.Members, windows.UTF16PtrToString(m.DomainAndName)+" ("+m.SID.String()+")")
			}
		}
		if buf != nil {
			windows.NetApiBufferFree(buf)
		}
		out = append(out, g)
	}
	return out
}

var wtsStates = map[uint32]string{0: "active", 1: "connected", 2: "connect_query", 3: "shadow", 4: "disconnected", 5: "idle", 6: "listen", 7: "reset", 8: "down", 9: "init"}

func wtsString(id uint32, class uintptr) string {
	var p *uint16
	var n uint32
	if r, _, _ := procWTSQuerySessionInfoW.Call(0, uintptr(id), class, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&n))); r == 0 || p == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	return windows.UTF16PtrToString(p)
}

// Sessions implements WinAccounts.
func (Win32) Sessions() ([]WinSession, error) {
	var si *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &si, &n); err != nil {
		return nil, fmt.Errorf("sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(si)))
	var out []WinSession
	for _, s := range unsafe.Slice(si, n) {
		w := WinSession{ID: s.SessionID, Station: windows.UTF16PtrToString(s.WindowStationName), State: wtsStates[s.State]}
		if u := wtsString(s.SessionID, 5); u != "" { // WTSUserName
			w.User = u
			if d := wtsString(s.SessionID, 7); d != "" { // WTSDomainName
				w.User = d + `\` + u
			}
		}
		w.Client = wtsString(s.SessionID, 10) // WTSClientName
		out = append(out, w)
	}
	return out, nil
}

// --- files ----------------------------------------------------------------

// ReadFileMax implements WinFiles: a plain read, at most max bytes.
func (Win32) ReadFileMax(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// StatFile implements WinFiles.
func (Win32) StatFile(path string) (fs.FileInfo, error) { return os.Stat(path) }
