//go:build windows && (amd64 || arm64)

package agent

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Scheduled tasks come from the Task Scheduler service through its COM
// interface (ITaskService), because the task files (System32\Tasks) and
// the TaskCache registry keys are readable by administrators and SYSTEM
// only. The service applies each task's own security descriptor: the
// agent sees the tasks its account may read, and the output says so.
//
// Only the read methods below are ever called. The vtable slots are the
// ones in taskschd.h (IUnknown 0-2, IDispatch 3-6, then the interface's
// own methods in declaration order); no slot of a method that changes,
// runs or stops a task is named here.
const (
	slotRelease = 2

	slotServiceGetFolder = 7  // ITaskService::GetFolder
	slotServiceConnect   = 10 // ITaskService::Connect

	slotFolderGetPath    = 8  // ITaskFolder::get_Path
	slotFolderGetFolders = 10 // ITaskFolder::GetFolders
	slotFolderGetTasks   = 14 // ITaskFolder::GetTasks

	slotCollCount = 7 // get_Count (both collections)
	slotCollItem  = 8 // get_Item (both collections)

	slotTaskPath       = 8  // IRegisteredTask::get_Path
	slotTaskState      = 9  // IRegisteredTask::get_State
	slotTaskLastRun    = 15 // IRegisteredTask::get_LastRunTime
	slotTaskLastResult = 16 // IRegisteredTask::get_LastTaskResult
	slotTaskNextRun    = 18 // IRegisteredTask::get_NextRunTime
	slotTaskXML        = 20 // IRegisteredTask::get_Xml

	taskEnumHidden = 1 // TASK_ENUM_HIDDEN
	maxTaskFolders = 2000
	maxTasks       = 20000
)

var (
	modOle32    = windows.NewLazySystemDLL("ole32.dll")
	modOleAut32 = windows.NewLazySystemDLL("oleaut32.dll")

	procCoCreateInstance = modOle32.NewProc("CoCreateInstance")
	procSysAllocString   = modOleAut32.NewProc("SysAllocString")
	procSysFreeString    = modOleAut32.NewProc("SysFreeString")

	clsidTaskScheduler = windows.GUID{Data1: 0x0F87369F, Data2: 0xA4E5, Data3: 0x4CFC, Data4: [8]byte{0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD}}
	iidITaskService    = windows.GUID{Data1: 0x2FABA4C7, Data2: 0x4DA9, Data3: 0x4013, Data4: [8]byte{0x96, 0x97, 0x20, 0xCC, 0x3F, 0xD4, 0x0F, 0x85}}
)

// comObj is a COM interface pointer: its first word is the vtable. It
// points into COM's memory, never Go's.
type comObj struct{ vtbl *[64]uintptr }

// Every out-parameter's address is converted to uintptr inside the
// syscall.SyscallN argument list itself, never in a wrapper: only there
// does the compiler keep the variable alive and in place for the call
// (a goroutine stack may move between a conversion and the call).

func (o *comObj) fn(slot int) uintptr { return o.vtbl[slot] }
func (o *comObj) this() uintptr       { return uintptr(unsafe.Pointer(o)) }
func hresult(r, _ uintptr, _ syscall.Errno) error {
	if int32(r) < 0 {
		return windows.Errno(uint32(r))
	}
	return nil
}

func (o *comObj) release() {
	if o != nil {
		syscall.SyscallN(o.fn(slotRelease), o.this())
	}
}

// variant is a VARIANT on 64-bit Windows (24 bytes). Both amd64 and
// arm64 pass a structure this size by reference, so a VARIANT argument
// is a pointer to one of these.
type variant struct {
	vt   uint16
	_    [3]uint16
	val  int64
	_pad int64
}

var errNilCOM = errors.New("Task Scheduler returned no object")

func (o *comObj) bstr(slot int) (string, error) {
	if o == nil {
		return "", errNilCOM
	}
	var p *uint16
	if err := hresult(syscall.SyscallN(o.fn(slot), o.this(), uintptr(unsafe.Pointer(&p)))); err != nil {
		return "", err
	}
	if p == nil {
		return "", nil
	}
	defer syscall.SyscallN(procSysFreeString.Addr(), uintptr(unsafe.Pointer(p)))
	return windows.UTF16PtrToString(p), nil
}

func (o *comObj) long(slot int) (int32, error) {
	if o == nil {
		return 0, errNilCOM
	}
	var v int32
	err := hresult(syscall.SyscallN(o.fn(slot), o.this(), uintptr(unsafe.Pointer(&v))))
	return v, err
}

// date reads a DATE (days since 1899-12-30, local time). A task that
// never ran reports 0 or a date before 2000: those are no time.
func (o *comObj) date(slot int) time.Time {
	if o == nil {
		return time.Time{}
	}
	var d float64
	if hresult(syscall.SyscallN(o.fn(slot), o.this(), uintptr(unsafe.Pointer(&d)))) != nil || d < 36526 { // 2000-01-01
		return time.Time{}
	}
	days := math.Floor(d)
	secs := int(math.Round((d - days) * 86400))
	return time.Date(1899, 12, 30+int(days), 0, 0, secs, 0, time.Local)
}

// object calls a method that takes one integer or BSTR argument and
// returns an interface.
func (o *comObj) object(slot int, arg uintptr) (*comObj, error) {
	if o == nil {
		return nil, errNilCOM
	}
	var out *comObj
	if err := hresult(syscall.SyscallN(o.fn(slot), o.this(), arg, uintptr(unsafe.Pointer(&out)))); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errNilCOM
	}
	return out, nil
}

// item returns element i (1-based) of a COM collection.
func (o *comObj) item(i int32) (*comObj, error) {
	if o == nil {
		return nil, errNilCOM
	}
	idx := &variant{vt: 3, val: int64(i)} // VT_I4
	var out *comObj
	if err := hresult(syscall.SyscallN(o.fn(slotCollItem), o.this(), uintptr(unsafe.Pointer(idx)), uintptr(unsafe.Pointer(&out)))); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errNilCOM
	}
	return out, nil
}

// Tasks implements WinTasks.
func (Win32) Tasks() ([]WinTask, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil && !errors.Is(err, syscall.Errno(1)) { // S_FALSE: already initialised
		return nil, err
	}
	defer windows.CoUninitialize()

	var svc *comObj
	if err := hresult(syscall.SyscallN(procCoCreateInstance.Addr(), uintptr(unsafe.Pointer(&clsidTaskScheduler)), 0, 1, // CLSCTX_INPROC_SERVER
		uintptr(unsafe.Pointer(&iidITaskService)), uintptr(unsafe.Pointer(&svc)))); err != nil {
		return nil, err
	}
	if svc == nil {
		return nil, errNilCOM
	}
	defer svc.release()
	empty := &variant{} // VT_EMPTY: this machine, the caller's own account
	if err := hresult(syscall.SyscallN(svc.fn(slotServiceConnect), svc.this(),
		uintptr(unsafe.Pointer(empty)), uintptr(unsafe.Pointer(empty)), uintptr(unsafe.Pointer(empty)), uintptr(unsafe.Pointer(empty)))); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	root16, _ := windows.UTF16PtrFromString(`\`)
	root, _, _ := syscall.SyscallN(procSysAllocString.Addr(), uintptr(unsafe.Pointer(root16)))
	if root == 0 {
		return nil, errors.New("out of memory")
	}
	defer syscall.SyscallN(procSysFreeString.Addr(), root)
	folder, err := svc.object(slotServiceGetFolder, root)
	if err != nil {
		return nil, fmt.Errorf("root folder: %w", err)
	}
	var out []WinTask
	queue := []*comObj{folder}
	for n := 0; len(queue) > 0; n++ {
		f := queue[0]
		queue = queue[1:]
		if n >= maxTaskFolders || len(out) >= maxTasks {
			f.release()
			continue
		}
		path, _ := f.bstr(slotFolderGetPath)
		out = append(out, folderTasks(f, path)...)
		subs, err := f.object(slotFolderGetFolders, 0)
		if err != nil {
			out = append(out, WinTask{Path: path, Folder: true, Err: "subfolders: " + err.Error()})
		} else {
			cnt, _ := subs.long(slotCollCount)
			for i := int32(1); i <= cnt; i++ {
				if sub, err := subs.item(i); err == nil {
					queue = append(queue, sub)
				}
			}
			subs.release()
		}
		f.release()
	}
	return out, nil
}

func folderTasks(f *comObj, path string) []WinTask {
	coll, err := f.object(slotFolderGetTasks, taskEnumHidden)
	if err != nil {
		return []WinTask{{Path: path, Folder: true, Err: "tasks: " + err.Error()}}
	}
	defer coll.release()
	cnt, _ := coll.long(slotCollCount)
	var out []WinTask
	for i := int32(1); i <= cnt; i++ {
		t, err := coll.item(i)
		if err != nil {
			out = append(out, WinTask{Path: path, Folder: true, Err: "task: " + err.Error()})
			continue
		}
		var w WinTask
		w.Path, _ = t.bstr(slotTaskPath)
		if st, err := t.long(slotTaskState); err == nil {
			w.State = taskStates[st]
		}
		w.LastRun = t.date(slotTaskLastRun)
		w.NextRun = t.date(slotTaskNextRun)
		if r, err := t.long(slotTaskLastResult); err == nil {
			w.LastResult, w.HasResult = uint32(r), true
		}
		if x, err := t.bstr(slotTaskXML); err != nil {
			w.Err = "definition: " + err.Error()
		} else {
			w.XML = x
		}
		t.release()
		out = append(out, w)
	}
	return out
}

// taskStates are the TASK_STATE names Get-ScheduledTask prints.
var taskStates = map[int32]string{0: "Unknown", 1: "Disabled", 2: "Queued", 3: "Ready", 4: "Running"}
