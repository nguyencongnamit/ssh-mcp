//go:build windows && (amd64 || arm64)

package agent

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WMI event subscriptions (a filter, a consumer and the binding between
// them) are a persistence technique that leaves no file, service or Run
// key. They are read through WMI's own COM interface, in the
// root\subscription namespace, with three fixed WQL queries; every object
// is returned as its MOF text. Only the read methods below are called
// (wbemcli.h vtable order): no slot that writes, deletes or runs a method
// is named here.
const (
	slotLocatorConnectServer = 3  // IWbemLocator::ConnectServer
	slotServicesExecQuery    = 20 // IWbemServices::ExecQuery
	slotEnumNext             = 4  // IEnumWbemClassObject::Next
	slotObjectGetObjectText  = 13 // IWbemClassObject::GetObjectText

	wbemFlagForwardOnly    = 0x20
	wbemFlagReturnNow      = 0x10
	wmiNextTimeoutMS       = 10000
	maxWMIObjects          = 2000
	rpcAuthnWinNT          = 10
	rpcAuthnLevelCall      = 3
	rpcImpLevelImpersonate = 3
)

var (
	procCoSetProxyBlanket = modOle32.NewProc("CoSetProxyBlanket")

	clsidWbemLocator = windows.GUID{Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0, Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	iidIWbemLocator  = windows.GUID{Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF, Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
)

// wmiClasses are the subscription classes listed (__EventConsumer covers
// every consumer class).
var wmiClasses = []string{"__EventFilter", "__EventConsumer", "__FilterToConsumerBinding"}

// bstrAlloc returns a BSTR the caller frees with bstrFree.
func bstrAlloc(s string) (uintptr, error) {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return 0, err
	}
	b, _, _ := syscall.SyscallN(procSysAllocString.Addr(), uintptr(unsafe.Pointer(p)))
	if b == 0 {
		return 0, errors.New("out of memory")
	}
	return b, nil
}

func bstrFree(b uintptr) {
	if b != 0 {
		syscall.SyscallN(procSysFreeString.Addr(), b)
	}
}

// blanket sets the proxy's security: the agent's own identity, packets
// authenticated per call. Without it WMI sees an identify-level caller.
func blanket(o *comObj) error {
	return hresult(syscall.SyscallN(procCoSetProxyBlanket.Addr(), o.this(), rpcAuthnWinNT, 0, 0, rpcAuthnLevelCall, rpcImpLevelImpersonate, 0, 0))
}

// WMISubscriptions implements WinWMI.
func (Win32) WMISubscriptions() ([]WinWMIObject, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil && !errors.Is(err, syscall.Errno(1)) {
		return nil, err
	}
	defer windows.CoUninitialize()

	var loc *comObj
	if err := hresult(syscall.SyscallN(procCoCreateInstance.Addr(), uintptr(unsafe.Pointer(&clsidWbemLocator)), 0, 1, // CLSCTX_INPROC_SERVER
		uintptr(unsafe.Pointer(&iidIWbemLocator)), uintptr(unsafe.Pointer(&loc)))); err != nil {
		return nil, fmt.Errorf("WMI locator: %w", err)
	}
	if loc == nil {
		return nil, errNilCOM
	}
	defer loc.release()
	ns, err := bstrAlloc(`ROOT\subscription`)
	if err != nil {
		return nil, err
	}
	defer bstrFree(ns)
	var svc *comObj
	if err := hresult(syscall.SyscallN(loc.fn(slotLocatorConnectServer), loc.this(), ns, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svc)))); err != nil {
		return nil, fmt.Errorf(`connect ROOT\subscription: %w`, err)
	}
	if svc == nil {
		return nil, errNilCOM
	}
	defer svc.release()
	if err := blanket(svc); err != nil {
		return nil, fmt.Errorf("proxy security: %w", err)
	}
	wql, err := bstrAlloc("WQL")
	if err != nil {
		return nil, err
	}
	defer bstrFree(wql)
	var out []WinWMIObject
	var errs []string
	for _, cls := range wmiClasses {
		objs, err := wmiQuery(svc, wql, "SELECT * FROM "+cls, maxWMIObjects-len(out))
		out = append(out, objs...)
		if err != nil {
			if len(out) == 0 && cls == wmiClasses[0] && strings.HasPrefix(err.Error(), "WBEM_E_ACCESS_DENIED") {
				return nil, err // the same for every class
			}
			errs = append(errs, cls+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return out, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// wbemError names WMI's own codes (0x8004xxxx), which Windows has no
// message text for.
func wbemError(err error) error {
	var e windows.Errno
	if !errors.As(err, &e) || uint32(e)&0xFFFF0000 != 0x80040000 {
		return err
	}
	if uint32(e) == 0x80041003 {
		return errors.New("WBEM_E_ACCESS_DENIED (0x80041003): the namespace has no Enable Account entry for the agent's service SID (installer grant, -NoWMIRead)")
	}
	return fmt.Errorf("WMI error 0x%08X", uint32(e))
}

func wmiQuery(svc *comObj, wql uintptr, query string, max int) ([]WinWMIObject, error) {
	q, err := bstrAlloc(query)
	if err != nil {
		return nil, err
	}
	defer bstrFree(q)
	var enum *comObj
	if err := hresult(syscall.SyscallN(svc.fn(slotServicesExecQuery), svc.this(), wql, q, wbemFlagForwardOnly|wbemFlagReturnNow, 0, uintptr(unsafe.Pointer(&enum)))); err != nil {
		return nil, wbemError(err)
	}
	if enum == nil {
		return nil, errNilCOM
	}
	defer enum.release()
	_ = blanket(enum)
	var out []WinWMIObject
	for len(out) < max {
		var obj *comObj
		var n uint32
		r, _, _ := syscall.SyscallN(enum.fn(slotEnumNext), enum.this(), wmiNextTimeoutMS, 1, uintptr(unsafe.Pointer(&obj)), uintptr(unsafe.Pointer(&n)))
		if int32(r) < 0 {
			return out, wbemError(windows.Errno(uint32(r)))
		}
		if n == 0 || obj == nil {
			if r == 0x40004 { // WBEM_S_TIMEDOUT
				return out, errors.New("timed out")
			}
			return out, nil
		}
		var text *uint16
		err := hresult(syscall.SyscallN(obj.fn(slotObjectGetObjectText), obj.this(), 0, uintptr(unsafe.Pointer(&text))))
		w := WinWMIObject{}
		switch {
		case err != nil:
			w.Err = err.Error()
		case text != nil:
			w.Text = windows.UTF16PtrToString(text)
			syscall.SyscallN(procSysFreeString.Addr(), uintptr(unsafe.Pointer(text)))
		}
		obj.release()
		out = append(out, w)
	}
	return out, nil
}
