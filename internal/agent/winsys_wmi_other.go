//go:build windows && !(amd64 || arm64)

package agent

import "errors"

// WMISubscriptions implements WinWMI: 64-bit Windows only, as for tasks.
func (Win32) WMISubscriptions() ([]WinWMIObject, error) {
	return nil, errors.New("WMI subscriptions are read on 64-bit Windows only")
}
