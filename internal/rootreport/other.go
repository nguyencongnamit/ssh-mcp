//go:build !linux

package rootreport

import "errors"

// DropAllCaps is Linux-only; on other systems no tool is registered.
func DropAllCaps() error { return errors.New("the root helper runs on Linux only") }

// NarrowCaps is Linux-only.
func NarrowCaps([]uintptr) error { return errors.New("the root helper runs on Linux only") }
