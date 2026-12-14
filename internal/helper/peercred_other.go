//go:build !linux

package helper

import (
	"errors"
	"net"
)

// peerUID is implemented on Linux only; elsewhere every peer is refused
// unless the check is disabled.
func peerUID(net.Conn) (int, error) { return -1, errors.New("peer credentials unsupported on this OS") }
