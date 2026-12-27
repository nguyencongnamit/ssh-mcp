//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// updaterPrivileges: the updater runs as SYSTEM (the ssh-mcp-agent-update
// scheduled task the installer registers with -ReleaseKeyFile), never as
// the agent's own account, which cannot write its binary.
func updaterPrivileges() error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("update runs as SYSTEM (the ssh-mcp-agent-update scheduled task)")
	}
	return nil
}

func withService(fn func(s *mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}

func waitState(ctx context.Context, s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(90 * time.Second)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: still in state %d", serviceName, st.State)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func stopService(ctx context.Context, s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	return waitState(ctx, s, svc.Stopped)
}

func stopAgent(ctx context.Context) error {
	return withService(func(s *mgr.Service) error { return stopService(ctx, s) })
}

func restartAgent(ctx context.Context) error {
	return withService(func(s *mgr.Service) error {
		if err := stopService(ctx, s); err != nil {
			return err
		}
		if err := s.Start(); err != nil {
			return err
		}
		return waitState(ctx, s, svc.Running)
	})
}
