//go:build windows

package main

import (
	"context"

	"golang.org/x/sys/windows/svc"
)

const serviceName = "ssh-mcp-agent"

// asService runs fn under the Windows service manager when started by it.
// Stop and shutdown requests cancel fn's context; fn's exit code becomes
// the service's (3: stopped, disabled or revoked, no recovery restart).
func asService(fn func(ctx context.Context) (int, error)) (bool, int, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, 0, err
	}
	h := &handler{fn: fn}
	if err := svc.Run(serviceName, h); err != nil {
		return true, 1, err
	}
	return true, h.code, h.err
}

type handler struct {
	fn   func(ctx context.Context) (int, error)
	code int
	err  error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.code, h.err = h.fn(ctx)
		close(done)
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-done:
			cancel()
			return true, uint32(h.code)
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
