//go:build unix

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// HelperExecutor runs tasks with the helper code that runs behind sshd on
// the SSH route: same argument schema, same path floor ∩ certificate
// paths, same root helper over its unix socket.
type HelperExecutor struct {
	Cfg *Config
	// New builds the helper (tests replace it).
	New func(floor pathpolicy.Policy) *helper.Helper
	// ReadRoot reads a root-owned file (tests replace it).
	ReadRoot func(path string, max int64) ([]byte, error)
}

func (e *HelperExecutor) newHelper() (*helper.Helper, error) {
	floor, err := e.loadFloor()
	if err != nil {
		return nil, fmt.Errorf("local floor: %w", err)
	}
	mk := e.New
	if mk == nil {
		mk = helper.New
	}
	h := mk(floor)
	h.RootSocket = e.Cfg.RootSocket
	return h, nil
}

func (e *HelperExecutor) readRoot(path string, max int64) ([]byte, error) {
	if e.ReadRoot != nil {
		return e.ReadRoot(path, max)
	}
	return helper.RootOwnedFile(path, max)
}

func (e *HelperExecutor) loadFloor() (pathpolicy.Policy, error) { return helper.LoadFloor(e.Cfg.Floor) }

func init() { isRefusalAny = isRefusal }

// prepare checks the task against the local floor and its certificate and
// returns a helper set up for it.
func (e *HelperExecutor) prepare(t *agentproto.Task) (*helper.Helper, []byte, error) {
	switch {
	case runtime.GOOS == "darwin" && !slices.Contains(protocol.MacAgentTools, t.Tool):
		return nil, nil, refused("%s is not on the macOS agent (it runs %s)", t.Tool, strings.Join(protocol.MacAgentTools, ", "))
	case protocol.IsIncidentTool(t.Tool) && !e.Cfg.IncidentMode:
		return nil, nil, refused("incident mode is not allowed on this host (local agent policy)")
	case t.Tool == protocol.ToolMemoryCapture && !e.Cfg.MemoryCapture:
		return nil, nil, refused("memory_capture is not allowed on this host (local agent policy)")
	}
	// The helper's own schema, before anything else: unknown fields,
	// wrong types, out-of-range values and path shapes are refused here.
	if _, err := protocol.Normalize(t.Tool, t.Args); err != nil {
		return nil, nil, refused("%v", err)
	}
	caKeys, err := e.readRoot(e.Cfg.SSHCA, 64<<10)
	if err != nil {
		return nil, nil, fmt.Errorf("SSH CA: %w", err)
	}
	auth := []byte(t.Auth + "\n")
	cert, err := helper.VerifyCert(auth, caKeys)
	if err != nil {
		return nil, nil, refused("%v", err)
	}
	if !slices.Contains(cert.ValidPrincipals, ca.PrincipalLive) {
		return nil, nil, refused("certificate is not a live-tool certificate")
	}
	paths, err := helper.CertPolicy(auth, caKeys)
	if err != nil {
		return nil, nil, refused("%v", err)
	}
	h, err := e.newHelper()
	if err != nil {
		return nil, nil, err
	}
	h.CertPaths = paths
	h.AuthInfo = auth
	line, err := json.Marshal(protocol.Request{Tool: t.Tool, Args: t.Args})
	if err != nil {
		return nil, nil, err
	}
	if len(line) > protocol.MaxRequestBytes {
		return nil, nil, refused("request too large")
	}
	return h, line, nil
}

func isRefusal(err error) bool {
	return errors.Is(err, errRefused) || errors.Is(err, protocol.ErrInvalid) || errors.Is(err, helper.ErrDenied)
}

// RunText runs a text tool and returns its output.
func (e *HelperExecutor) RunText(ctx context.Context, t *agentproto.Task) (string, error) {
	h, line, err := e.prepare(t)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.TimeoutSec)*time.Second)
	defer cancel()
	err = h.Run(ctx, string(line), &buf)
	return buf.String(), err
}

// RunStream runs an evidence tool, writing the framed stream to w.
func (e *HelperExecutor) RunStream(ctx context.Context, t *agentproto.Task, w io.Writer) error {
	h, line, err := e.prepare(t)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.TimeoutSec)*time.Second)
	defer cancel()
	return h.Run(ctx, string(line), w)
}

// Inventory returns host_overview and listening_ports for the heartbeat.
// No certificate: the helper gets a path policy that allows nothing, and
// neither tool reads a file through it.
func (e *HelperExecutor) Inventory(ctx context.Context) (overview, ports string) {
	h, err := e.newHelper()
	if err != nil {
		return "", ""
	}
	h.CertPaths = &pathpolicy.Policy{}
	run := func(tool string) string {
		var b bytes.Buffer
		line, _ := json.Marshal(protocol.Request{Tool: tool, Args: json.RawMessage(`{}`)})
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := h.Run(cctx, string(line), &b); err != nil {
			fmt.Fprintf(&b, "\n[%v]\n", err)
		}
		if b.Len() > 64<<10 {
			b.Truncate(64 << 10)
		}
		return b.String()
	}
	return run(protocol.ToolHostOverview), run(protocol.ToolListeningPorts)
}
