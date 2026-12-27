//go:build unix

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// errRootOff is shown on hosts without the root helper.
var errRootOff = errors.New("runtime evidence tools are not enabled on this host (no ssh-mcp root helper; bootstrap with ROOT_REPORT=1, see docs/deployment.md)")

// rootTimeout bounds one root request from agent-ro's side.
func rootTimeout(tool string) time.Duration {
	switch tool {
	case protocol.ToolIncidentSnapshot:
		return 15 * time.Minute
	case protocol.ToolMemoryCapture:
		return 4 * time.Hour
	}
	return 90 * time.Second
}

// rootCall forwards a validated request, with the session's certificate, to
// the root helper and copies its answer to w. Text answers go through the
// usual cap; evidence streams are relayed byte for byte (the server checks
// their framing and hash).
func (h *Helper) rootCall(ctx context.Context, w io.Writer, tool string, args json.RawMessage) error {
	sock := h.RootSocket
	if sock == "" {
		sock = protocol.DefaultRootSocket
	}
	ctx, cancel := context.WithTimeout(ctx, rootTimeout(tool))
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		var ne *net.OpError
		if errors.As(err, &ne) {
			return fmt.Errorf("%w: %v", protocol.ErrInvalid, errRootOff)
		}
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	line, err := json.Marshal(protocol.RootRequest{Tool: tool, Args: args, Auth: string(h.AuthInfo)})
	if err != nil {
		return err
	}
	if _, err := c.Write(append(line, '\n')); err != nil {
		return err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	st, err := protocol.ReadStatus(br)
	if err != nil {
		return err
	}
	if !st.OK {
		if st.Refused {
			return fmt.Errorf("%w: %s", protocol.ErrInvalid, st.Error)
		}
		return errors.New(st.Error)
	}
	if protocol.IsStreamTool(tool) {
		_, err = io.Copy(w, br)
		return err
	}
	cw := newCapWriter(w, protocol.MaxFileBytes)
	defer cw.finish()
	_, err = io.Copy(cw, br)
	return err
}
