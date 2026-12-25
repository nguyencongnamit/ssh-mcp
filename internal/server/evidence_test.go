package server

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func TestRuntimeEvidenceTools(t *testing.T) {
	h := newHarness(t)
	h.live.out = "pid: 4242\nenv names: AWS_SECRET_ACCESS_KEY PATH\ncmdline: app --password=hunter2fake\n"
	cs, _ := h.session(t, h.tok["ops-bot"])

	out, isErr := call(t, cs, protocol.ToolProcDetail, map[string]any{"host": "web-staging", "pid": 4242})
	if isErr || h.live.n() != 1 || string(h.live.calls[0].Args) != `{"pid":4242}` {
		t.Fatalf("proc_detail: %v %s", h.live.calls, out)
	}
	if strings.Contains(out, "hunter2fake") || !strings.Contains(out, "untrusted-output") {
		t.Fatalf("not redacted/fenced:\n%s", out)
	}
	if _, isErr := call(t, cs, protocol.ToolNetConnections, map[string]any{"host": "web-staging"}); isErr || h.live.calls[1].Tool != protocol.ToolNetConnections {
		t.Fatal("net_connections not routed")
	}
	// The server validates; the helper on the host clamps days to 90 again.
	if _, isErr := call(t, cs, protocol.ToolPersistence, map[string]any{"host": "web-staging", "days": 500}); isErr || h.live.calls[2].Tool != protocol.ToolPersistence {
		t.Fatalf("persistence not routed: %+v", h.live.calls)
	}
	// Bad PIDs never leave the server.
	for _, pid := range []int{0, -1, protocol.MaxPID + 1} {
		if out, isErr := call(t, cs, protocol.ToolProcDetail, map[string]any{"host": "web-staging", "pid": pid}); !isErr {
			t.Fatalf("pid %d accepted: %s", pid, out)
		}
	}
	if h.live.n() != 3 {
		t.Fatalf("refused calls reached the host: %d", h.live.n())
	}
	// Linux-only on Windows hosts, with a pointer to the Windows tool.
	out, isErr = call(t, cs, protocol.ToolNetConnections, map[string]any{"host": "iis-staging"})
	if !isErr || !strings.Contains(out, "listening_ports") || h.win.n() != 0 {
		t.Fatalf("net_connections on windows: %s", out)
	}
	// A narrow identity is not granted the tool.
	cs2, _ := h.session(t, h.tok["log-bot"])
	if _, isErr := call(t, cs2, protocol.ToolProcDetail, map[string]any{"host": "web-staging", "pid": 1}); !isErr {
		t.Fatal("log-bot reached proc_detail")
	}
}
