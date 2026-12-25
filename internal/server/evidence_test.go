package server

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func TestRuntimeEvidenceTools(t *testing.T) {
	h := newHarness(t)
	h.live.out = "tcp ESTABLISHED 10.0.0.5:443 203.0.113.9:4444 4242/app/www --password=hunter2fake\n"
	cs, _ := h.session(t, h.tok["ops-bot"])

	out, isErr := call(t, cs, protocol.ToolNetConnections, map[string]any{"host": "web-staging"})
	if isErr || h.live.n() != 1 || h.live.calls[0].Tool != protocol.ToolNetConnections {
		t.Fatalf("net_connections: %v %s", h.live.calls, out)
	}
	if strings.Contains(out, "hunter2fake") || !strings.Contains(out, "untrusted-output") {
		t.Fatalf("not redacted/fenced:\n%s", out)
	}
	// Linux-only on Windows hosts, with a pointer to the Windows tool.
	out, isErr = call(t, cs, protocol.ToolNetConnections, map[string]any{"host": "iis-staging"})
	if !isErr || !strings.Contains(out, "listening_ports") || h.win.n() != 0 {
		t.Fatalf("net_connections on windows: %s", out)
	}
	// A narrow identity is not granted the tool.
	cs2, _ := h.session(t, h.tok["log-bot"])
	if _, isErr := call(t, cs2, protocol.ToolNetConnections, map[string]any{"host": "web-staging"}); !isErr {
		t.Fatal("log-bot reached net_connections")
	}
}
