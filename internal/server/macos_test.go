package server

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// A macOS host runs the macOS agent tools over the live route; every other
// tool is refused on the server, before anything reaches the host.
func TestMacOSHost(t *testing.T) {
	h := newHarnessWith(t, testPolicy, func(s *Server) {
		st := s.Inventory.(*inventory.Static)
		st.List = append(st.List, inventory.Host{ID: "mac-0000000000001", Name: "mac-staging", OS: inventory.OSMacOS,
			Transport: "agent", Tags: map[string]string{"env": "staging"}})
	})
	h.live.out = "PID USER %CPU\n1 root 0.0 /sbin/launchd\n"
	cs, err := h.session(t, h.tok["ops-bot"])
	if err != nil {
		t.Fatal(err)
	}
	out, isErr := call(t, cs, protocol.ToolPS, map[string]any{"host": "mac-staging"})
	if isErr || !strings.Contains(out, "launchd") || h.live.n() != 1 {
		t.Fatalf("ps: %v %s", isErr, out)
	}
	for tool, args := range map[string]map[string]any{
		protocol.ToolJournal:          {"host": "mac-staging"},
		protocol.ToolNetConnections:   {"host": "mac-staging"},
		protocol.ToolIncidentSnapshot: {"host": "mac-staging", "reason": "INC-0042 check"},
		protocol.ToolMemoryCapture:    {"host": "mac-staging", "reason": "INC-0042 check"},
	} {
		out, isErr := call(t, cs, tool, args)
		if !isErr || !strings.Contains(out, "not on the macOS agent") {
			t.Errorf("%s: %v %s", tool, isErr, out)
		}
	}
	if out, isErr := call(t, cs, protocol.ToolScheduledTasks, map[string]any{"host": "mac-staging"}); !isErr || !strings.Contains(out, "Windows") {
		t.Errorf("scheduled_tasks: %v %s", isErr, out)
	}
	if h.live.n() != 1 {
		t.Errorf("a refused tool reached the host: %d calls", h.live.n())
	}
	if out, _ := call(t, cs, "list_hosts", map[string]any{}); !strings.Contains(out, "os=macos") {
		t.Errorf("list_hosts:\n%s", out)
	}
}
