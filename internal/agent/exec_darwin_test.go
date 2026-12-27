//go:build darwin

package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// The macOS agent on this machine: every macOS tool through the executor
// with a signed certificate, the real commands, and the macOS floor.
func TestExecutorDarwinLive(t *testing.T) {
	b := newExecBed(t)
	b.e.New = func(pathpolicy.Policy) *helper.Helper { return helper.New(pathpolicy.DefaultDarwin()) }
	cases := map[string]struct{ args, want string }{
		protocol.ToolHostOverview:   {`{}`, "ProductVersion"},
		protocol.ToolPS:             {`{"limit":5}`, "ELAPSED ARGS"},
		protocol.ToolListeningPorts: {`{}`, "proto\tlocal"},
		protocol.ToolReadFile:       {`{"path":"/etc/hosts"}`, "localhost"},
		protocol.ToolTailFile:       {`{"path":"/etc/hosts","lines":5}`, "localhost"},
		protocol.ToolListDir:        {`{"path":"/System/Library/LaunchDaemons"}`, ".plist"},
	}
	for tool, c := range cases {
		out, err := b.e.RunText(context.Background(), b.task(t, b.ca, tool, c.args, []string{"/etc/", "/System/Library/"}))
		if err != nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: %v\n%.400s", tool, err, out)
		}
	}
	// The certificate narrows the floor: /etc is allowed on the host but
	// not by this certificate.
	if _, err := b.e.RunText(context.Background(), b.task(t, b.ca, protocol.ToolReadFile, `{"path":"/etc/hosts"}`, []string{"/var/log/"})); err == nil {
		t.Error("certificate policy ignored")
	}
	if _, err := b.e.RunText(context.Background(), b.task(t, b.ca, protocol.ToolJournal, `{}`, []string{"/"})); err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Errorf("journal on macOS: %v", err)
	}
	if ov, ports := b.e.Inventory(context.Background()); !strings.Contains(ov, "ProductVersion") || !strings.Contains(ports, "proto") {
		t.Errorf("inventory:\n%.300s\n%.300s", ov, ports)
	}
}
