//go:build darwin

package helper

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

// The real macOS commands on this machine (read-only).
func TestDarwinLive(t *testing.T) {
	h := New(pathpolicy.DefaultDarwin())
	if !h.Darwin {
		t.Fatal("Darwin not set on macOS")
	}
	run := func(line string) string {
		t.Helper()
		var b strings.Builder
		if err := h.Run(t.Context(), line, &b); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		return b.String()
	}
	for line, want := range map[string]string{
		`{"tool":"host_overview"}`:                                            "ProductName",
		`{"tool":"ps","args":{"limit":5}}`:                                    "ELAPSED ARGS",
		`{"tool":"listening_ports"}`:                                          "proto\tlocal",
		`{"tool":"read_file","args":{"path":"/etc/hosts"}}`:                   "localhost",
		`{"tool":"list_dir","args":{"path":"/System/Library/LaunchDaemons"}}`: ".plist",
	} {
		out := run(line)
		if !strings.Contains(out, want) {
			t.Errorf("%s: no %q in\n%.600s", line, want, out)
		}
	}
	if out := run(`{"tool":"ps","args":{"limit":3}}`); strings.Count(out, "\n") > 4 {
		t.Errorf("limit ignored:\n%s", out)
	}
	var b strings.Builder
	if err := h.Run(t.Context(), `{"tool":"read_file","args":{"path":"/etc/master.passwd"}}`, &b); err == nil {
		t.Error("master.passwd read")
	}
}
