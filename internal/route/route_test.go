package route

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agenthub"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

type fakeSSH struct{ calls int }

func (f *fakeSSH) Exec(context.Context, inventory.Host, string, protocol.Request) (*live.Result, error) {
	f.calls++
	return &live.Result{Output: "ssh"}, nil
}

func (f *fakeSSH) ExecStream(context.Context, inventory.Host, string, protocol.Request, map[string]string, time.Duration, io.Writer) error {
	return nil
}

func enrol(t *testing.T, st *store.Store, host string, seen bool) {
	t.Helper()
	ctx := context.Background()
	tok, err := st.CreateJoinToken(ctx, host, "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll(ctx, tok, host, store.Agent{ID: "agt_" + host, Host: host, Serial: "01", NotAfter: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if seen {
		if err := st.Seen(ctx, "agt_"+host); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChoose(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	enrol(t, st, "both-online", true)
	enrol(t, st, "agent-only-online", true)
	enrol(t, st, "agent-only-never", false)
	enrol(t, st, "pinned-ssh", true)
	enrol(t, st, "win-1", true)
	hub := &agenthub.Hub{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ssh := &fakeSSH{}
	r := &Router{SSH: ssh, Hub: hub, Windows: true, Config: Config{Rules: []Rule{
		{Tag: "env=prod", Routes: []string{SSH}},
		{Host: "pinned-ssh", Routes: []string{SSH}},
	}}}
	ctx := context.Background()
	cases := []struct {
		h                   inventory.Host
		route, trust, avail string
		reason              string
	}{
		{inventory.Host{ID: "both-online", Transport: "ssm"}, Agent, "agent", "agent,ssh", ""},
		{inventory.Host{ID: "ssh-only", Transport: "direct"}, SSH, "agent-ro", "ssh", ""},
		{inventory.Host{ID: "agent-only-online", Transport: TransportAgent}, Agent, "agent", "agent", ""},
		{inventory.Host{ID: "agent-only-never", Transport: TransportAgent}, None, "-", "agent", "never checked in"},
		{inventory.Host{ID: "nothing", Transport: TransportAgent}, None, "-", "", "no route"},
		{inventory.Host{ID: "pinned-ssh", Transport: "ssm"}, SSH, "agent-ro", "agent,ssh", ""},
		{inventory.Host{ID: "both-online", Transport: "ssm", Tags: map[string]string{"env": "prod"}}, SSH, "agent-ro", "agent,ssh", ""},
		{inventory.Host{ID: "win-1", Transport: "ssm", OS: inventory.OSWindows}, Agent, "agent", "agent,ssm_doc", ""},
		{inventory.Host{ID: "win-2", Transport: "ssm", OS: inventory.OSWindows}, SSMDoc, "SSM-doc-root", "ssm_doc", ""},
	}
	for _, c := range cases {
		ch := r.Choose(ctx, c.h)
		if ch.Route != c.route || ch.Trust != c.trust || strings.Join(ch.Available, ",") != c.avail || !strings.Contains(ch.Reason, c.reason) {
			t.Errorf("%s: got route=%s trust=%s avail=%v reason=%q", c.h.ID, ch.Route, ch.Trust, ch.Available, ch.Reason)
		}
	}
	// A pinned SSH route uses SSH even though the agent is online.
	if res, err := r.Exec(ctx, inventory.Host{ID: "pinned-ssh", Transport: "ssm"}, "k", protocol.Request{Tool: "ps"}); err != nil || res.Output != "ssh" {
		t.Fatalf("%v %v", res, err)
	}
	// No route: a clear error, no SSH attempt.
	before := ssh.calls
	if _, err := r.Exec(ctx, inventory.Host{ID: "agent-only-never", Transport: TransportAgent}, "k", protocol.Request{Tool: "ps"}); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("agent-only host offline: %v", err)
	}
	if ssh.calls != before {
		t.Fatal("fell back to SSH for an agent-only host")
	}
	// Revoked agents are not a route at all.
	if err := st.RevokeAgent(ctx, "agent-only-online", "test"); err != nil {
		t.Fatal(err)
	}
	if ch := r.Choose(ctx, inventory.Host{ID: "agent-only-online", Transport: TransportAgent}); ch.Route != None || len(ch.Available) != 0 {
		t.Fatalf("revoked: %+v", ch)
	}
	// Evidence never streams through the server on the agent route.
	if err := r.ExecStream(ctx, inventory.Host{ID: "both-online", Transport: "ssm"}, "k", protocol.Request{Tool: protocol.ToolIncidentSnapshot}, nil, time.Second, io.Discard); err == nil {
		t.Fatal("stream over the agent route")
	}
	if !r.UsesAgent(ctx, inventory.Host{ID: "both-online", Transport: "ssm"}) || r.HasSSH(inventory.Host{ID: "x", Transport: TransportAgent}) {
		t.Fatal("UsesAgent/HasSSH")
	}
}

func TestConfigValidate(t *testing.T) {
	good := Config{Default: []string{SSH, Agent}, Rules: []Rule{{Group: "web", Routes: []string{Agent}}, {Tag: "env=prod", Routes: []string{SSH}}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if o := good.Order(inventory.Host{ID: "a", Tags: map[string]string{"group": "web"}}); strings.Join(o, ",") != "agent" {
		t.Fatalf("group: %v", o)
	}
	if o := good.Order(inventory.Host{ID: "a"}); strings.Join(o, ",") != "ssh,agent" {
		t.Fatalf("default: %v", o)
	}
	for name, c := range map[string]Config{
		"unknown route":   {Default: []string{"telnet"}},
		"empty routes":    {Rules: []Rule{{Host: "a"}}},
		"two selectors":   {Rules: []Rule{{Host: "a", Tag: "k=v", Routes: []string{SSH}}}},
		"no selector":     {Rules: []Rule{{Routes: []string{SSH}}}},
		"tag without =":   {Rules: []Rule{{Tag: "prod", Routes: []string{SSH}}}},
		"duplicate route": {Default: []string{SSH, SSH}},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChooseToolWindows(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	enrol(t, st, "win-ssm", true)
	enrol(t, st, "win-agent", true)
	enrol(t, st, "win-agent-never", false)
	hub := &agenthub.Hub{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r := &Router{Hub: hub, Windows: true}
	ctx := context.Background()
	winSSM := inventory.Host{ID: "win-ssm", Transport: "ssm", OS: inventory.OSWindows}
	winAgent := inventory.Host{ID: "win-agent", Transport: TransportAgent, OS: inventory.OSWindows}
	never := inventory.Host{ID: "win-agent-never", Transport: TransportAgent, OS: inventory.OSWindows}
	noAgent := inventory.Host{ID: "win-plain", Transport: "ssm", OS: inventory.OSWindows}
	cases := []struct {
		h        inventory.Host
		tool     string
		useAgent bool
		errLike  string
	}{
		{winSSM, protocol.ToolReadFile, true, ""},
		{winSSM, protocol.ToolIncidentSnapshot, true, ""},
		{winSSM, protocol.ToolJournal, false, ""}, // not on the agent: SSM documents
		{winSSM, protocol.ToolScheduledTasks, true, ""},
		{winAgent, protocol.ToolPS, true, ""},
		{winAgent, protocol.ToolIncidentSnapshot, true, ""},
		{winAgent, protocol.ToolJournal, false, "not on the Windows agent"},
		{never, protocol.ToolPS, false, "never checked in"},
		{noAgent, protocol.ToolPS, false, ""},
	}
	for _, c := range cases {
		use, err := r.WindowsAgentRoute(ctx, c.h, c.tool)
		if use != c.useAgent || (c.errLike == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.errLike)) {
			t.Errorf("%s %s: useAgent=%v err=%v, want %v %q", c.h.ID, c.tool, use, err, c.useAgent, c.errLike)
		}
	}
	// A pinned rule wins: ssm_doc only.
	r.Config = Config{Rules: []Rule{{Host: "win-ssm", Routes: []string{SSMDoc}}}}
	if use, err := r.WindowsAgentRoute(ctx, winSSM, protocol.ToolPS); use || err != nil {
		t.Errorf("pinned ssm_doc: %v %v", use, err)
	}
}

// A macOS host is reached only through its agent, for the macOS tools.
func TestChooseToolMacOS(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	enrol(t, st, "mac-1", true)
	hub := &agenthub.Hub{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r := &Router{Hub: hub}
	ctx := context.Background()
	mac := inventory.Host{ID: "mac-1", Transport: TransportAgent, OS: inventory.OSMacOS}
	if c := r.ChooseTool(ctx, mac, protocol.ToolPS); c.Route != Agent {
		t.Errorf("ps: %+v", c)
	}
	if c := r.ChooseTool(ctx, mac, protocol.ToolJournal); c.Route != None || !strings.Contains(c.Reason, "not on the macOS agent") {
		t.Errorf("journal: %+v", c)
	}
	if r.HasSSH(mac) || slices.Contains(r.Choose(ctx, mac).Available, SSH) {
		t.Error("a macOS host has no SSH route")
	}
}
