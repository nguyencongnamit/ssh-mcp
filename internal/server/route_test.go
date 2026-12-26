package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/route"
)

// routedLive stands in for route.Router: every host has the agent route,
// web-staging is agent-only.
type routedLive struct {
	fakeLive
	evidence []protocol.Request
	ext      map[string]string
}

func (r *routedLive) Choose(_ context.Context, h inventory.Host) route.Choice {
	c := route.Choice{Route: route.Agent, Available: []string{route.Agent}, Trust: "agent+root-report"}
	c.Agent.Enrolled, c.Agent.Online, c.Agent.LastSeen = true, true, time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	if h.IsWindows() {
		c = route.Choice{Route: route.SSMDoc, Available: []string{route.SSMDoc}, Trust: "SSM-doc-root"}
	}
	return c
}

func (r *routedLive) HasSSH(h inventory.Host) bool { return h.Name != "web-staging" }

func (r *routedLive) UsesAgent(context.Context, inventory.Host) bool { return true }

func (r *routedLive) Evidence(_ context.Context, h inventory.Host, _ string, req protocol.Request, ext map[string]string, _ time.Duration, name string, _ int64) (*evidence.Result, error) {
	r.evidence = append(r.evidence, req)
	r.ext = ext
	return &evidence.Result{URI: "s3://evidence-bucket/ssh-mcp/" + name, SHA256: strings.Repeat("ab", 32), Bytes: 1234, Complete: true,
		Summary: "# look first:\n#  - pid 4242 runs a deleted binary\n"}, nil
}

func (r *routedLive) Exec(ctx context.Context, h inventory.Host, keyID string, req protocol.Request) (*live.Result, error) {
	return r.fakeLive.Exec(ctx, h, keyID, req)
}

func TestListHostsShowsRoutes(t *testing.T) {
	rl := &routedLive{}
	h := newHarnessWith(t, testPolicy, func(s *Server) { s.Live = rl })
	cs, _ := h.session(t, h.tok["ops-bot"])
	out, isErr := call(t, cs, ToolListHosts, nil)
	if isErr {
		t.Fatal(out)
	}
	for _, want := range []string{
		"route=agent\troutes=agent\tlast_check_in=2026-12-25T08:00:00Z\ttrust=agent+root-report",
		"route=ssm_doc\troutes=ssm_doc\tlast_check_in=-\ttrust=SSM-doc-root",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("list_hosts lacks %q:\n%s", want, out)
		}
	}
}

func TestSandboxRefusedOnAgentOnlyHost(t *testing.T) {
	rl := &routedLive{}
	h := newHarnessWith(t, testPolicy, func(s *Server) { s.Live = rl })
	cs, _ := h.session(t, h.tok["ops-bot"])
	out, isErr := call(t, cs, ToolSandboxExec, map[string]any{"host": "web-staging", "command": "ls /var/log"})
	if !isErr || !strings.Contains(out, "SSH route") || h.sb.script != "" {
		t.Fatalf("sandbox on agent-only host: %v %s", isErr, out)
	}
}

func TestIncidentSnapshotOverAgentRoute(t *testing.T) {
	rl := &routedLive{}
	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	h := newHarnessWith(t, incidentPolicy(until.Format(time.RFC3339)), func(s *Server) {
		s.Live = rl
		s.Evidence = &evidence.Dir{Path: t.TempDir()} // the SSH route's sink: unused here
	})
	cs, _ := h.session(t, h.tok["ops-bot"])
	out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 outbound beacon"})
	if isErr || !strings.Contains(out, "deleted binary") || !strings.Contains(out, "s3://evidence-bucket/") || !strings.Contains(out, "untrusted-output") {
		t.Fatalf("snapshot over the agent route:\n%s", out)
	}
	if len(rl.evidence) != 1 || rl.evidence[0].Tool != protocol.ToolIncidentSnapshot {
		t.Fatalf("evidence calls %+v", rl.evidence)
	}
	// Same grant as the SSH route: bound to the tool, reason and incident end.
	var g protocol.Grant
	if err := json.Unmarshal([]byte(rl.ext[protocol.IncidentExtension]), &g); err != nil || g.Tool != protocol.ToolIncidentSnapshot || g.Until != until.Unix() {
		t.Fatalf("grant %+v %v", g, err)
	}
	recs, _ := h.st.Tail(context.Background(), 10)
	found := false
	for _, r := range recs {
		found = found || (r.Decision == "evidence" && strings.Contains(r.Reason+r.Args, "s3://evidence-bucket/"))
	}
	if !found {
		t.Fatal("no evidence audit record")
	}
}

func TestRecentActivityOnlyOverTheAgent(t *testing.T) {
	// No route information (SSH only): refused.
	h := newHarness(t)
	cs, _ := h.session(t, h.tok["ops-bot"])
	if out, isErr := call(t, cs, ToolRecentActivity, map[string]any{"host": "web-staging"}); !isErr || !strings.Contains(out, "agent") || h.live.n() != 0 {
		t.Fatalf("ssh-only server: %v %s", isErr, out)
	}
	rl := &routedLive{}
	h = newHarnessWith(t, testPolicy, func(s *Server) { s.Live = rl })
	cs, _ = h.session(t, h.tok["ops-bot"])
	if out, isErr := call(t, cs, ToolRecentActivity, map[string]any{"host": "web-staging", "kind": "files"}); !isErr || rl.n() != 0 {
		t.Fatalf("bad kind: %v %s", isErr, out)
	}
	if out, isErr := call(t, cs, ToolRecentActivity, map[string]any{"host": "web-staging", "hours": 6, "kind": "exec"}); isErr || rl.n() != 1 {
		t.Fatalf("agent route: %v %s", isErr, out)
	}
	rl.mu.Lock()
	got := rl.calls[0]
	rl.mu.Unlock()
	if got.Tool != ToolRecentActivity || !strings.Contains(string(got.Args), `"hours":6`) {
		t.Fatalf("call %q", got)
	}
}
