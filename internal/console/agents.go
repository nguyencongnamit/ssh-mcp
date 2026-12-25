package console

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/route"
)

// Routes describes how each host is reached (route.Router).
type Routes interface {
	Choose(ctx context.Context, h inventory.Host) route.Choice
}

// AgentAdmin revokes and stops check-in agents (agenthub.Hub): unlike a
// store update, it also ends the agent's open long-poll at once.
type AgentAdmin interface {
	Revoke(ctx context.Context, host, by string) error
	Stop(ctx context.Context, host, by string, stop bool) error
}

type agentRow struct {
	Host, Name, State, Identity, Version, PolicyHash string
	Enrolled, LastSeen, NotAfter                     string
	Route, Trust, Available                          string
	RootHelper, Incident, Memory, Journal            bool
	Baselines                                        int
}

func (c *Console) agentsPage(w http.ResponseWriter, r *http.Request, token, tokenHost string) {
	ctx := r.Context()
	if c.AgentAdmin == nil {
		c.render(w, r, "agents", "Agents", map[string]any{"Off": true})
		return
	}
	as, err := c.Store.ListAgents(ctx)
	if err != nil {
		c.fail(w, err)
		return
	}
	hosts, _ := c.Inventory.Hosts(ctx)
	byID := map[string]inventory.Host{}
	for _, h := range hosts {
		byID[h.ID] = h
	}
	ts := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	rows := make([]agentRow, 0, len(as))
	for _, a := range as {
		row := agentRow{Host: a.Host, Name: byID[a.Host].Name, Identity: a.Identity, Version: a.Version, PolicyHash: a.PolicyHash,
			Enrolled: ts(a.Enrolled), LastSeen: ts(a.LastSeen), NotAfter: ts(a.NotAfter), State: "active"}
		switch {
		case !a.Revoked.IsZero():
			row.State = "revoked"
		case a.Stopped:
			row.State = "stopped"
		}
		if h, ok := byID[a.Host]; ok && c.Routes != nil {
			ch := c.Routes.Choose(ctx, h)
			row.Route, row.Trust, row.Available = ch.Route, ch.Trust, strings.Join(ch.Available, ", ")
			row.RootHelper, row.Incident, row.Memory, row.Journal = ch.Agent.RootHelper, ch.Agent.Incident, ch.Agent.Memory, ch.Agent.Journal
		} else if !ok {
			row.Route = "not in inventory"
		}
		if bs, err := c.Store.Baselines(ctx, a.Host); err == nil {
			row.Baselines = len(bs)
		}
		rows = append(rows, row)
	}
	c.render(w, r, "agents", "Agents", map[string]any{"List": rows, "Token": token, "TokenHost": tokenHost})
}

func (c *Console) agents(w http.ResponseWriter, r *http.Request) { c.agentsPage(w, r, "", "") }

// agentToken creates a join token and shows it once (no redirect: the
// token is never in a URL or the browser history).
func (c *Console) agentToken(w http.ResponseWriter, r *http.Request) {
	if !c.checkPost(w, r) {
		return
	}
	host := strings.TrimSpace(r.PostForm.Get("host"))
	hs, err := c.Inventory.Hosts(r.Context())
	if err != nil {
		c.fail(w, err)
		return
	}
	known := false
	for _, h := range hs {
		known = known || h.ID == host
	}
	if !known {
		http.Error(w, "unknown host: join tokens are for hosts in the inventory", http.StatusBadRequest)
		return
	}
	tok, err := c.Store.CreateJoinToken(r.Context(), host, c.actor(r.Context()), time.Hour)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.audit(r.Context(), "agent_join_token", host, "ttl 1h")
	w.Header().Set("Cache-Control", "no-store")
	c.agentsPage(w, r, tok, host)
}

func (c *Console) agentRevoke(r *http.Request) (string, error) {
	host := r.PostForm.Get("host")
	if c.AgentAdmin == nil || host == "" {
		return "", errors.New("agents are off")
	}
	return "/agents", c.AgentAdmin.Revoke(r.Context(), host, c.actor(r.Context()))
}

func (c *Console) agentStop(stop bool) func(r *http.Request) (string, error) {
	return func(r *http.Request) (string, error) {
		host := r.PostForm.Get("host")
		if c.AgentAdmin == nil || host == "" {
			return "", errors.New("agents are off")
		}
		return "/agents", c.AgentAdmin.Stop(r.Context(), host, c.actor(r.Context()), stop)
	}
}

func (c *Console) agentBaselines(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	bs, err := c.Store.Baselines(r.Context(), host)
	if err != nil {
		c.fail(w, err)
		return
	}
	type row struct {
		At, Hash, Content string
		Changed           []string
	}
	// Newest first, each with what changed since the one before it.
	rows := make([]row, 0, len(bs))
	for i := len(bs) - 1; i >= 0; i-- {
		b := bs[i]
		rw := row{At: b.At.UTC().Format(time.RFC3339), Hash: b.Hash, Content: b.Content}
		if i > 0 {
			rw.Changed = lineDiff(bs[i-1].Content, b.Content)
		}
		rows = append(rows, rw)
	}
	c.render(w, r, "baselines", "Baselines", map[string]any{"Host": host, "List": rows})
}

// lineDiff lists lines added (+) and removed (-) from old to new.
func lineDiff(old, cur string) []string {
	have := map[string]int{}
	for _, l := range strings.Split(old, "\n") {
		have[l]++
	}
	var out []string
	now := map[string]int{}
	for _, l := range strings.Split(cur, "\n") {
		now[l]++
		if have[l] > 0 {
			have[l]--
			continue
		}
		if strings.TrimSpace(l) != "" {
			out = append(out, "+ "+l)
		}
	}
	for _, l := range strings.Split(old, "\n") {
		if now[l] > 0 {
			now[l]--
			continue
		}
		if strings.TrimSpace(l) != "" {
			out = append(out, "- "+l)
		}
	}
	if len(out) > 200 {
		out = append(out[:200], "… more changes")
	}
	return out
}
