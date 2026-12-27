package console

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/route"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

type fakeAdmin struct{ revoked, stopped []string }

func (f *fakeAdmin) Revoke(_ context.Context, host, _ string) error {
	f.revoked = append(f.revoked, host)
	return nil
}

func (f *fakeAdmin) Stop(_ context.Context, host, _ string, stop bool) error {
	if stop {
		f.stopped = append(f.stopped, host)
	}
	return nil
}

type fakeRoutes struct{}

func (fakeRoutes) Choose(context.Context, inventory.Host) route.Choice {
	c := route.Choice{Route: route.Agent, Available: []string{route.Agent, route.SSH}, Trust: "agent"}
	c.Agent.Enrolled, c.Agent.Online, c.Agent.Incident = true, true, true
	return c
}

func TestAgentsPage(t *testing.T) {
	admin := &fakeAdmin{}
	ts, st := setupWith(t, func(c *Console) { c.AgentAdmin, c.Routes = admin, fakeRoutes{} })
	ctx := context.Background()
	tok, _ := st.CreateJoinToken(ctx, "web-1", "test", time.Hour)
	_ = st.Enroll(ctx, tok, "web-1", store.Agent{ID: "agt_1", Host: "web-1", Serial: "01", NotAfter: time.Now().Add(time.Hour), Identity: "none"})

	code, body := get(t, ts, "/agents", true)
	if code != 200 || !strings.Contains(body, "web-1") || !strings.Contains(body, "incident on") || !strings.Contains(body, "agent, ssh") {
		t.Fatalf("agents page %d:\n%s", code, body)
	}
	if code, body := get(t, ts, "/hosts", true); code != 200 || !strings.Contains(body, "Route") {
		t.Fatalf("hosts page lacks the route: %d", code)
	}
	csrfTok := csrf(t, ts)

	// A join token is shown once, never cached, and only for inventory hosts.
	req, _ := http.NewRequest("POST", ts.URL+"/agents/token", strings.NewReader(url.Values{"csrf": {csrfTok}, "host": {"web-1"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", pw)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || !regexp.MustCompile(`smja_[A-Za-z0-9_-]{20,}`).Match(b) {
		t.Fatalf("token page %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if code := post(t, ts, "/agents/token", url.Values{"csrf": {csrfTok}, "host": {"not-a-host"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("token for unknown host: %d", code)
	}
	if code := post(t, ts, "/agents/token", url.Values{"host": {"web-1"}}, nil); code != http.StatusForbidden {
		t.Fatalf("token without csrf: %d", code)
	}
	// Revoke and stop go through the hub (which ends the agent's poll).
	if code := post(t, ts, "/agents/revoke", url.Values{"csrf": {csrfTok}, "host": {"web-1"}}, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != http.StatusForbidden {
		t.Fatalf("cross-site revoke: %d", code)
	}
	if code := post(t, ts, "/agents/stop", url.Values{"csrf": {csrfTok}, "host": {"web-1"}}, nil); code != http.StatusSeeOther || len(admin.stopped) != 1 {
		t.Fatalf("stop: %d %v", code, admin.stopped)
	}
	if code := post(t, ts, "/agents/revoke", url.Values{"csrf": {csrfTok}, "host": {"web-1"}}, nil); code != http.StatusSeeOther || len(admin.revoked) != 1 {
		t.Fatalf("revoke: %d %v", code, admin.revoked)
	}
	// Baselines with the change between two heartbeats.
	_ = st.RecordHeartbeat(ctx, "agt_1", "1", "p1", "{}", "tcp LISTEN 0.0.0.0:22")
	_ = st.RecordHeartbeat(ctx, "agt_1", "1", "p1", "{}", "tcp LISTEN 0.0.0.0:22\ntcp LISTEN 0.0.0.0:4444")
	if code, body := get(t, ts, "/agents/web-1/baselines", true); code != 200 || !strings.Contains(body, "&#43; tcp LISTEN 0.0.0.0:4444") {
		t.Fatalf("baselines %d:\n%s", code, body)
	}
}

func TestAgentsPageOff(t *testing.T) {
	ts, _ := setup(t)
	if code, body := get(t, ts, "/agents", true); code != 200 || !strings.Contains(body, "Agents are off") {
		t.Fatalf("%d", code)
	}
}
