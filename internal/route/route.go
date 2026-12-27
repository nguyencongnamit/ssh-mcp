// Package route picks, per host, how a tool call reaches it: the
// check-in agent (the host connects out), SSH (direct, jump host or SSM
// port forwarding) or fixed SSM documents (Windows). The tools, their
// arguments and the server's guards are the same on every route; only the
// transport differs.
package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agenthub"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Routes.
const (
	Agent  = "agent"
	SSH    = "ssh"
	SSMDoc = "ssm_doc"
	None   = "none"
)

// DefaultOrder is used when no rule matches: the agent when it is
// checking in, then SSH, then SSM documents.
var DefaultOrder = []string{Agent, SSH, SSMDoc}

// Rule sets the route order for the hosts it matches. Exactly one of
// Host, Tag and Group is set. Group is shorthand for the tag group=<name>:
// hosts are grouped by tags.
type Rule struct {
	Host   string   `yaml:"host,omitempty"`
	Tag    string   `yaml:"tag,omitempty"` // key=value
	Group  string   `yaml:"group,omitempty"`
	Routes []string `yaml:"routes"`
}

// Config is the routing section of the server configuration.
type Config struct {
	Default []string `yaml:"default,omitempty"`
	Rules   []Rule   `yaml:"rules,omitempty"`
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	check := func(label string, rs []string) error {
		if len(rs) == 0 {
			return fmt.Errorf("routing %s: routes is empty", label)
		}
		seen := map[string]bool{}
		for _, r := range rs {
			switch r {
			case Agent, SSH, SSMDoc:
			default:
				return fmt.Errorf("routing %s: unknown route %q (agent, ssh, ssm_doc)", label, r)
			}
			if seen[r] {
				return fmt.Errorf("routing %s: route %q listed twice", label, r)
			}
			seen[r] = true
		}
		return nil
	}
	if c.Default != nil {
		if err := check("default", c.Default); err != nil {
			return err
		}
	}
	for i, r := range c.Rules {
		n := 0
		for _, s := range []string{r.Host, r.Tag, r.Group} {
			if s != "" {
				n++
			}
		}
		label := fmt.Sprintf("rule %d", i+1)
		if n != 1 {
			return fmt.Errorf("routing %s: set exactly one of host, tag, group", label)
		}
		if r.Tag != "" && !strings.Contains(r.Tag, "=") {
			return fmt.Errorf("routing %s: tag must be key=value", label)
		}
		if err := check(label, r.Routes); err != nil {
			return err
		}
	}
	return nil
}

// Order returns the route order for h: the first matching rule, host
// rules first, then tag and group rules in file order.
func (c *Config) Order(h inventory.Host) []string {
	for _, r := range c.Rules {
		if r.Host != "" && r.Host == h.ID {
			return r.Routes
		}
	}
	for _, r := range c.Rules {
		k, v, _ := strings.Cut(r.Tag, "=")
		switch {
		case r.Tag != "" && h.Tags[k] == v && v != "":
			return r.Routes
		case r.Group != "" && h.Tags["group"] == r.Group:
			return r.Routes
		}
	}
	if len(c.Default) > 0 {
		return c.Default
	}
	return DefaultOrder
}

// SSHExecer is the SSH route (live.Client).
type SSHExecer interface {
	Exec(ctx context.Context, host inventory.Host, keyID string, req protocol.Request) (*live.Result, error)
	ExecStream(ctx context.Context, host inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, w io.Writer) error
}

// Router implements the server's LiveExecer and StreamExecer over the
// routes a host has.
type Router struct {
	Config Config
	SSH    SSHExecer
	// Hub is the check-in agent hub; nil when agents are off.
	Hub *agenthub.Hub
	// Windows reports whether the SSM document route is on.
	Windows bool
}

// Choice is the route picked for a host, and what else it has.
type Choice struct {
	Route     string
	Available []string
	Agent     agenthub.Status
	Trust     string
	// Reason explains Route == None.
	Reason string
}

// TransportAgent marks an inventory host that is reached only through its
// check-in agent (no SSH at all).
const TransportAgent = "agent"

// Choose picks the route for h, as list_hosts reports it. On a Windows
// host the agent runs only part of the catalog: ChooseTool picks per call.
func (r *Router) Choose(ctx context.Context, h inventory.Host) Choice {
	return r.ChooseTool(ctx, h, "")
}

// ChooseTool picks the route for one call of tool on h ("" = any tool).
// A Windows agent is usable only for protocol.WindowsAgentTools; the
// other Windows tools fall through to the SSM documents.
func (r *Router) ChooseTool(ctx context.Context, h inventory.Host, tool string) Choice {
	var c Choice
	usable := map[string]bool{}
	if r.Hub != nil {
		c.Agent = r.Hub.Status(ctx, h.ID)
		if c.Agent.Enrolled && !c.Agent.Revoked {
			c.Available = append(c.Available, Agent)
			winOK := tool == "" || slices.Contains(protocol.WindowsAgentTools, tool)
			macOK := tool == "" || slices.Contains(protocol.MacAgentTools, tool)
			usable[Agent] = c.Agent.Online && (!h.IsWindows() || winOK) && (!h.IsMacOS() || macOK)
		}
	}
	if r.HasSSH(h) {
		c.Available = append(c.Available, SSH)
		usable[SSH] = r.SSH != nil
	}
	if h.IsWindows() && r.Windows && h.Transport != TransportAgent {
		c.Available = append(c.Available, SSMDoc)
		usable[SSMDoc] = true
	}
	order := r.Config.Order(h)
	for _, rt := range order {
		if usable[rt] {
			c.Route = rt
			break
		}
	}
	if c.Route == "" {
		c.Route = None
		switch {
		case h.IsWindows() && c.Agent.Online && tool != "" && !slices.Contains(protocol.WindowsAgentTools, tool):
			c.Reason = fmt.Sprintf("%s is not on the Windows agent (it runs %s); the SSM document route is not available for this host",
				tool, strings.Join(protocol.WindowsAgentTools, ", "))
		case h.IsMacOS() && c.Agent.Online && tool != "" && !slices.Contains(protocol.MacAgentTools, tool):
			c.Reason = fmt.Sprintf("%s is not on the macOS agent (it runs %s)", tool, strings.Join(protocol.MacAgentTools, ", "))
		case slices.Contains(order, Agent) && c.Agent.Enrolled && !c.Agent.Revoked:
			c.Reason = offline(c.Agent)
		case len(c.Available) == 0:
			c.Reason = "no route to this host: no SSH transport and no enrolled agent"
		default:
			c.Reason = fmt.Sprintf("no allowed route is usable (routes for this host: %s; available: %s)",
				strings.Join(order, ","), strings.Join(c.Available, ","))
		}
	}
	c.Trust = trust(c)
	return c
}

func offline(s agenthub.Status) string {
	switch {
	case s.Stopped:
		return "host offline: its agent was stopped from the server (kill switch)"
	case s.LastSeen.IsZero():
		return "host offline: its agent enrolled but never checked in"
	}
	return "host offline since " + s.LastSeen.UTC().Format(time.RFC3339) + " (agent not checking in)"
}

// trust names what runs the tools on the host for the chosen route.
func trust(c Choice) string {
	switch c.Route {
	case Agent:
		if c.Agent.RootHelper {
			return "agent+root-report"
		}
		return "agent"
	case SSH:
		return "agent-ro"
	case SSMDoc:
		return "SSM-doc-root"
	}
	return "-"
}

// ErrNoRoute wraps every "cannot reach this host" refusal.
var ErrNoRoute = errors.New("no route")

// Exec implements the server's LiveExecer.
func (r *Router) Exec(ctx context.Context, h inventory.Host, keyID string, req protocol.Request) (*live.Result, error) {
	c := r.Choose(ctx, h)
	switch c.Route {
	case Agent:
		return r.Hub.Exec(ctx, h, keyID, req)
	case SSH:
		return r.SSH.Exec(ctx, h, keyID, req)
	}
	return nil, fmt.Errorf("%w: %s", ErrNoRoute, c.Reason)
}

// WindowsAgentRoute reports whether a call of tool on the Windows host h
// goes to its check-in agent. err is set when the host has an agent (or
// is reached only by one) and the call cannot run anywhere; useAgent and
// err both unset means the call belongs on the SSM documents.
func (r *Router) WindowsAgentRoute(ctx context.Context, h inventory.Host, tool string) (useAgent bool, err error) {
	c := r.ChooseTool(ctx, h, tool)
	switch c.Route {
	case Agent:
		return true, nil
	case None:
		if slices.Contains(c.Available, Agent) || h.Transport == TransportAgent {
			return false, fmt.Errorf("%w: %s", ErrNoRoute, c.Reason)
		}
	}
	return false, nil
}

// ExecWindowsAgent runs one Windows tool through the host's agent.
// winPaths is the server's Windows path policy (JSON), carried on the
// per-call certificate for the agent to enforce.
func (r *Router) ExecWindowsAgent(ctx context.Context, h inventory.Host, keyID string, req protocol.Request, winPaths string) (*live.Result, error) {
	if r.Hub == nil {
		return nil, fmt.Errorf("%w: agents are not on for this server", ErrNoRoute)
	}
	return r.Hub.ExecExt(ctx, h, keyID, req, map[string]string{ca.WinPathsExtension: winPaths})
}

// ExecStream implements the server's StreamExecer, for the SSH route.
// On the agent route evidence goes straight to the sink: see Evidence.
func (r *Router) ExecStream(ctx context.Context, h inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, w io.Writer) error {
	c := r.Choose(ctx, h)
	if c.Route != SSH {
		return fmt.Errorf("%w: %s", ErrNoRoute, orReason(c, "evidence streams through the server only on the SSH route"))
	}
	return r.SSH.ExecStream(ctx, h, keyID, req, ext, timeout, w)
}

func orReason(c Choice, s string) string {
	if c.Reason != "" {
		return c.Reason
	}
	return s
}

// UsesAgent reports whether calls to h go to its check-in agent.
func (r *Router) UsesAgent(ctx context.Context, h inventory.Host) bool {
	return r.Choose(ctx, h).Route == Agent
}

// HasSSH reports whether h can be reached over SSH (sandbox mirrors need
// SFTP).
func (r *Router) HasSSH(h inventory.Host) bool {
	return !h.IsWindows() && !h.IsMacOS() && h.Transport != TransportAgent
}

// Evidence runs an evidence tool over the agent route: the host uploads
// to the bucket through presigned URLs.
func (r *Router) Evidence(ctx context.Context, h inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, name string, max int64) (*evidence.Result, error) {
	if r.Hub == nil || r.Hub.S3 == nil {
		return nil, errors.New("evidence over the agent route needs an S3 evidence sink (evidence.s3)")
	}
	return r.Hub.Evidence(ctx, h, keyID, req, ext, timeout, name, max)
}
