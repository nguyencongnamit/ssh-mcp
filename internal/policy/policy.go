// Package policy decides which identities may call which tools on which hosts.
//
// Deny by default: a call is allowed only if at least one rule matches the
// caller, the host and the tool. Path rules for file tools are checked here
// too, before anything leaves the server (the helper re-checks on the host).
package policy

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nguyencongnamit/ssh-mcp/internal/identity"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
)

// Who selects callers. Exactly one field must be set.
type Who struct {
	// Group matches a value in the caller's groups (generic OIDC groups
	// claim, or Entra group object IDs and app roles).
	Group string `yaml:"group,omitempty"`
	// EntraGroup is the same as Group, kept for Entra configurations.
	EntraGroup string `yaml:"entra_group,omitempty"`
	// User is the immutable subject: an Entra object ID (oid) or the OIDC
	// subject claim. Names and emails are mutable and are rejected.
	User  string `yaml:"user,omitempty"`
	Token string `yaml:"token,omitempty"`
}

// GroupSelector returns the group selector, whichever spelling was used.
func (w Who) GroupSelector() string {
	if w.Group != "" {
		return w.Group
	}
	return w.EntraGroup
}

// Hosts selects targets: every listed tag must match one of its values.
type Hosts struct {
	All  bool                `yaml:"all,omitempty"`
	Tags map[string][]string `yaml:"tags,omitempty"`
}

// Rule grants tools on hosts to callers.
type Rule struct {
	Name  string   `yaml:"name,omitempty"`
	Who   Who      `yaml:"who"`
	Hosts Hosts    `yaml:"hosts"`
	Tools []string `yaml:"tools"`
	// Rate like "60/min" or "10/s". Empty = default.
	Rate string `yaml:"rate,omitempty"`

	rate rate
}

// Policy is the whole file.
type Policy struct {
	Rules []Rule            `yaml:"rules"`
	Paths pathpolicy.Policy `yaml:"paths"`
	// WindowsPaths applies to Windows hosts, in "/c/dir/file" form
	// (lower case). Defaults to pathpolicy.DefaultWindows().
	WindowsPaths pathpolicy.Policy `yaml:"windows_paths"`
	// IncidentMode turns on the evidence tools (incident_snapshot and,
	// when MemoryCapture is set, memory_capture) for some hosts until a
	// fixed time. Without an entry for a host they are refused.
	IncidentMode []IncidentMode `yaml:"incident_mode"`

	limiter *limiter
}

// MaxIncidentWindow bounds how far ahead an incident_mode entry may end:
// incident mode is for an incident, not a standing setting.
const MaxIncidentWindow = 30 * 24 * time.Hour

// IncidentMode is one incident_mode entry.
type IncidentMode struct {
	Name string `yaml:"name"`
	// Ticket is the incident or ticket ID, shown in alerts and audit.
	Ticket string `yaml:"ticket"`
	// IDs selects hosts by inventory ID; Hosts by tags (or all). Set one.
	IDs   []string `yaml:"ids,omitempty"`
	Hosts Hosts    `yaml:"hosts,omitempty"`
	// Until is required: an RFC 3339 time at most 30 days after loading.
	Until time.Time `yaml:"until"`
	// MemoryCapture also allows memory_capture, which still needs a second
	// person's approval in the console for every capture.
	MemoryCapture bool `yaml:"memory_capture,omitempty"`
}

func (m IncidentMode) matches(h inventory.Host) bool {
	for _, id := range m.IDs {
		if id == h.ID {
			return true
		}
	}
	return len(m.IDs) == 0 && m.Hosts.matches(h)
}

// Incident is the outcome of an incident mode check.
type Incident struct {
	On     bool
	Entry  string
	Ticket string
	Until  time.Time
	Reason string // why it is off
}

// IncidentFor reports whether tool may run on host at now under incident
// mode. Of several matching entries the latest-ending one wins.
func (p *Policy) IncidentFor(host inventory.Host, tool string, now time.Time) Incident {
	var best *IncidentMode
	expired := time.Time{}
	for i := range p.IncidentMode {
		m := &p.IncidentMode[i]
		if !m.matches(host) || (tool == "memory_capture" && !m.MemoryCapture) {
			continue
		}
		if !now.Before(m.Until) {
			if m.Until.After(expired) {
				expired = m.Until
			}
			continue
		}
		if best == nil || m.Until.After(best.Until) {
			best = m
		}
	}
	switch {
	case best != nil:
		return Incident{On: true, Entry: best.Name, Ticket: best.Ticket, Until: best.Until}
	case !expired.IsZero():
		return Incident{Reason: "incident mode for this host expired at " + expired.UTC().Format(time.RFC3339)}
	case tool == "memory_capture":
		return Incident{Reason: "memory_capture needs an incident_mode entry with memory_capture: true for this host"}
	}
	return Incident{Reason: tool + " needs incident mode: no incident_mode entry in the policy covers this host"}
}

// DefaultRate applies when a matching rule has no rate.
const DefaultRate = "120/min"

// Load reads and validates a policy file.
func Load(path string, knownTools []string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, knownTools)
}

// Parse validates policy YAML.
func Parse(b []byte, knownTools []string) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	known := map[string]bool{"*": true}
	for _, t := range knownTools {
		known[t] = true
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("rule %d", i)
		}
		n := 0
		for _, s := range []string{r.Who.Group, r.Who.EntraGroup, r.Who.User, r.Who.Token} {
			if s != "" {
				n++
			}
		}
		if n != 1 {
			return nil, fmt.Errorf("policy %s: who must set exactly one of group, entra_group, user, token", label)
		}
		if r.Who.User != "" {
			k, err := identity.NormalizeKey(identity.KindUser + ":" + r.Who.User)
			if err != nil {
				return nil, fmt.Errorf("policy %s: %w", label, err)
			}
			r.Who.User = strings.TrimPrefix(k, identity.KindUser+":")
		}
		if r.Who.Token != "" {
			if _, err := identity.NormalizeKey(identity.KindBot + ":" + r.Who.Token); err != nil {
				return nil, fmt.Errorf("policy %s: %w", label, err)
			}
		}
		if !r.Hosts.All && len(r.Hosts.Tags) == 0 {
			return nil, fmt.Errorf("policy %s: hosts needs tags or all: true", label)
		}
		if r.Hosts.All && len(r.Hosts.Tags) > 0 {
			return nil, fmt.Errorf("policy %s: hosts cannot set both all and tags", label)
		}
		for k, vs := range r.Hosts.Tags {
			if len(vs) == 0 {
				return nil, fmt.Errorf("policy %s: tag %q has no values", label, k)
			}
		}
		if len(r.Tools) == 0 {
			return nil, fmt.Errorf("policy %s: tools is empty", label)
		}
		for _, t := range r.Tools {
			if !known[t] {
				return nil, fmt.Errorf("policy %s: unknown tool %q", label, t)
			}
		}
		rs := r.Rate
		if rs == "" {
			rs = DefaultRate
		}
		rt, err := parseRate(rs)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", label, err)
		}
		r.rate = rt
	}
	if len(p.Paths.Allow) == 0 {
		p.Paths.Allow = pathpolicy.Default().Allow
	}
	// The built-in deny list always applies.
	p.Paths.Deny = append(p.Paths.Deny, pathpolicy.Default().Deny...)
	if len(p.WindowsPaths.Allow) == 0 {
		p.WindowsPaths.Allow = pathpolicy.DefaultWindows().Allow
	}
	for i, a := range p.WindowsPaths.Allow {
		if !strings.HasPrefix(a, "/") || strings.ToLower(a) != a || !strings.HasSuffix(a, "/") {
			return nil, fmt.Errorf("policy windows_paths.allow[%d] %q: use lower case /c/dir/ form ending in /", i, a)
		}
	}
	p.WindowsPaths.Deny = append(p.WindowsPaths.Deny, pathpolicy.DefaultWindows().Deny...)
	if err := checkIncidentMode(p.IncidentMode, time.Now()); err != nil {
		return nil, err
	}
	p.limiter = newLimiter()
	return &p, nil
}

var ticketRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:#/-]{0,63}$`)

func checkIncidentMode(ms []IncidentMode, now time.Time) error {
	for i, m := range ms {
		label := m.Name
		if label == "" {
			return fmt.Errorf("policy incident_mode[%d]: name is required", i)
		}
		if m.Ticket != "" && !ticketRe.MatchString(m.Ticket) {
			return fmt.Errorf("policy incident_mode %s: ticket %q is not accepted", label, m.Ticket)
		}
		sel := m.Hosts.All || len(m.Hosts.Tags) > 0
		if (len(m.IDs) > 0) == sel {
			return fmt.Errorf("policy incident_mode %s: set exactly one of ids or hosts", label)
		}
		if m.Hosts.All && len(m.Hosts.Tags) > 0 {
			return fmt.Errorf("policy incident_mode %s: hosts cannot set both all and tags", label)
		}
		if m.Until.IsZero() {
			return fmt.Errorf("policy incident_mode %s: until is required (RFC 3339, e.g. 2026-12-26T18:00:00Z)", label)
		}
		if m.Until.After(now.Add(MaxIncidentWindow)) {
			return fmt.Errorf("policy incident_mode %s: until is more than 30 days ahead", label)
		}
	}
	return nil
}

func (w Who) matches(id identity.Identity) bool {
	switch {
	case w.Token != "":
		return id.Kind == identity.KindBot && id.Name == w.Token
	case w.User != "":
		return id.Kind == identity.KindUser && id.Name == w.User
	case w.GroupSelector() != "":
		if id.Kind != identity.KindUser {
			return false
		}
		for _, g := range id.Groups {
			if g == w.GroupSelector() {
				return true
			}
		}
	}
	return false
}

func (h Hosts) matches(host inventory.Host) bool {
	if h.All {
		return true
	}
	for k, vs := range h.Tags {
		v, ok := host.Tags[k]
		if !ok {
			return false
		}
		hit := false
		for _, want := range vs {
			if v == want {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func toolMatch(tools []string, tool string) bool {
	for _, t := range tools {
		if t == "*" || t == tool {
			return true
		}
	}
	return false
}

// Decision is the outcome of Check.
type Decision struct {
	Allow  bool
	Rule   string
	Reason string
}

// CanSeeHost reports whether any rule lets id reach host at all.
func (p *Policy) CanSeeHost(id identity.Identity, host inventory.Host) bool {
	for _, r := range p.Rules {
		if r.Who.matches(id) && r.Hosts.matches(host) {
			return true
		}
	}
	return false
}

// HasAnyRule reports whether any rule names id. list_hosts uses it: the
// host list itself is then filtered per host with CanSeeHost.
func (p *Policy) HasAnyRule(id identity.Identity) bool {
	for _, r := range p.Rules {
		if r.Who.matches(id) {
			return true
		}
	}
	return false
}

// ToolNames lists the tools any rule grants ("*" expanded is not known here,
// so it is returned as-is).
func (p *Policy) ToolNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range p.Rules {
		for _, t := range r.Tools {
			if t != "*" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// RulesForHost names the rules that reach host, with who they grant it to.
func (p *Policy) RulesForHost(host inventory.Host) []string {
	var out []string
	for i, r := range p.Rules {
		if !r.Hosts.matches(host) {
			continue
		}
		name := r.Name
		if name == "" {
			name = fmt.Sprintf("rule-%d", i)
		}
		who := r.Who.Token
		switch {
		case r.Who.GroupSelector() != "":
			who = "group " + r.Who.GroupSelector()
		case r.Who.User != "":
			who = "user " + r.Who.User
		default:
			who = "bot " + who
		}
		out = append(out, name+" → "+who)
	}
	return out
}

// Check decides one call and consumes rate budget when allowed.
func (p *Policy) Check(id identity.Identity, host inventory.Host, tool string) Decision {
	for i, r := range p.Rules {
		if r.Who.matches(id) && r.Hosts.matches(host) && toolMatch(r.Tools, tool) {
			name := r.Name
			if name == "" {
				name = fmt.Sprintf("rule-%d", i)
			}
			if !p.limiter.allow(id.Key()+"|"+name, r.rate) {
				return Decision{Allow: false, Rule: name, Reason: "rate limit exceeded"}
			}
			return Decision{Allow: true, Rule: name}
		}
	}
	return Decision{Allow: false, Reason: "no rule grants this tool on this host"}
}

// CheckPath applies the server-side path rules.
func (p *Policy) CheckPath(path string, isDir bool) bool { return p.Paths.Allowed(path, isDir) }

// CheckWindowsPath applies the Windows path rules to a winssm policy path.
func (p *Policy) CheckWindowsPath(path string, isDir bool) bool {
	return p.WindowsPaths.Allowed(strings.ToLower(path), isDir)
}

// ---------------------------------------------------------------- rate limit

type rate struct {
	n   int
	per time.Duration
}

func parseRate(s string) (rate, error) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return rate{}, fmt.Errorf("bad rate %q (want N/s, N/min or N/h)", s)
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n <= 0 {
		return rate{}, fmt.Errorf("bad rate %q", s)
	}
	var per time.Duration
	switch parts[1] {
	case "s", "sec":
		per = time.Second
	case "m", "min":
		per = time.Minute
	case "h", "hour":
		per = time.Hour
	default:
		return rate{}, fmt.Errorf("bad rate unit in %q", s)
	}
	return rate{n: n, per: per}, nil
}

// limiter is a token bucket per key.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}, now: time.Now} }

func (l *limiter) allow(key string, r rate) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(r.n), last: now}
		l.buckets[key] = b
	}
	refill := now.Sub(b.last).Seconds() * float64(r.n) / r.per.Seconds()
	b.tokens = min(float64(r.n), b.tokens+refill)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
