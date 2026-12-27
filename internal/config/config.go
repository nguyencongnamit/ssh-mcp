// Package config loads the ssh-mcp server configuration.
package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nguyencongnamit/ssh-mcp/internal/alerts"
	"github.com/nguyencongnamit/ssh-mcp/internal/authn"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/route"
	"github.com/nguyencongnamit/ssh-mcp/internal/sandbox"
	"github.com/nguyencongnamit/ssh-mcp/internal/transport"
)

// Config is the server configuration file.
type Config struct {
	Listen    string `yaml:"listen"`
	PublicURL string `yaml:"public_url"`
	TLS       struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`
	DataDir       string            `yaml:"data_dir"`
	AuditKey      string            `yaml:"audit_key"`
	CAKey         string            `yaml:"ca_key"`
	CAKMS         *ca.KMSConfig     `yaml:"ca_kms"`
	SourceAddress string            `yaml:"source_address"`
	HelperPath    string            `yaml:"helper_path"`
	KnownHosts    string            `yaml:"known_hosts"`
	Policy        string            `yaml:"policy"`
	OIDC          *authn.OIDCConfig `yaml:"oidc"`
	Alerts        alerts.Config     `yaml:"alerts"`
	Inventory     struct {
		Static string `yaml:"static"`
		EC2    []struct {
			Region  string `yaml:"region"`
			Profile string `yaml:"profile"`
		} `yaml:"ec2"`
	} `yaml:"inventory"`
	Transport struct {
		SSM    bool                  `yaml:"ssm"`
		Direct bool                  `yaml:"direct"`
		Jump   *transport.JumpConfig `yaml:"jump"`
	} `yaml:"transport"`
	// Windows reaches Windows EC2 hosts through fixed SSM Command documents
	// (nothing installed on the host). See docs/windows.md.
	Windows struct {
		Enabled bool `yaml:"enabled"`
		// DocumentPrefix names the documents, default "ssh-mcp-win-".
		DocumentPrefix string `yaml:"document_prefix"`
		// WaitSeconds bounds one call (send, run, poll), default 150.
		WaitSeconds int `yaml:"wait_seconds"`
	} `yaml:"windows"`
	Console struct {
		// Listen enables the admin web console, e.g. 127.0.0.1:8444. Keep it
		// off the network the agents use; reach it over SSM port forwarding
		// or a VPN.
		Listen       string `yaml:"listen"`
		User         string `yaml:"user"`
		PasswordHash string `yaml:"password_hash"` // ssh-mcp console passwd
		// Access replaces Basic auth with a verified Cloudflare Access
		// assertion on every request (the console checks it itself).
		Access *struct {
			TeamDomain    string   `yaml:"team_domain"`
			AUD           string   `yaml:"aud"`
			AllowedEmails []string `yaml:"allowed_emails"`
		} `yaml:"access"`
		// Timezone for dates in the UI, e.g. Asia/Ho_Chi_Minh (default: server local).
		Timezone string `yaml:"timezone"`
	} `yaml:"console"`
	// Evidence is where incident_snapshot and memory_capture store what
	// they collect (dir or s3). Without it both tools are refused.
	Evidence evidence.Config `yaml:"evidence"`
	// Agents turns on the check-in agent route: hosts that run
	// ssh-mcp-agent connect out to this listener. See docs/agent.md.
	Agents *Agents `yaml:"agents"`
	// Routing orders the routes per host, tag or group (default: agent
	// when it is checking in, then SSH, then SSM documents).
	Routing route.Config `yaml:"routing"`
	Sandbox struct {
		Enabled  bool     `yaml:"enabled"`
		Prefixes []string `yaml:"prefixes"`
		// TagPrefixes mirrors extra directories only on hosts with a tag,
		// e.g. {tag: role, value: forensics, prefixes: [/forensics/]}.
		TagPrefixes []sandbox.TagPrefix `yaml:"tag_prefixes"`
		// EvidencePaths turns on extra mirror paths for incident work, each
		// off unless named: opt, srv, var_www, var_spool_cron, home_ssh
		// (the .ssh listings and authorized_keys only). Naming one also
		// adds it to the path policy's allow list.
		EvidencePaths []string `yaml:"evidence_paths"`
		MaxConcurrent int      `yaml:"max_concurrent"`
		// Cgroups: "auto" (use if delegated, warn otherwise), "required", "off".
		Cgroups string `yaml:"cgroups"`
	} `yaml:"sandbox"`
}

// Agents is the check-in agent listener.
type Agents struct {
	// Listen is the agents' HTTPS listener (mutual TLS), e.g. 0.0.0.0:8445.
	// It is separate from the MCP listener and the console.
	Listen string `yaml:"listen"`
	// ServerNames go in the listener's certificate (DNS names or IPs the
	// agents use in their server URL).
	ServerNames []string `yaml:"server_names"`
	// CAKey and CACert are the agent CA (ssh-mcp agent ca-init).
	CAKey  string `yaml:"ca_key"`
	CACert string `yaml:"ca_cert"`
	// TaskKey signs tasks (PKCS#8 PEM, Ed25519 or P-256), or TaskKMS: a
	// KMS ECC_NIST_P256 SIGN_VERIFY key. Separate from the TLS keys.
	TaskKey string        `yaml:"task_key"`
	TaskKMS *ca.KMSConfig `yaml:"task_kms"`
	// RequireIdentity refuses enrolment without a verified cloud identity.
	RequireIdentity bool `yaml:"require_identity"`
	// EC2IdentityCerts is a PEM file of AWS's instance identity signing
	// certificates for the regions in use; EC2Accounts limits accounts.
	EC2IdentityCerts string   `yaml:"ec2_identity_certs"`
	EC2Accounts      []string `yaml:"ec2_accounts"`
	// GCPAudience turns on Compute Engine identity tokens: the exact URL
	// agents use for this listener (their "server"). GCPProjects limits
	// projects; GCPJWKSFile replaces Google's key endpoint for a server
	// without that egress.
	GCPAudience string   `yaml:"gcp_audience"`
	GCPProjects []string `yaml:"gcp_projects"`
	GCPJWKSFile string   `yaml:"gcp_jwks_file"`
	// HeartbeatMinutes asks agents to check in this often (default 5).
	HeartbeatMinutes int `yaml:"heartbeat_minutes"`
	// EvidenceS3 is the bucket agents upload evidence to (presigned
	// parts), default evidence.s3. Use the same bucket in production; the
	// test bed keeps a directory sink for the SSH route.
	EvidenceS3 *evidence.S3 `yaml:"evidence_s3"`
	// Updates are signed agent releases to offer (ssh-mcp agent-release
	// sign prints one entry). Agents install only releases signed
	// by the release key pinned on the host, and never older ones.
	Updates []AgentUpdate `yaml:"updates"`
	// SilentAfterMinutes raises an alert when an enrolled agent has not
	// been seen for this long (default 15; 0 keeps the default, -1 off).
	SilentAfterMinutes int `yaml:"silent_after_minutes"`
}

// AgentUpdate is one signed agent release.
type AgentUpdate struct {
	Platform string `yaml:"platform"` // linux/amd64
	Version  string `yaml:"version"`
	URL      string `yaml:"url"`
	SHA256   string `yaml:"sha256"`
	Sig      string `yaml:"sig"`
}

// Load reads and validates a config file. Relative paths are resolved
// against the config file's directory.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	base := filepath.Dir(path)
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	for _, p := range []*string{&c.Alerts.SlackWebhookFile, &c.Alerts.TeamsWebhookFile, &c.Evidence.Dir, &c.DataDir, &c.AuditKey, &c.CAKey, &c.KnownHosts, &c.Policy, &c.Inventory.Static, &c.TLS.CertFile, &c.TLS.KeyFile} {
		abs(p)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8443"
	}
	if c.DataDir == "" {
		return nil, errors.New("data_dir is required")
	}
	if (c.CAKey == "") == (c.CAKMS == nil) {
		return nil, errors.New("set exactly one of ca_key and ca_kms")
	}
	if c.KnownHosts == "" || c.Policy == "" {
		return nil, errors.New("known_hosts and policy are required")
	}
	if c.Inventory.Static == "" && len(c.Inventory.EC2) == 0 {
		return nil, errors.New("inventory needs static and/or ec2")
	}
	if c.Transport.Jump != nil {
		abs(&c.Transport.Jump.KeyFile)
		abs(&c.Transport.Jump.KnownHosts)
		if err := c.Transport.Jump.Validate(); err != nil {
			return nil, err
		}
	}
	if _, _, err := sandbox.ResolveEvidencePaths(c.Sandbox.EvidencePaths); err != nil {
		return nil, err
	}
	if !c.Transport.SSM && !c.Transport.Direct && c.Transport.Jump == nil {
		c.Transport.SSM = true
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return nil, errors.New("tls needs both cert_file and key_file")
	}
	if c.Console.Listen != "" && c.Console.Access == nil && (c.Console.User == "" || c.Console.PasswordHash == "") {
		return nil, errors.New("console.listen needs console.user and console.password_hash (ssh-mcp console passwd), or console.access")
	}
	switch c.Sandbox.Cgroups {
	case "":
		c.Sandbox.Cgroups = "auto"
	case "auto", "required", "off":
	default:
		return nil, errors.New("sandbox.cgroups must be auto, required or off")
	}
	if len(c.Sandbox.Prefixes) == 0 {
		c.Sandbox.Prefixes = []string{"/var/log/", "/etc/"}
	}
	if c.Evidence.S3 != nil {
		abs(&c.Evidence.S3.CAFile)
	}
	if err := c.Routing.Validate(); err != nil {
		return nil, err
	}
	if a := c.Agents; a != nil {
		for _, p := range []*string{&a.CAKey, &a.CACert, &a.TaskKey, &a.EC2IdentityCerts, &a.GCPJWKSFile} {
			abs(p)
		}
		if a.EvidenceS3 == nil {
			a.EvidenceS3 = c.Evidence.S3
		} else {
			abs(&a.EvidenceS3.CAFile)
			if _, err := evidence.New(evidence.Config{S3: a.EvidenceS3}); err != nil {
				return nil, fmt.Errorf("agents.evidence_s3: %w", err)
			}
		}
		switch {
		case a.Listen == "":
			return nil, errors.New("agents.listen is required")
		case len(a.ServerNames) == 0:
			return nil, errors.New("agents.server_names is required (the names agents use to reach the listener)")
		case a.CAKey == "" || a.CACert == "":
			return nil, errors.New("agents needs ca_key and ca_cert (ssh-mcp agent ca-init)")
		case (a.TaskKey == "") == (a.TaskKMS == nil):
			return nil, errors.New("agents: set exactly one of task_key and task_kms")
		case a.RequireIdentity && a.EC2IdentityCerts == "" && a.GCPAudience == "":
			return nil, errors.New("agents.require_identity needs ec2_identity_certs or gcp_audience")
		case a.GCPAudience == "" && (len(a.GCPProjects) > 0 || a.GCPJWKSFile != ""):
			return nil, errors.New("agents.gcp_projects and gcp_jwks_file need gcp_audience")
		case a.HeartbeatMinutes < 0 || a.HeartbeatMinutes > 60:
			return nil, errors.New("agents.heartbeat_minutes must be 1-60")
		case a.SilentAfterMinutes < -1:
			return nil, errors.New("agents.silent_after_minutes must be -1 (off) or more")
		}
		seen := map[string]bool{}
		for i, u := range a.Updates {
			if u.Platform == "" || u.Version == "" || !strings.HasPrefix(u.URL, "https://") || len(u.SHA256) != 64 || u.Sig == "" || seen[u.Platform] {
				return nil, fmt.Errorf("agents.updates[%d]: needs platform (once each), version, https url, sha256 and sig", i)
			}
			seen[u.Platform] = true
		}
		if a.HeartbeatMinutes == 0 {
			a.HeartbeatMinutes = 5
		}
		if a.SilentAfterMinutes == 0 {
			a.SilentAfterMinutes = 15
		}
		if a.SilentAfterMinutes > 0 && a.SilentAfterMinutes < 2*a.HeartbeatMinutes {
			return nil, errors.New("agents.silent_after_minutes must be at least twice heartbeat_minutes")
		}
	}
	if c.Windows.WaitSeconds < 0 || c.Windows.WaitSeconds > 900 {
		return nil, errors.New("windows.wait_seconds must be 0-900")
	}
	for i, tp := range c.Sandbox.TagPrefixes {
		if tp.Tag == "" || tp.Value == "" || len(tp.Prefixes) == 0 {
			return nil, fmt.Errorf("sandbox.tag_prefixes[%d] needs tag, value and prefixes", i)
		}
	}
	return &c, nil
}

// EvidencePaths returns the mirror prefixes and path policy allow entries of
// sandbox.evidence_paths.
func (c *Config) EvidencePaths() (prefixes, allow []string) {
	prefixes, allow, _ = sandbox.ResolveEvidencePaths(c.Sandbox.EvidencePaths)
	return prefixes, allow
}

// AllSandboxPrefixes is every directory the sandbox may mirror on any host.
func (c *Config) AllSandboxPrefixes() []string {
	ep, _ := c.EvidencePaths()
	out := append(append([]string(nil), c.Sandbox.Prefixes...), ep...)
	for _, tp := range c.Sandbox.TagPrefixes {
		out = append(out, tp.Prefixes...)
	}
	return out
}

// DBPath is the SQLite file.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "ssh-mcp.db") }

// LoadCA opens the configured certificate authority: a key file, or an AWS
// KMS key.
func (c *Config) LoadCA(ctx context.Context) (*ca.CA, error) {
	if c.CAKMS != nil {
		return ca.NewKMS(ctx, *c.CAKMS)
	}
	return ca.LoadFile(c.CAKey)
}
