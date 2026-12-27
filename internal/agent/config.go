// Package agent is the check-in agent (ssh-mcp-agent): it connects out to
// the server over HTTPS with a client certificate, collects signed tasks,
// runs the ones its compiled-in catalog knows through the same helper code
// that runs behind sshd, and reports results. It never listens.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// defaults are the platform's fixed paths.
type defaults struct{ Config, SSHCA, Floor, RootSocket, DisableFile, StateDir string }

// Config is the host's local configuration. It is the host's floor: the
// server can ask for less, never for more. The file must be root-owned and
// not writable by anyone else; the agent itself cannot change it.
type Config struct {
	Server   string `json:"server"`    // https://host:port of the agent listener
	ServerCA string `json:"server_ca"` // PEM file: the agent CA (pinned)
	Host     string `json:"host"`      // inventory ID, e.g. the EC2 instance ID
	StateDir string `json:"state_dir"` // agent-owned, 0700
	Proxy    string `json:"proxy,omitempty"`
	// UploadCA adds a CA (PEM file) for the evidence store's HTTPS, for an
	// S3-compatible store with a private CA. AWS S3 needs none.
	UploadCA string `json:"upload_ca,omitempty"`
	// HeartbeatMinutes between check-ins (the server may ask for another
	// interval between 1 and 60 minutes).
	HeartbeatMinutes int `json:"heartbeat_minutes,omitempty"`
	// IncidentMode allows incident_snapshot on this host at all (the
	// server's incident mode must also be on).
	IncidentMode bool `json:"incident_mode"`
	// MemoryCapture allows memory_capture on this host at all.
	MemoryCapture bool `json:"memory_capture"`
	// Journal is the optional local evidence ring buffer.
	Journal JournalConfig `json:"journal"`
	// Identity is "auto" (EC2, then Compute Engine, if reachable), "ec2",
	// "gcp" or "none".
	Identity string `json:"identity,omitempty"`
	// Paths of the files the SSH route also uses.
	SSHCA       string `json:"ssh_ca,omitempty"`       // default /etc/ssh/ssh-mcp-ca.pub
	Floor       string `json:"floor,omitempty"`        // default /etc/ssh-mcp/helper-policy.json
	RootSocket  string `json:"root_socket,omitempty"`  // default /run/ssh-mcp/root.sock
	DisableFile string `json:"disable_file,omitempty"` // default /etc/ssh-mcp/agent.disabled
	// ReleaseKey is the Ed25519 public key (PEM) that signs agent
	// releases, for the root updater. Empty disables self-update.
	ReleaseKey string `json:"release_key,omitempty"`
}

// JournalConfig is the evidence ring buffer: off by default.
type JournalConfig struct {
	Enabled bool `json:"enabled"`
	Hours   int  `json:"hours,omitempty"`  // default 24, max 168
	MaxMB   int  `json:"max_mb,omitempty"` // default 64, max 1024
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// Defaults fills in defaults and validates.
func (c *Config) Defaults() error {
	d := platformDefaults
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	set(&c.SSHCA, d.SSHCA)
	set(&c.Floor, d.Floor)
	set(&c.RootSocket, d.RootSocket)
	set(&c.DisableFile, d.DisableFile)
	set(&c.StateDir, d.StateDir)
	if c.HeartbeatMinutes == 0 {
		c.HeartbeatMinutes = 5
	}
	if c.Identity == "" {
		c.Identity = "auto"
	}
	if c.Journal.Hours == 0 {
		c.Journal.Hours = 24
	}
	if c.Journal.MaxMB == 0 {
		c.Journal.MaxMB = 64
	}
	u, err := url.Parse(c.Server)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil:
		return fmt.Errorf("server must be an https://host:port URL")
	case !agentproto.ValidHostID(c.Host) || !hostRe.MatchString(c.Host):
		return fmt.Errorf("invalid host %q", c.Host)
	case c.ServerCA == "":
		return errors.New("server_ca is required (the agent pins the server's CA)")
	case c.HeartbeatMinutes < 1 || c.HeartbeatMinutes > 60:
		return errors.New("heartbeat_minutes must be 1-60")
	case c.Journal.Hours < 1 || c.Journal.Hours > 168:
		return errors.New("journal.hours must be 1-168")
	case c.Journal.MaxMB < 1 || c.Journal.MaxMB > 1024:
		return errors.New("journal.max_mb must be 1-1024")
	case c.MemoryCapture && !c.IncidentMode:
		return errors.New("memory_capture needs incident_mode")
	case c.Identity != "auto" && c.Identity != "ec2" && c.Identity != "gcp" && c.Identity != "none":
		return errors.New(`identity must be "auto", "ec2", "gcp" or "none"`)
	}
	if c.Proxy != "" {
		if p, err := url.Parse(c.Proxy); err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
			return errors.New("proxy must be an http(s):// URL")
		}
	}
	for _, p := range []string{c.ServerCA, c.SSHCA, c.Floor, c.DisableFile, c.StateDir} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%q must be an absolute path", p)
		}
	}
	return nil
}

// ReadRootOwned reads the agent's configuration: changeable only by root
// (Administrators or SYSTEM on Windows), so the agent cannot widen it.
func ReadRootOwned(path string) ([]byte, error) { return ReadProtectedFile(path, 1<<20) }

// ParseConfig decodes and validates a configuration.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	if err := protocol.DecodeStrict(b, &c); err != nil {
		return nil, fmt.Errorf("agent config: %w", err)
	}
	if err := c.Defaults(); err != nil {
		return nil, fmt.Errorf("agent config: %w", err)
	}
	return &c, nil
}

// PolicyHash identifies the host's effective local policy (config and
// floor), reported in heartbeats so a change on the host is visible.
func PolicyHash(config, floor []byte) string {
	h := sha256.New()
	h.Write([]byte("config\x00"))
	h.Write(config)
	h.Write([]byte("\x00floor\x00"))
	h.Write(floor)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// State is what the agent keeps in its own directory.
type State struct {
	AgentID string `json:"agent_id"`
	Cert    string `json:"cert"`
	CA      string `json:"ca"`
	TaskKey string `json:"task_key"`
}

func (c *Config) statePath(name string) string { return filepath.Join(c.StateDir, name) }

// LoadState reads the enrolment state, if any.
func (c *Config) LoadState() (*State, []byte, error) {
	b, err := os.ReadFile(c.statePath("state.json"))
	if err != nil {
		return nil, nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, nil, err
	}
	key, err := os.ReadFile(c.statePath("key.pem"))
	if err != nil {
		return nil, nil, err
	}
	return &s, key, nil
}

// SaveState writes the state atomically (0600).
func (c *Config) SaveState(s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(c.statePath("state.json"), b)
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// renewAt is when to renew a certificate valid until notAfter, issued
// notBefore: at half its life.
func renewAt(notBefore, notAfter time.Time) time.Time {
	return notBefore.Add(notAfter.Sub(notBefore) / 2)
}
