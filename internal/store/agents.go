package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Agent is one enrolled check-in agent. One agent per host.
type Agent struct {
	ID         string
	Host       string
	Enrolled   time.Time
	Identity   string // how the host proved who it is: "ec2:<instance>", "none"
	Serial     string // current client certificate serial (hex)
	NotAfter   time.Time
	LastSeen   time.Time
	Version    string
	PolicyHash string
	Heartbeat  string // last heartbeat JSON
	Revoked    time.Time
	RevokedBy  string
	Stopped    bool
}

// Agent errors.
var (
	ErrJoinToken     = errors.New("join token invalid, expired, used or for another host")
	ErrAgentNotFound = errors.New("no such agent")
	ErrAgentRevoked  = errors.New("agent revoked")
)

// JoinTokenTTL bounds a join token's life.
const JoinTokenTTL = 24 * time.Hour

// MaxBaselines is how many changed inventories are kept per host.
const MaxBaselines = 50

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte("ssh-mcp-agent-join\x00" + tok))
	return hex.EncodeToString(h[:])
}

// CreateJoinToken returns a single-use token that enrols one agent for
// host, valid for ttl (at most JoinTokenTTL).
func (s *Store) CreateJoinToken(ctx context.Context, host, creator string, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > JoinTokenTTL {
		return "", fmt.Errorf("join token lifetime must be between 1s and %s", JoinTokenTTL)
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := "smja_" + base64.RawURLEncoding.EncodeToString(b)
	now := s.clock()
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_join_tokens (hash, host, creator, created, expires) VALUES (?,?,?,?,?)`,
		tokenHash(tok), host, creator, now.Format(time.RFC3339Nano), now.Add(ttl).Format(time.RFC3339Nano))
	if err != nil {
		return "", err
	}
	return tok, nil
}

// Enroll consumes a join token for host and records the agent. It fails if
// the token is unknown, expired, used or bound to another host, or if the
// host already has an agent that is not revoked.
func (s *Store) Enroll(ctx context.Context, tok, host string, a Agent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.clock()
	res, err := tx.ExecContext(ctx, `UPDATE agent_join_tokens SET used = ? WHERE hash = ? AND host = ? AND used = '' AND expires > ?`,
		now.Format(time.RFC3339Nano), tokenHash(tok), host, now.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrJoinToken
	}
	var revoked string
	err = tx.QueryRowContext(ctx, `SELECT revoked FROM agents WHERE host = ?`, host).Scan(&revoked)
	switch {
	case err == nil && revoked == "":
		return fmt.Errorf("host %s already has an enrolled agent; revoke it first", host)
	case err == nil:
		if _, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE host = ?`, host); err != nil {
			return err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agents (id, host, enrolled, identity, serial, not_after) VALUES (?,?,?,?,?,?)`,
		a.ID, host, now.Format(time.RFC3339Nano), a.Identity, a.Serial, a.NotAfter.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	return tx.Commit()
}

const agentCols = `id, host, enrolled, identity, serial, not_after, last_seen, version, policy_hash, heartbeat, revoked, revoked_by, stopped`

func scanAgent(sc interface{ Scan(...any) error }) (Agent, error) {
	var a Agent
	var enrolled, notAfter, lastSeen, revoked string
	var stopped int
	if err := sc.Scan(&a.ID, &a.Host, &enrolled, &a.Identity, &a.Serial, &notAfter, &lastSeen, &a.Version, &a.PolicyHash, &a.Heartbeat, &revoked, &a.RevokedBy, &stopped); err != nil {
		return a, err
	}
	a.Enrolled, _ = time.Parse(time.RFC3339Nano, enrolled)
	a.NotAfter, _ = time.Parse(time.RFC3339Nano, notAfter)
	if lastSeen != "" {
		a.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeen)
	}
	if revoked != "" {
		a.Revoked, _ = time.Parse(time.RFC3339Nano, revoked)
	}
	a.Stopped = stopped != 0
	return a, nil
}

// GetAgent returns the agent with id.
func (s *Store) GetAgent(ctx context.Context, id string) (Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrAgentNotFound
	}
	return a, err
}

// AgentForHost returns the host's agent.
func (s *Store) AgentForHost(ctx context.Context, host string) (Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE host = ?`, host))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrAgentNotFound
	}
	return a, err
}

// ListAgents returns every agent, by host.
func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CheckAgent returns the agent if id is enrolled with certificate serial
// and not revoked.
func (s *Store) CheckAgent(ctx context.Context, id, serial string) (Agent, error) {
	a, err := s.GetAgent(ctx, id)
	if err != nil {
		return a, err
	}
	if !a.Revoked.IsZero() {
		return a, ErrAgentRevoked
	}
	if a.Serial != serial {
		return a, fmt.Errorf("certificate serial %s is not the agent's current certificate", serial)
	}
	return a, nil
}

// RotateAgentCert records a renewed certificate. oldSerial must be current.
func (s *Store) RotateAgentCert(ctx context.Context, id, oldSerial, newSerial string, notAfter time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET serial = ?, not_after = ? WHERE id = ? AND serial = ? AND revoked = ''`,
		newSerial, notAfter.UTC().Format(time.RFC3339Nano), id, oldSerial)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrAgentRevoked
	}
	return nil
}

// Seen marks the agent as checked in now.
func (s *Store) Seen(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen = ? WHERE id = ?`, s.clock().Format(time.RFC3339Nano), id)
	return err
}

// RecordHeartbeat stores the heartbeat and, when the inventory changed,
// a baseline row (the oldest beyond MaxBaselines are dropped).
func (s *Store) RecordHeartbeat(ctx context.Context, id, version, policyHash, heartbeat, inventory string) error {
	a, err := s.GetAgent(ctx, id)
	if err != nil {
		return err
	}
	now := s.clock().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen = ?, version = ?, policy_hash = ?, heartbeat = ? WHERE id = ?`,
		now, version, policyHash, heartbeat, id); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(inventory))
	h := hex.EncodeToString(sum[:])
	var last string
	_ = s.db.QueryRowContext(ctx, `SELECT hash FROM agent_baselines WHERE host = ? ORDER BY id DESC LIMIT 1`, a.Host).Scan(&last)
	if last == h {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO agent_baselines (host, at, hash, content) VALUES (?,?,?,?)`, a.Host, now, h, inventory); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM agent_baselines WHERE host = ? AND id NOT IN (SELECT id FROM agent_baselines WHERE host = ? ORDER BY id DESC LIMIT ?)`,
		a.Host, a.Host, MaxBaselines)
	return err
}

// Baseline is one recorded inventory.
type Baseline struct {
	At      time.Time
	Hash    string
	Content string
}

// Baselines returns the host's recorded inventories, oldest first.
func (s *Store) Baselines(ctx context.Context, host string) ([]Baseline, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, hash, content FROM agent_baselines WHERE host = ? ORDER BY id`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Baseline
	for rows.Next() {
		var b Baseline
		var at string
		if err := rows.Scan(&at, &b.Hash, &b.Content); err != nil {
			return nil, err
		}
		b.At, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, b)
	}
	return out, rows.Err()
}

// RevokeAgent revokes the host's agent: its certificate is refused from
// the next request on.
func (s *Store) RevokeAgent(ctx context.Context, host, by string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET revoked = ?, revoked_by = ? WHERE host = ? AND revoked = ''`,
		s.clock().Format(time.RFC3339Nano), by, host)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrAgentNotFound
	}
	return nil
}

// SetAgentStopped sets the kill switch for one agent: a stopped agent is
// told to stop on its next request and runs nothing.
func (s *Store) SetAgentStopped(ctx context.Context, host string, stopped bool) error {
	v := 0
	if stopped {
		v = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET stopped = ? WHERE host = ?`, v, host)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrAgentNotFound
	}
	return nil
}
