// Package agentproto is the wire format between the ssh-mcp server and the
// check-in agent (ssh-mcp-agent). The agent connects out over HTTPS with a
// client certificate; it never listens.
//
// A task is the same request the SSH route sends to the helper (a tool name
// and typed arguments), plus the per-call SSH certificate the server would
// have used for the SSH session. The agent checks the task's signature and
// then hands the request and certificate to the same helper code that runs
// behind sshd, so path policy, the root helper's certificate check and the
// incident grant are identical on both routes.
package agentproto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Version is the task format version.
const Version = 1

// Limits.
const (
	MaxTaskBytes    = 64 << 10 // one signed task, encoded
	MaxTaskLifetime = 15 * time.Minute
	ClockSkew       = 60 * time.Second
	NonceBytes      = 16
	// MaxResultText bounds a text result the agent sends back.
	MaxResultText = 4 << 20
	// PartSize is the evidence upload part size (S3 multipart minimum is
	// 5 MiB for every part but the last).
	PartSize = 16 << 20
)

// signContext is prefixed to the payload before signing, so a task
// signature can never be confused with any other signature by the key.
const signContext = "ssh-mcp-agent-task-v1\x00"

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	idRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// ValidHostID reports whether s is an acceptable host ID.
func ValidHostID(s string) bool { return hostRe.MatchString(s) }

// ValidID reports whether s is an acceptable task or agent ID.
func ValidID(s string) bool { return idRe.MatchString(s) }

// Task is what the server asks one agent to do.
type Task struct {
	V          int             `json:"v"`
	ID         string          `json:"id"`
	Host       string          `json:"host"`
	Tool       string          `json:"tool"`
	Args       json.RawMessage `json:"args"`
	ArgsSHA256 string          `json:"args_sha256"`
	Nonce      string          `json:"nonce"`
	IssuedAt   int64           `json:"iat"`
	Expires    int64           `json:"exp"`
	// Auth is the per-call SSH certificate, as an SSH_USER_AUTH line
	// ("publickey <type> <base64>"). The helper verifies it against the
	// host's SSH CA, exactly as behind sshd.
	Auth string `json:"auth"`
	// TimeoutSec bounds the run on the host.
	TimeoutSec int `json:"timeout_s"`
	// Upload is set for evidence tools: the object the agent writes to
	// the evidence sink with presigned URLs. Never set otherwise.
	Upload *Upload `json:"upload,omitempty"`
}

// Upload names the one evidence object a task may write.
type Upload struct {
	Key string `json:"key"`
}

// Signed is a task with the server's signature over its exact bytes.
type Signed struct {
	Payload string `json:"payload"` // base64 of the task JSON
	Sig     string `json:"sig"`     // base64 signature
}

// NewNonce returns a random nonce.
func NewNonce() string {
	b := make([]byte, NonceBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewID returns a random ID with a prefix.
func NewID(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// ArgsHash is the hex SHA-256 of the raw argument bytes.
func ArgsHash(args []byte) string {
	h := sha256.Sum256(args)
	return hex.EncodeToString(h[:])
}

func digest(payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte(signContext))
	h.Write(payload)
	return h.Sum(nil)
}

// Sign encodes t and signs it. signer is an Ed25519 key or an ECDSA P-256
// key (for example in AWS KMS).
func Sign(signer crypto.Signer, t Task) (Signed, error) {
	payload, err := json.Marshal(t)
	if err != nil {
		return Signed{}, err
	}
	var sig []byte
	switch signer.Public().(type) {
	case ed25519.PublicKey:
		msg := append([]byte(signContext), payload...)
		sig, err = signer.Sign(rand.Reader, msg, crypto.Hash(0))
	case *ecdsa.PublicKey:
		sig, err = signer.Sign(rand.Reader, digest(payload), crypto.SHA256)
	default:
		return Signed{}, errors.New("task key must be Ed25519 or ECDSA P-256")
	}
	if err != nil {
		return Signed{}, fmt.Errorf("sign task: %w", err)
	}
	return Signed{Payload: base64.StdEncoding.EncodeToString(payload), Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// ParsePublicKey reads a PEM "PUBLIC KEY" (PKIX) Ed25519 or P-256 key.
func ParsePublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("task key: no PEM PUBLIC KEY block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("task key: %w", err)
	}
	switch kk := k.(type) {
	case ed25519.PublicKey:
		return kk, nil
	case *ecdsa.PublicKey:
		if kk.Curve.Params().Name != "P-256" {
			return nil, errors.New("task key: ECDSA key must be P-256")
		}
		return kk, nil
	}
	return nil, errors.New("task key must be Ed25519 or ECDSA P-256")
}

// MarshalPublicKey writes pub as PEM.
func MarshalPublicKey(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// Errors from Verify. Every one is a refusal.
var (
	ErrBadSignature = errors.New("task signature does not verify")
	ErrWrongHost    = errors.New("task is for another host")
	ErrExpired      = errors.New("task expired or not yet valid")
	ErrReplay       = errors.New("task nonce already used")
	ErrMalformed    = errors.New("malformed task")
	// ErrUnknownTool: an authentic, fresh task for a tool this agent's
	// catalog does not have (an older agent). Verify returns the task with
	// it, so the agent can answer with a refusal instead of leaving the
	// server's call to time out.
	ErrUnknownTool = errors.New("tool is not in this agent's catalog")
)

// NonceStore remembers nonces until they expire. Seen must be atomic:
// it records the nonce and reports whether it was already there.
type NonceStore interface {
	Seen(nonce string, until time.Time) (bool, error)
}

// Verify checks a signed task for this host and returns it. It checks the
// signature first and parses nothing it has not authenticated.
func Verify(s Signed, pub crypto.PublicKey, host string, now time.Time, nonces NonceStore) (*Task, error) {
	if len(s.Payload) > MaxTaskBytes || len(s.Sig) > 1024 {
		return nil, ErrMalformed
	}
	payload, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil {
		return nil, ErrBadSignature
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, append([]byte(signContext), payload...), sig) {
			return nil, ErrBadSignature
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest(payload), sig) {
			return nil, ErrBadSignature
		}
	default:
		return nil, ErrBadSignature
	}
	var t Task
	if err := protocol.DecodeStrict(payload, &t); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	switch {
	case t.V != Version:
		return nil, fmt.Errorf("%w: version %d", ErrMalformed, t.V)
	case !ValidID(t.ID) || !ValidHostID(t.Host) || len(t.Nonce) < 16 || len(t.Nonce) > 64:
		return nil, ErrMalformed
	case t.Host != host:
		return nil, ErrWrongHost
	case t.Expires <= t.IssuedAt || time.Duration(t.Expires-t.IssuedAt)*time.Second > MaxTaskLifetime:
		return nil, fmt.Errorf("%w: lifetime", ErrMalformed)
	case now.Add(ClockSkew).Unix() < t.IssuedAt || now.Unix() >= t.Expires:
		return nil, ErrExpired
	case ArgsHash(t.Args) != t.ArgsSHA256:
		return nil, fmt.Errorf("%w: argument hash", ErrMalformed)
	case t.TimeoutSec < 1 || t.TimeoutSec > 5*3600:
		return nil, fmt.Errorf("%w: timeout", ErrMalformed)
	case (t.Upload != nil) != protocol.IsStreamTool(t.Tool):
		return nil, fmt.Errorf("%w: upload", ErrMalformed)
	}
	if t.Upload != nil && !validKey(t.Upload.Key) {
		return nil, fmt.Errorf("%w: upload key", ErrMalformed)
	}
	seen, err := nonces.Seen(t.Nonce, time.Unix(t.Expires, 0).Add(ClockSkew))
	if err != nil {
		return nil, fmt.Errorf("nonce store: %w", err)
	}
	if seen {
		return nil, ErrReplay
	}
	if !InCatalog(t.Tool) {
		return &t, fmt.Errorf("%w: %q (update the agent)", ErrUnknownTool, t.Tool)
	}
	return &t, nil
}

var keyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./=-]{0,511}$`)

func validKey(k string) bool {
	return keyRe.MatchString(k) && !regexpDots.MatchString(k)
}

var regexpDots = regexp.MustCompile(`(^|/)\.\.?(/|$)|//`)

// Catalog is every tool the agent will run. It is compiled in: a server
// cannot add to it. There is no exec, shell, script, download or plugin
// entry, and the arguments of each are parsed by the helper's own typed
// schema (protocol.Normalize) before anything runs.
var Catalog = []string{
	protocol.ToolHostOverview, protocol.ToolPS, protocol.ToolListeningPorts, protocol.ToolJournal,
	protocol.ToolSystemctlStatus, protocol.ToolFailedUnits, protocol.ToolReadFile, protocol.ToolTailFile,
	protocol.ToolListDir, protocol.ToolDockerPS, protocol.ToolDockerLogs,
	protocol.ToolNetConnections, protocol.ToolProcDetail, protocol.ToolPersistence,
	protocol.ToolIncidentSnapshot, protocol.ToolMemoryCapture,
	ToolRecentActivity,
	// Windows agent only (Win32 and COM reads; see internal/agent/wintools.go).
	protocol.ToolEventLog, protocol.ToolServices, protocol.ToolAutoruns,
	protocol.ToolLocalAccounts, protocol.ToolDefenderStatus, protocol.ToolScheduledTasks, protocol.ToolIISOverview,
}

// WindowsOnly are the catalog entries only the Windows agent runs.
var WindowsOnly = []string{protocol.ToolEventLog, protocol.ToolServices, protocol.ToolAutoruns,
	protocol.ToolLocalAccounts, protocol.ToolDefenderStatus, protocol.ToolScheduledTasks, protocol.ToolIISOverview}

// ToolRecentActivity reads the agent's own evidence journal (off unless
// the host turns it on).
const ToolRecentActivity = "recent_activity"

// InCatalog reports whether the agent knows tool.
func InCatalog(tool string) bool { return slices.Contains(Catalog, tool) }

// Poll is the server's answer to a task poll.
type Poll struct {
	Tasks []Signed `json:"tasks,omitempty"`
	// Stop tells the agent to stop and stay stopped (kill switch).
	Stop bool `json:"stop,omitempty"`
}

// Heartbeat is the agent's periodic check-in.
type Heartbeat struct {
	Version    string `json:"version"`
	PolicyHash string `json:"policy_hash"`
	Overview   string `json:"overview"`
	Ports      string `json:"ports"`
	Journal    bool   `json:"journal"`
	Incident   bool   `json:"incident"`
	Memory     bool   `json:"memory"`
	// RootHelper reports that the root-report helper's socket exists.
	RootHelper bool `json:"root_helper"`
	// Sandbox is the agent's own report of what confines it.
	Sandbox string `json:"sandbox,omitempty"`
	// Platform is GOOS/GOARCH, to pick the right update offer.
	Platform    string `json:"platform,omitempty"`
	ConfigError string `json:"config_error,omitempty"`
}

// HeartbeatReply carries the next interval and, when the operator has
// published one, a signed update offer.
type HeartbeatReply struct {
	IntervalSec int          `json:"interval_s"`
	Stop        bool         `json:"stop,omitempty"`
	Update      *UpdateOffer `json:"update,omitempty"`
}

// UpdateOffer points at a release. The agent never installs it: a root
// updater checks the release signature against a key pinned on the host.
type UpdateOffer struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Sig     string `json:"sig"` // base64 Ed25519 over "ssh-mcp-agent-release-v1\x00<version>\x00<sha256>"
}

// Result is the agent's report on a task. Text tools put their output in
// Output; evidence tools report the uploaded object.
type Result struct {
	TaskID   string    `json:"task_id"`
	OK       bool      `json:"ok"`
	Refused  bool      `json:"refused,omitempty"`
	Error    string    `json:"error,omitempty"`
	Output   string    `json:"output,omitempty"`
	ExitCode int       `json:"exit_code"`
	Evidence *Evidence `json:"evidence,omitempty"`
}

// Evidence is what the agent wrote to the sink.
type Evidence struct {
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Complete bool   `json:"complete"`
	Summary  string `json:"summary,omitempty"`
	Parts    []Part `json:"parts"`
	Note     string `json:"note,omitempty"`
}

// Part is one uploaded part.
type Part struct {
	N      int    `json:"n"`
	ETag   string `json:"etag"`
	SHA256 string `json:"sha256"` // base64, as S3's x-amz-checksum-sha256
	Size   int64  `json:"size"`
}

// PartRequest asks for a presigned URL for one part.
type PartRequest struct {
	N      int    `json:"n"`
	SHA256 string `json:"sha256"` // base64
	Size   int64  `json:"size"`
}

// PartURL is a presigned URL for exactly one part of exactly one object.
type PartURL struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// Enroll is the agent's first request, authenticated by a join token.
type Enroll struct {
	Token    string    `json:"token"`
	Host     string    `json:"host"`
	CSR      string    `json:"csr"` // PEM
	Version  string    `json:"version"`
	Identity *Identity `json:"identity,omitempty"`
}

// Identity binds the agent to a cloud identity where the host has one.
type Identity struct {
	Kind      string `json:"kind"`      // "ec2"
	Document  string `json:"document"`  // EC2 instance identity document (JSON)
	Signature string `json:"signature"` // its base64 RSA-SHA256 signature
}

// Enrolled is the server's answer: a short-lived client certificate, the
// CA that issues server and client certificates, and the key that signs
// tasks.
type Enrolled struct {
	AgentID string `json:"agent_id"`
	Cert    string `json:"cert"`     // PEM
	CA      string `json:"ca"`       // PEM
	TaskKey string `json:"task_key"` // PEM PUBLIC KEY
}

// Renew asks for a new client certificate (over mTLS).
type Renew struct {
	CSR string `json:"csr"`
}
