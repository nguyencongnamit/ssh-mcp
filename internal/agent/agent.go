package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Version is set at build time.
var Version = "dev"

// Exit reasons that must not be retried by the service manager.
var (
	ErrDisabled = errors.New("agent disabled by the local kill switch file")
	ErrStopped  = errors.New("agent stopped by the server's kill switch")
)

// Executor runs catalog tools on this host.
type Executor interface {
	RunText(ctx context.Context, t *agentproto.Task) (string, error)
	RunStream(ctx context.Context, t *agentproto.Task, w io.Writer) error
	Inventory(ctx context.Context) (overview, ports string)
}

// Agent is one running agent.
type Agent struct {
	Cfg        *Config
	ConfigRaw  []byte
	Client     *Client
	Exec       Executor
	Journal    *Journal // nil unless the ring buffer is on
	Log        *slog.Logger
	Now        func() time.Time
	IdentityFn func(ctx context.Context) *agentproto.Identity

	state   *State
	taskKey crypto.PublicKey
	nonces  agentproto.MemoryNonces
	sem     chan struct{}
	nonceMu sync.Mutex
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Agent) disabled() bool {
	_, err := os.Lstat(a.Cfg.DisableFile)
	return err == nil
}

// Start loads or creates the enrolment.
func (a *Agent) Start(ctx context.Context) error {
	if a.disabled() {
		return ErrDisabled
	}
	if a.Client == nil {
		a.Client = &Client{Cfg: a.Cfg}
	}
	if err := a.Client.init(); err != nil {
		return err
	}
	st, key, err := a.Cfg.LoadState()
	switch {
	case err == nil:
		if err := a.Client.SetIdentity([]byte(st.Cert), key); err != nil {
			return fmt.Errorf("saved certificate: %w", err)
		}
	case errors.Is(err, os.ErrNotExist):
		tokPath := a.Cfg.statePath("join-token")
		tok, err := os.ReadFile(tokPath)
		if err != nil {
			return fmt.Errorf("not enrolled and no join token at %s", tokPath)
		}
		var id *agentproto.Identity
		if a.IdentityFn != nil {
			id = a.IdentityFn(ctx)
		}
		st, err = a.Client.Enroll(ctx, strings.TrimSpace(string(tok)), id)
		if err != nil {
			return fmt.Errorf("enrol: %w", err)
		}
		_ = os.Remove(tokPath)
		a.Log.Info("enrolled", "agent", st.AgentID, "host", a.Cfg.Host)
	default:
		return err
	}
	a.state = st
	pub, err := agentproto.ParsePublicKey([]byte(st.TaskKey))
	if err != nil {
		return err
	}
	a.taskKey = pub
	if b, err := os.ReadFile(a.Cfg.statePath("nonces.json")); err == nil {
		var m map[string]int64
		if json.Unmarshal(b, &m) == nil {
			a.nonces.Restore(m)
		}
	}
	a.sem = make(chan struct{}, 2)
	return nil
}

// Seen implements agentproto.NonceStore and persists the store, so a
// replay is refused across restarts too.
func (a *Agent) Seen(nonce string, until time.Time) (bool, error) {
	a.nonceMu.Lock()
	defer a.nonceMu.Unlock()
	seen, err := a.nonces.Seen(nonce, until)
	if err != nil || seen {
		return seen, err
	}
	b, _ := json.Marshal(a.nonces.Snapshot())
	if err := writeAtomic(a.Cfg.statePath("nonces.json"), b); err != nil {
		return true, fmt.Errorf("persist nonce: %w", err) // cannot remember it: refuse
	}
	return false, nil
}

// Run polls until ctx ends, the server stops the agent, the local kill
// switch appears, or the server refuses the agent.
func (a *Agent) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go a.heartbeats(ctx, cancel)
	if a.Journal != nil {
		go a.Journal.Run(ctx)
	}
	backoff := time.Second
	for ctx.Err() == nil {
		if a.disabled() {
			return ErrDisabled
		}
		if leaf := a.Client.Leaf(); leaf != nil && a.now().After(renewAt(leaf.NotBefore, leaf.NotAfter)) {
			if err := a.Client.Renew(ctx, a.state); err != nil {
				a.Log.Warn("certificate renewal failed", "err", err)
				if errors.Is(err, ErrRevoked) {
					return err
				}
			} else {
				a.Log.Info("certificate renewed", "not_after", a.Client.Leaf().NotAfter)
			}
		}
		p, err := a.Client.Poll(ctx)
		if err != nil {
			if errors.Is(err, ErrRevoked) {
				return err
			}
			if ctx.Err() != nil {
				break
			}
			a.Log.Warn("poll failed", "err", err, "retry_in", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		if p.Stop {
			return ErrStopped
		}
		for _, s := range p.Tasks {
			a.handle(ctx, s)
		}
	}
	if c := context.Cause(ctx); c != nil && !errors.Is(c, context.Canceled) {
		return c
	}
	return nil
}

func (a *Agent) heartbeats(ctx context.Context, stop context.CancelCauseFunc) {
	interval := time.Duration(a.Cfg.HeartbeatMinutes) * time.Minute
	for {
		r, err := a.heartbeat(ctx)
		switch {
		case errors.Is(err, ErrRevoked):
			stop(err)
			return
		case err != nil:
			a.Log.Warn("heartbeat failed", "err", err)
		case r.Stop:
			stop(ErrStopped)
			return
		default:
			a.markHealthy()
			a.parkOffer(r.Update)
			if r.IntervalSec >= 60 && r.IntervalSec <= 3600 {
				interval = time.Duration(r.IntervalSec) * time.Second
			}
		}
		select {
		case <-time.After(interval):
		case <-ctx.Done():
			return
		}
	}
}

func (a *Agent) heartbeat(ctx context.Context) (*agentproto.HeartbeatReply, error) {
	floor, _ := os.ReadFile(a.Cfg.Floor)
	ov, ports := a.Exec.Inventory(ctx)
	_, rerr := os.Stat(a.Cfg.RootSocket)
	return a.Client.Heartbeat(ctx, agentproto.Heartbeat{
		RootHelper: rerr == nil, Sandbox: SandboxReport(), Platform: Platform(),
		Version: Version, PolicyHash: PolicyHash(a.ConfigRaw, floor),
		Overview: ov, Ports: ports, Journal: a.Journal != nil,
		Incident: a.Cfg.IncidentMode, Memory: a.Cfg.MemoryCapture,
	})
}

// handle verifies one task, runs it and reports. Every refusal is
// reported, so the caller sees why instead of waiting.
func (a *Agent) handle(ctx context.Context, s agentproto.Signed) {
	t, err := agentproto.Verify(s, a.taskKey, a.Cfg.Host, a.now(), a)
	if errors.Is(err, agentproto.ErrUnknownTool) && t != nil {
		// Authentic and fresh, only not something this agent runs: say so.
		a.Log.Warn("task refused", "id", t.ID, "err", err)
		if rerr := a.Client.Report(context.WithoutCancel(ctx), agentproto.Result{TaskID: t.ID, Refused: true, Error: err.Error()}); rerr != nil {
			a.Log.Warn("report failed", "id", t.ID, "err", rerr)
		}
		return
	}
	if err != nil {
		// No answer: a task that fails verification is not authentic, so
		// its ID is not trusted either. The server's call times out.
		a.Log.Warn("task refused", "err", err)
		return
	}
	a.Log.Info("task", "id", t.ID, "tool", t.Tool)
	a.sem <- struct{}{}
	go func() {
		defer func() { <-a.sem }()
		res := a.run(ctx, t)
		res.TaskID = t.ID
		if err := a.Client.Report(context.WithoutCancel(ctx), res); err != nil {
			a.Log.Warn("report failed", "id", t.ID, "err", err)
		}
	}()
}

func (a *Agent) run(ctx context.Context, t *agentproto.Task) agentproto.Result {
	if t.Tool == agentproto.ToolRecentActivity {
		return a.recentActivity(t)
	}
	if protocol.IsStreamTool(t.Tool) {
		return a.runEvidence(ctx, t)
	}
	out, err := a.Exec.RunText(ctx, t)
	if len(out) > agentproto.MaxResultText {
		out = out[:agentproto.MaxResultText]
	}
	switch {
	case err == nil:
		return agentproto.Result{OK: true, Output: out}
	case isRefusalAny(err):
		return agentproto.Result{Refused: true, Error: err.Error(), Output: out}
	default:
		return agentproto.Result{Error: err.Error(), Output: out}
	}
}

// errRefused marks a refusal (the SSH route's exit status 2).
var errRefused = errors.New("refused")

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errRefused, fmt.Sprintf(format, a...))
}

// isRefusalAny is widened by the platform executor file.
var isRefusalAny = func(err error) bool { return errors.Is(err, errRefused) }

func (a *Agent) recentActivity(t *agentproto.Task) agentproto.Result {
	if a.Journal == nil {
		return agentproto.Result{Refused: true, Error: "the evidence journal is off on this host (local agent policy)"}
	}
	var args struct {
		Hours int    `json:"hours"`
		Kind  string `json:"kind"`
	}
	if err := protocol.DecodeStrict(t.Args, &args); err != nil {
		return agentproto.Result{Refused: true, Error: "invalid arguments: " + err.Error()}
	}
	out, err := a.Journal.Read(args.Hours, args.Kind, protocol.MaxFileBytes)
	if err != nil {
		return agentproto.Result{Refused: true, Error: err.Error()}
	}
	return agentproto.Result{OK: true, Output: out}
}

// runEvidence streams the tool's framed output through evidence.Receive
// (the server's own deframing and hashing) into presigned part uploads.
func (a *Agent) runEvidence(ctx context.Context, t *agentproto.Task) agentproto.Result {
	pr, pw := io.Pipe()
	runErr := make(chan error, 1)
	go func() {
		err := a.Exec.RunStream(ctx, t, pw)
		_ = pw.CloseWithError(err)
		runErr <- err
	}()
	sink := &partSink{ctx: ctx, c: a.Client, task: t.ID}
	max := protocol.MaxSnapshotBytes
	if t.Tool == protocol.ToolMemoryCapture {
		max = protocol.MaxMemoryBytes
	}
	res, err := evidence.Receive(ctx, sink, t.Upload.Key, pr, max, t.Tool == protocol.ToolIncidentSnapshot)
	_, _ = io.Copy(io.Discard, pr) // let the tool finish if Receive stopped early
	rerr := <-runErr
	if rerr != nil && isRefusalAny(rerr) {
		return agentproto.Result{Refused: true, Error: rerr.Error()}
	}
	if err != nil && len(sink.parts) == 0 {
		msg := err.Error()
		if rerr != nil {
			msg = rerr.Error()
		}
		return agentproto.Result{Error: msg}
	}
	ev := &agentproto.Evidence{Parts: sink.parts}
	if res != nil {
		ev.SHA256, ev.Bytes, ev.Complete, ev.Summary, ev.Note = res.SHA256, res.Bytes, res.Complete, res.Summary, res.Problem
	}
	if err != nil {
		ev.Complete = false
		ev.Note = strings.TrimSpace(ev.Note + " " + err.Error())
	}
	return agentproto.Result{OK: true, Evidence: ev}
}

// partSink uploads the evidence object in parts through presigned URLs;
// the .sha256 sidecar is written by the server from the reported hash.
type partSink struct {
	ctx   context.Context
	c     *Client
	task  string
	parts []agentproto.Part
}

var errNothing = errors.New("the tool produced no evidence")

func (s *partSink) Describe() string { return "presigned upload" }

func (s *partSink) Put(_ context.Context, name string, r io.Reader, _ int64) (string, error) {
	if strings.HasSuffix(name, ".sha256") {
		_, _ = io.Copy(io.Discard, r)
		return "", nil
	}
	buf := make([]byte, agentproto.PartSize)
	for n := 1; ; n++ {
		k, err := io.ReadFull(r, buf)
		if k == 0 {
			if n == 1 {
				return "", errNothing
			}
			return name, nil
		}
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return "", err
		}
		part := buf[:k]
		sum := sha256.Sum256(part)
		b64 := base64.StdEncoding.EncodeToString(sum[:])
		u, perr := s.c.PartURL(s.ctx, s.task, agentproto.PartRequest{N: n, SHA256: b64, Size: int64(k)})
		if perr != nil {
			return "", perr
		}
		etag, perr := s.c.PutPart(s.ctx, u, bytes.Clone(part))
		if perr != nil {
			return "", perr
		}
		s.parts = append(s.parts, agentproto.Part{N: n, ETag: etag, SHA256: b64, Size: int64(k)})
		if err != nil { // short read: that was the last part
			return name, nil
		}
	}
}
