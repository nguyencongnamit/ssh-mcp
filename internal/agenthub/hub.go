// Package agenthub is the server side of the check-in agent route: the
// HTTPS (mTLS) endpoints agents call out to, the per-host task queue, and
// an executor with the same shape as the SSH route, so tools do not care
// which route answered.
package agenthub

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentca"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

// Defaults.
const (
	DefaultHeartbeat = 5 * time.Minute
	// OfflineAfter: an agent that has not polled for this long is offline.
	// Agents long-poll, so a live one is seen at least every PollWait.
	OfflineAfter = 2 * time.Minute
	PollWait     = 25 * time.Second
	// PickupWindow is how long a task waits for its agent to collect it.
	PickupWindow = 60 * time.Second
	presignTTL   = 15 * time.Minute
	maxParts     = 10000
)

// Hub serves agents and runs tasks through them.
type Hub struct {
	CA      *agentca.CA
	SSHCA   *ca.CA
	Signer  crypto.Signer // task signing key, separate from both CAs
	Store   *store.Store
	S3      *evidence.S3Client // presigned evidence uploads; nil = none
	Prefix  string             // S3 key prefix of the evidence sink
	Log     *slog.Logger
	Now     func() time.Time
	Timeout time.Duration // text tool timeout, as the SSH route's
	// Identity verifies a cloud identity document at enrolment. nil
	// accepts enrolment on the join token alone.
	Identity IdentityVerifier
	// RequireIdentity refuses enrolment without a verified identity.
	RequireIdentity bool
	Heartbeat       time.Duration
	// Updates are signed release offers by platform (GOOS/GOARCH), relayed
	// to agents running another version. The server cannot sign them.
	Updates map[string]agentproto.UpdateOffer
	// Audit records agent lifecycle events (enrol, renew, revoke refusals).
	Audit func(ctx context.Context, host, tool, decision, reason string)

	mu      sync.Mutex
	queues  map[string][]*pending
	wake    map[string]chan struct{}
	byID    map[string]*pending
	uploads map[string]*upload
}

// IdentityVerifier checks a host's cloud identity and returns a label
// ("ec2:i-..."). It must refuse an identity for another host.
type IdentityVerifier func(host string, id *agentproto.Identity) (string, error)

type pending struct {
	task    agentproto.Task
	signed  agentproto.Signed
	created time.Time
	claimed bool
	done    chan agentproto.Result
}

type upload struct {
	host     string
	key      string
	uploadID string
	max      int64
	next     int
	total    int64
	parts    map[int]agentproto.PartRequest
}

func (h *Hub) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Hub) init() {
	if h.queues == nil {
		h.queues = map[string][]*pending{}
		h.wake = map[string]chan struct{}{}
		h.byID = map[string]*pending{}
		h.uploads = map[string]*upload{}
	}
}

func (h *Hub) audit(ctx context.Context, host, tool, decision, reason string) {
	if h.Audit != nil {
		h.Audit(ctx, host, tool, decision, reason)
	}
}

// ------------------------------------------------------------ routing info

// Status describes a host's agent for list_hosts and the console.
type Status struct {
	Enrolled bool
	Online   bool
	LastSeen time.Time
	Version  string
	Revoked  bool
	Stopped  bool
	Identity string
	// From the last heartbeat: what the host's local policy allows.
	RootHelper, Incident, Memory, Journal bool
	PolicyHash                            string
}

// Status returns the agent status of host.
func (h *Hub) Status(ctx context.Context, host string) Status {
	a, err := h.Store.AgentForHost(ctx, host)
	if err != nil {
		return Status{}
	}
	st := Status{Enrolled: true, LastSeen: a.LastSeen, Version: a.Version, Revoked: !a.Revoked.IsZero(), Stopped: a.Stopped, Identity: a.Identity, PolicyHash: a.PolicyHash}
	var hb agentproto.Heartbeat
	if json.Unmarshal([]byte(a.Heartbeat), &hb) == nil {
		st.RootHelper, st.Incident, st.Memory, st.Journal = hb.RootHelper, hb.Incident, hb.Memory, hb.Journal
	}
	st.Online = !st.Revoked && !st.Stopped && !a.LastSeen.IsZero() && h.now().Sub(a.LastSeen) < OfflineAfter
	return st
}

// ------------------------------------------------------------ execution

// ErrOffline is returned when the host's agent is not checking in.
var ErrOffline = errors.New("host offline")

func authLine(cert *ssh.Certificate) string {
	return "publickey " + cert.Type() + " " + base64.StdEncoding.EncodeToString(cert.Marshal())
}

// submit queues a task and waits for its result.
func (h *Hub) submit(ctx context.Context, host inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, u *upload) (agentproto.Result, error) {
	var up *agentproto.Upload
	if u != nil {
		up = &agentproto.Upload{Key: u.key}
	}
	st := h.Status(ctx, host.ID)
	switch {
	case !st.Enrolled || st.Revoked:
		return agentproto.Result{}, fmt.Errorf("%w: no enrolled agent", ErrOffline)
	case st.Stopped:
		return agentproto.Result{}, fmt.Errorf("%w: the agent is stopped by the kill switch", ErrOffline)
	case !st.Online:
		since := "never checked in"
		if !st.LastSeen.IsZero() {
			since = "since " + st.LastSeen.UTC().Format(time.RFC3339)
		}
		return agentproto.Result{}, fmt.Errorf("%w %s", ErrOffline, since)
	}
	eph, err := h.SSHCA.IssueLiveExt(keyID, "", ext)
	if err != nil {
		return agentproto.Result{}, fmt.Errorf("issue certificate: %w", err)
	}
	args := req.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	now := h.now()
	life := timeout + PickupWindow
	if life > agentproto.MaxTaskLifetime {
		life = agentproto.MaxTaskLifetime // long runs: the agent checks exp before starting only
	}
	t := agentproto.Task{
		V: agentproto.Version, ID: agentproto.NewID("tsk_"), Host: host.ID, Tool: req.Tool, Args: args,
		ArgsSHA256: agentproto.ArgsHash(args), Nonce: agentproto.NewNonce(),
		IssuedAt: now.Unix(), Expires: now.Add(life).Unix(), Auth: authLine(eph.Cert),
		TimeoutSec: int(timeout / time.Second), Upload: up,
	}
	signed, err := agentproto.Sign(h.Signer, t)
	if err != nil {
		return agentproto.Result{}, err
	}
	p := &pending{task: t, signed: signed, created: now, done: make(chan agentproto.Result, 1)}
	h.mu.Lock()
	h.init()
	h.queues[host.ID] = append(h.queues[host.ID], p)
	h.byID[t.ID] = p
	if u != nil {
		h.uploads[t.ID] = u
	}
	h.kickLocked(host.ID)
	h.mu.Unlock()
	defer h.forget(t.ID)

	pickup := time.NewTimer(PickupWindow)
	defer pickup.Stop()
	total := time.NewTimer(timeout + PickupWindow + 30*time.Second)
	defer total.Stop()
	for {
		select {
		case r := <-p.done:
			return r, nil
		case <-pickup.C:
			h.mu.Lock()
			claimed := p.claimed
			h.mu.Unlock()
			if !claimed {
				st := h.Status(ctx, host.ID)
				return agentproto.Result{}, fmt.Errorf("%w since %s: the agent did not collect the task within %s",
					ErrOffline, st.LastSeen.UTC().Format(time.RFC3339), PickupWindow)
			}
		case <-total.C:
			return agentproto.Result{}, fmt.Errorf("call timed out after %v", timeout)
		case <-ctx.Done():
			return agentproto.Result{}, ctx.Err()
		}
	}
}

func (h *Hub) forget(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.byID[id]
	delete(h.byID, id)
	delete(h.uploads, id)
	if p == nil {
		return
	}
	q := h.queues[p.task.Host]
	for i, x := range q {
		if x == p {
			h.queues[p.task.Host] = append(q[:i], q[i+1:]...)
			break
		}
	}
}

// Exec runs a text tool through the host's agent. It has the SSH route's
// signature and error conventions.
func (h *Hub) Exec(ctx context.Context, host inventory.Host, keyID string, req protocol.Request) (*live.Result, error) {
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 45 * time.Second
	}
	if protocol.IsStreamTool(req.Tool) {
		return nil, errors.New("evidence tools go through Evidence on the agent route")
	}
	r, err := h.submit(ctx, host, keyID, req, nil, timeout, nil)
	if err != nil {
		return nil, err
	}
	return resultOf(r)
}

// ExecExt is Exec with extra certificate extensions on the task's
// per-call certificate (the Windows path policy, for a Windows agent).
func (h *Hub) ExecExt(ctx context.Context, host inventory.Host, keyID string, req protocol.Request, ext map[string]string) (*live.Result, error) {
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 45 * time.Second
	}
	if protocol.IsStreamTool(req.Tool) {
		return nil, errors.New("evidence tools go through Evidence on the agent route")
	}
	r, err := h.submit(ctx, host, keyID, req, ext, timeout, nil)
	if err != nil {
		return nil, err
	}
	return resultOf(r)
}

func resultOf(r agentproto.Result) (*live.Result, error) {
	res := &live.Result{Output: r.Output, ExitCode: r.ExitCode}
	switch {
	case r.Refused:
		res.ExitCode = 2
		return res, fmt.Errorf("%w: %s", live.ErrRefused, r.Error)
	case !r.OK:
		return res, fmt.Errorf("agent: %s", r.Error)
	}
	return res, nil
}

// Evidence runs an evidence tool through the agent, which uploads the
// object straight to the sink with presigned URLs. The server writes the
// .sha256 sidecar and completes the upload; evidence bytes never pass
// through it.
func (h *Hub) Evidence(ctx context.Context, host inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, name string, max int64) (*evidence.Result, error) {
	if h.S3 == nil {
		return nil, errors.New("the agent route stores evidence in an S3 sink only (the agent uploads with presigned URLs)")
	}
	key := strings.TrimSuffix(h.Prefix, "/")
	if key != "" {
		key += "/"
	}
	key += name
	uploadID, err := h.S3.CreateMultipart(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("start evidence upload: %w", err)
	}
	u := &upload{host: host.ID, key: key, uploadID: uploadID, max: max, next: 1, parts: map[int]agentproto.PartRequest{}}
	r, err := h.submit(ctx, host, keyID, req, ext, timeout, u)
	abort := func() { _ = h.S3.AbortMultipart(context.WithoutCancel(ctx), key, uploadID) }
	if err != nil {
		abort()
		return nil, err
	}
	if r.Refused {
		abort()
		_, err := resultOf(r)
		return nil, err
	}
	if r.Evidence == nil {
		abort()
		return nil, fmt.Errorf("agent: %s", r.Error)
	}
	ev := r.Evidence
	// Every part the agent reports must be the part it asked to upload.
	var parts []evidence.CompletedPart
	for i, p := range ev.Parts {
		want, ok := u.parts[p.N]
		if !ok || p.N != i+1 || want.SHA256 != p.SHA256 || want.Size != p.Size || p.ETag == "" {
			abort()
			return nil, fmt.Errorf("agent reported part %d that it did not upload as requested", p.N)
		}
		parts = append(parts, evidence.CompletedPart{N: p.N, ETag: p.ETag, SHA256: p.SHA256})
	}
	if len(parts) == 0 {
		abort()
		return nil, errors.New("agent uploaded nothing")
	}
	if err := h.S3.CompleteMultipart(ctx, key, uploadID, parts); err != nil {
		abort()
		return nil, fmt.Errorf("complete evidence upload: %w", err)
	}
	res := &evidence.Result{URI: "s3://" + h.S3.Bucket + "/" + key, SHA256: ev.SHA256, Bytes: ev.Bytes, Summary: ev.Summary, Complete: ev.Complete, Problem: ev.Note}
	side := ev.SHA256 + "  " + baseName(key) + "\n"
	if !ev.Complete {
		side += "# INCOMPLETE: " + ev.Note + "\n"
	}
	side += "# uploaded by the host's check-in agent; S3 verified each part's SHA-256\n"
	if err := h.S3.PutSmall(ctx, key+".sha256", []byte(side)); err != nil {
		return res, fmt.Errorf("store evidence checksum: %w", err)
	}
	return res, nil
}

func baseName(k string) string {
	if i := strings.LastIndexByte(k, '/'); i >= 0 {
		return k[i+1:]
	}
	return k
}

// ------------------------------------------------------------ HTTP

// TLSConfig is the agent listener's TLS configuration: TLS 1.3, client
// certificates from the agent CA verified when given (enrolment has none).
func (h *Hub) TLSConfig(cert tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(h.CA.Cert)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
	}
}

// Handler returns the agent API.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", h.enroll)
	mux.HandleFunc("POST /v1/renew", h.authed(h.renew))
	mux.HandleFunc("GET /v1/tasks", h.authed(h.poll))
	mux.HandleFunc("POST /v1/heartbeat", h.authed(h.heartbeat))
	mux.HandleFunc("POST /v1/results/{id}", h.authed(h.result))
	mux.HandleFunc("POST /v1/uploads/{id}/parts", h.authed(h.part))
	return mux
}

type caller struct {
	agent  store.Agent
	serial string
}

func (h *Hub) authed(next func(http.ResponseWriter, *http.Request, caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		id, host, err := agentca.Identify(cert)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		a, err := h.Store.CheckAgent(r.Context(), id, agentca.Serial(cert))
		if err != nil || a.Host != host {
			h.audit(r.Context(), host, "agent_auth", "deny", "agent certificate refused: "+errString(err))
			http.Error(w, "agent not enrolled, revoked, or certificate replaced", http.StatusForbidden)
			return
		}
		next(w, r, caller{agent: a, serial: agentca.Serial(cert)})
	}
}

func errString(err error) string {
	if err == nil {
		return "host mismatch"
	}
	return err.Error()
}

func readJSON(r *http.Request, max int64, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > max {
		return errors.New("request too large")
	}
	return protocol.DecodeStrict(b, v)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Hub) enroll(w http.ResponseWriter, r *http.Request) {
	var e agentproto.Enroll
	if err := readJSON(r, 64<<10, &e); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !agentproto.ValidHostID(e.Host) || len(e.Token) > 128 {
		http.Error(w, "invalid host or token", http.StatusBadRequest)
		return
	}
	identity := "none"
	switch {
	case e.Identity != nil && h.Identity != nil:
		label, err := h.Identity(e.Host, e.Identity)
		if err != nil {
			h.audit(r.Context(), e.Host, "agent_enroll", "deny", "identity: "+err.Error())
			http.Error(w, "identity document refused", http.StatusForbidden)
			return
		}
		identity = label
	case h.RequireIdentity:
		h.audit(r.Context(), e.Host, "agent_enroll", "deny", "no verifiable identity document")
		http.Error(w, "this server requires a cloud identity document", http.StatusForbidden)
		return
	}
	id := agentproto.NewID("agt_")
	cert, certPEM, err := h.CA.SignClient([]byte(e.CSR), id, e.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.Store.Enroll(r.Context(), e.Token, e.Host, store.Agent{ID: id, Identity: identity, Serial: agentca.Serial(cert), NotAfter: cert.NotAfter}); err != nil {
		h.audit(r.Context(), e.Host, "agent_enroll", "deny", err.Error())
		http.Error(w, "enrolment refused", http.StatusForbidden)
		return
	}
	pub, err := agentproto.MarshalPublicKey(h.Signer.Public())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.audit(r.Context(), e.Host, "agent_enroll", "allow", "agent "+id+" enrolled, identity "+identity+", version "+e.Version)
	writeJSON(w, agentproto.Enrolled{AgentID: id, Cert: string(certPEM), CA: string(h.CA.PEM), TaskKey: string(pub)})
}

func (h *Hub) renew(w http.ResponseWriter, r *http.Request, c caller) {
	var req agentproto.Renew
	if err := readJSON(r, 16<<10, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cert, certPEM, err := h.CA.SignClient([]byte(req.CSR), c.agent.ID, c.agent.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.Store.RotateAgentCert(r.Context(), c.agent.ID, c.serial, agentca.Serial(cert), cert.NotAfter); err != nil {
		http.Error(w, "renewal refused", http.StatusForbidden)
		return
	}
	writeJSON(w, agentproto.Enrolled{AgentID: c.agent.ID, Cert: string(certPEM), CA: string(h.CA.PEM)})
}

// WatchSilence records "agent_silent" in the audit log when an enrolled
// agent has not been seen for after, and "agent_back" when it returns;
// the alerts watcher turns both into notifications.
func (h *Hub) WatchSilence(ctx context.Context, after, every time.Duration) {
	silent := map[string]bool{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		h.checkSilence(ctx, after, silent)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *Hub) checkSilence(ctx context.Context, after time.Duration, silent map[string]bool) {
	as, err := h.Store.ListAgents(ctx)
	if err != nil {
		h.Log.Error("agent silence check", "err", err)
		return
	}
	now := h.now()
	for _, a := range as {
		if !a.Revoked.IsZero() || a.Stopped {
			delete(silent, a.Host)
			continue
		}
		last := a.LastSeen
		if last.IsZero() {
			last = a.Enrolled
		}
		quiet := now.Sub(last) > after
		switch {
		case quiet && !silent[a.Host]:
			silent[a.Host] = true
			h.audit(ctx, a.Host, "agent_silent", "alert", "no check-in since "+last.UTC().Format(time.RFC3339))
		case !quiet && silent[a.Host]:
			delete(silent, a.Host)
			h.audit(ctx, a.Host, "agent_back", "info", "checking in again")
		}
	}
}

// kickLocked wakes the host's open long-poll. h.mu must be held.
func (h *Hub) kickLocked(host string) {
	if w, ok := h.wake[host]; ok {
		close(w)
		delete(h.wake, host)
	}
}

// Revoke revokes the host's agent and ends its open long-poll at once:
// the agent's next request is refused and it exits.
func (h *Hub) Revoke(ctx context.Context, host, by string) error {
	if err := h.Store.RevokeAgent(ctx, host, by); err != nil {
		return err
	}
	h.audit(ctx, host, "agent_revoke", "admin", "revoked by "+by)
	h.mu.Lock()
	h.init()
	h.kickLocked(host)
	h.mu.Unlock()
	return nil
}

// Stop sets or clears the server kill switch for the host's agent; a stop
// reaches an agent waiting in a long-poll at once.
func (h *Hub) Stop(ctx context.Context, host, by string, stop bool) error {
	if err := h.Store.SetAgentStopped(ctx, host, stop); err != nil {
		return err
	}
	what := "agent_start"
	if stop {
		what = "agent_stop"
	}
	h.audit(ctx, host, what, "admin", "by "+by)
	h.mu.Lock()
	h.init()
	h.kickLocked(host)
	h.mu.Unlock()
	return nil
}

func (h *Hub) poll(w http.ResponseWriter, r *http.Request, c caller) {
	_ = h.Store.Seen(r.Context(), c.agent.ID)
	if c.agent.Stopped {
		writeJSON(w, agentproto.Poll{Stop: true})
		return
	}
	wait := PollWait
	if s, err := strconv.Atoi(r.URL.Query().Get("wait")); err == nil && s >= 0 && time.Duration(s)*time.Second < wait {
		wait = time.Duration(s) * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		h.mu.Lock()
		h.init()
		var out []agentproto.Signed
		now := h.now()
		for _, p := range h.queues[c.agent.Host] {
			if !p.claimed && now.Unix() < p.task.Expires {
				p.claimed = true
				out = append(out, p.signed)
			}
		}
		var wake chan struct{}
		if len(out) == 0 {
			wake = h.wake[c.agent.Host]
			if wake == nil {
				wake = make(chan struct{})
				h.wake[c.agent.Host] = wake
			}
		}
		h.mu.Unlock()
		if len(out) > 0 {
			writeJSON(w, agentproto.Poll{Tasks: out})
			return
		}
		// Revoke and Stop write the store, then kick. Reading the store
		// after the wake channel is registered closes the gap where a kick
		// lands before this poll is waiting.
		a, err := h.Store.GetAgent(r.Context(), c.agent.ID)
		switch {
		case err != nil || !a.Revoked.IsZero():
			http.Error(w, "agent revoked", http.StatusForbidden)
			return
		case a.Stopped:
			writeJSON(w, agentproto.Poll{Stop: true})
			return
		}
		select {
		case <-wake:
		case <-timer.C:
			_ = h.Store.Seen(r.Context(), c.agent.ID)
			writeJSON(w, agentproto.Poll{})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (h *Hub) heartbeat(w http.ResponseWriter, r *http.Request, c caller) {
	var hb agentproto.Heartbeat
	if err := readJSON(r, 1<<20, &hb); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if c.agent.PolicyHash != "" && hb.PolicyHash != c.agent.PolicyHash {
		h.audit(r.Context(), c.agent.Host, "agent_policy_changed", "info",
			fmt.Sprintf("local policy hash %s -> %s (incident=%v memory=%v journal=%v)", c.agent.PolicyHash, hb.PolicyHash, hb.Incident, hb.Memory, hb.Journal))
	}
	raw, _ := json.Marshal(hb)
	inventory := hb.Overview + "\n--- listening ports\n" + hb.Ports
	if err := h.Store.RecordHeartbeat(r.Context(), c.agent.ID, hb.Version, hb.PolicyHash, string(raw), inventory); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	iv := h.Heartbeat
	if iv == 0 {
		iv = DefaultHeartbeat
	}
	reply := agentproto.HeartbeatReply{IntervalSec: int(iv / time.Second), Stop: c.agent.Stopped}
	if o, ok := h.Updates[hb.Platform]; ok && strings.TrimPrefix(o.Version, "v") != strings.TrimPrefix(hb.Version, "v") {
		reply.Update = &o
	}
	writeJSON(w, reply)
}

func (h *Hub) result(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	var res agentproto.Result
	if err := readJSON(r, agentproto.MaxResultText+(256<<10), &res); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	h.init()
	p := h.byID[id]
	ok := p != nil && p.task.Host == c.agent.Host && p.claimed && res.TaskID == id
	h.mu.Unlock()
	if !ok {
		http.Error(w, "no such task for this agent", http.StatusNotFound)
		return
	}
	if len(res.Output) > agentproto.MaxResultText {
		res.Output = res.Output[:agentproto.MaxResultText]
	}
	select {
	case p.done <- res:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) part(w http.ResponseWriter, r *http.Request, c caller) {
	id := r.PathValue("id")
	var pr agentproto.PartRequest
	if err := readJSON(r, 4096, &pr); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum, err := base64.StdEncoding.DecodeString(pr.SHA256)
	h.mu.Lock()
	h.init()
	u := h.uploads[id]
	p := h.byID[id]
	var refuse string
	switch {
	case u == nil || p == nil || u.host != c.agent.Host || !p.claimed:
		refuse = "no upload for this task and agent"
	case err != nil || len(sum) != 32:
		refuse = "part checksum must be a base64 SHA-256"
	case pr.N != u.next || pr.N > maxParts:
		refuse = fmt.Sprintf("parts go in order: expected part %d", u.next)
	case pr.Size <= 0 || pr.Size > agentproto.PartSize:
		refuse = "part size out of range"
	case u.total+pr.Size > u.max:
		refuse = fmt.Sprintf("evidence exceeds %d bytes", u.max)
	}
	if refuse == "" {
		u.parts[pr.N] = pr
		u.next++
		u.total += pr.Size
	}
	var key, uploadID string
	if u != nil {
		key, uploadID = u.key, u.uploadID
	}
	h.mu.Unlock()
	if refuse != "" {
		http.Error(w, refuse, http.StatusForbidden)
		return
	}
	url, hdr, err := h.S3.PresignPart(r.Context(), key, uploadID, pr.N, pr.SHA256, presignTTL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, agentproto.PartURL{URL: url, Headers: hdr})
}
