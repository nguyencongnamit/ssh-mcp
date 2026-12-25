package agenthub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentca"
	"github.com/nguyencongnamit/ssh-mcp/internal/agenthub"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

// fakeExec answers like the helper would, recording what it was asked.
type fakeExec struct {
	mu    sync.Mutex
	tasks []string
	evid  []byte
}

func (f *fakeExec) RunText(_ context.Context, t *agentproto.Task) (string, error) {
	f.mu.Lock()
	f.tasks = append(f.tasks, t.Tool)
	f.mu.Unlock()
	if t.Tool == protocol.ToolReadFile {
		return "", fmt.Errorf("%w: path not allowed", protocol.ErrInvalid)
	}
	return "ran " + t.Tool + " " + string(t.Args), nil
}

func (f *fakeExec) RunStream(_ context.Context, t *agentproto.Task, w io.Writer) error {
	fw := &protocol.FrameWriter{W: w}
	if _, err := fw.Write(f.evid); err != nil {
		return err
	}
	sum := sha256.Sum256(f.evid)
	return fw.Close(protocol.Trailer{SHA256: fmt.Sprintf("%x", sum), Bytes: int64(len(f.evid))})
}

func (f *fakeExec) Inventory(context.Context) (string, string) {
	return "hostname: web-1", "tcp LISTEN 0.0.0.0:22"
}

type bed struct {
	t     *testing.T
	hub   *agenthub.Hub
	st    *store.Store
	cfg   *agent.Config
	exec  *fakeExec
	s3    *fakeS3
	host  inventory.Host
	srv   *httptest.Server
	agent *agent.Agent
	done  chan error
}

func newBed(t *testing.T) *bed {
	t.Helper()
	dir := t.TempDir()
	acs, err := agentca.Generate(filepath.Join(dir, "agent-ca.key"), filepath.Join(dir, "agent-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.GenerateFile(filepath.Join(dir, "ssh-ca")); err != nil {
		t.Fatal(err)
	}
	sshCA, _ := ca.LoadFile(filepath.Join(dir, "ssh-ca"))
	sshCA.Paths = `{"allow":["/var/log/"]}`
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	s3 := newFakeS3(t)
	hub := &agenthub.Hub{CA: acs, SSHCA: sshCA, Signer: signer, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Timeout: 10 * time.Second, S3: s3.client(), Prefix: "ssh-mcp"}
	certPEM, keyPEM, _ := acs.IssueServer([]string{"127.0.0.1"}, time.Hour)
	tc, _ := tls.X509KeyPair(certPEM, keyPEM)
	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = hub.TLSConfig(tc)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	sd := filepath.Join(dir, "state")
	_ = os.Mkdir(sd, 0o700)
	tok, _ := st.CreateJoinToken(context.Background(), "web-1", "test", time.Hour)
	_ = os.WriteFile(filepath.Join(sd, "join-token"), []byte(tok), 0o600)
	cfg := &agent.Config{Server: srv.URL, ServerCA: filepath.Join(dir, "agent-ca.pem"), Host: "web-1", StateDir: sd,
		IncidentMode: true, UploadCA: s3.caFile, DisableFile: filepath.Join(dir, "agent.disabled")}
	if err := cfg.Defaults(); err != nil {
		t.Fatal(err)
	}
	return &bed{t: t, hub: hub, st: st, cfg: cfg, exec: &fakeExec{}, s3: s3, host: inventory.Host{ID: "web-1"}, srv: srv}
}

func (b *bed) start() {
	b.t.Helper()
	b.agent = &agent.Agent{Cfg: b.cfg, ConfigRaw: []byte("{}"), Exec: b.exec, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := b.agent.Start(context.Background()); err != nil {
		b.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.done = make(chan error, 1)
	go func() { b.done <- b.agent.Run(ctx) }()
	b.t.Cleanup(cancel)
	// Wait until the agent has checked in.
	for i := 0; i < 200 && !b.hub.Status(context.Background(), "web-1").Online; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTaskRoundTrip(t *testing.T) {
	b := newBed(t)
	b.start()
	if _, err := os.Stat(filepath.Join(b.cfg.StateDir, "join-token")); !os.IsNotExist(err) {
		t.Fatal("join token not removed after enrolment")
	}
	res, err := b.hub.Exec(context.Background(), b.host, "k1", protocol.Request{Tool: "ps", Args: json.RawMessage(`{"sort":"cpu"}`)})
	if err != nil || res.Output != `ran ps {"sort":"cpu"}` {
		t.Fatalf("%v %+v", err, res)
	}
	// A helper refusal is a refusal on this route too.
	_, err = b.hub.Exec(context.Background(), b.host, "k1", protocol.Request{Tool: "read_file", Args: json.RawMessage(`{"path":"/etc/shadow"}`)})
	if !errors.Is(err, live.ErrRefused) {
		t.Fatalf("refusal: %v", err)
	}
	a, _ := b.st.AgentForHost(context.Background(), "web-1")
	if a.Version == "" || a.Heartbeat == "" {
		t.Fatalf("no heartbeat recorded: %+v", a)
	}
	bl, _ := b.st.Baselines(context.Background(), "web-1")
	if len(bl) != 1 || !strings.Contains(bl[0].Content, "tcp LISTEN") {
		t.Fatalf("baseline %+v", bl)
	}
}

func TestOfflineAndRevokedAndStopped(t *testing.T) {
	b := newBed(t)
	// Never enrolled: offline at once, no hang.
	start := time.Now()
	_, err := b.hub.Exec(context.Background(), b.host, "k1", protocol.Request{Tool: "ps"})
	if !errors.Is(err, agenthub.ErrOffline) || time.Since(start) > time.Second {
		t.Fatalf("not enrolled: %v", err)
	}
	b.start()
	// Revoked: the next request is refused and the agent stops.
	if err := b.hub.Revoke(context.Background(), "web-1", "test"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-b.done:
		if !errors.Is(err, agent.ErrRevoked) {
			t.Fatalf("revoked agent: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoked agent kept running")
	}
	if _, err := b.hub.Exec(context.Background(), b.host, "k1", protocol.Request{Tool: "ps"}); !errors.Is(err, agenthub.ErrOffline) {
		t.Fatalf("revoked host: %v", err)
	}
}

func TestKillSwitches(t *testing.T) {
	b := newBed(t)
	b.start()
	if err := b.hub.Stop(context.Background(), "web-1", "test", true); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-b.done:
		if !errors.Is(err, agent.ErrStopped) {
			t.Fatalf("stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server kill switch ignored")
	}
	if _, err := b.hub.Exec(context.Background(), b.host, "k1", protocol.Request{Tool: "ps"}); !errors.Is(err, agenthub.ErrOffline) {
		t.Fatalf("stopped host: %v", err)
	}
	// Local kill switch: the agent will not start.
	_ = b.st.SetAgentStopped(context.Background(), "web-1", false)
	_ = os.WriteFile(b.cfg.DisableFile, nil, 0o600)
	a := &agent.Agent{Cfg: b.cfg, Exec: b.exec, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := a.Start(context.Background()); !errors.Is(err, agent.ErrDisabled) {
		t.Fatalf("local kill switch: %v", err)
	}
}

func TestEvidenceGoesStraightToTheSink(t *testing.T) {
	b := newBed(t)
	b.exec.evid = make([]byte, agentproto.PartSize+12345) // two parts
	for i := range b.exec.evid {
		b.exec.evid[i] = byte(i)
	}
	b.start()
	name := "web-1/20261225T000000Z-7-memory_capture.lime.snappy"
	res, err := b.hub.Evidence(context.Background(), b.host, "k1", protocol.Request{Tool: protocol.ToolMemoryCapture, Args: json.RawMessage(`{"reason":"INC-1 test"}`)},
		nil, 30*time.Second, name, protocol.MaxMemoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b.exec.evid)
	if !res.Complete || res.SHA256 != fmt.Sprintf("%x", sum) || res.Bytes != int64(len(b.exec.evid)) {
		t.Fatalf("%+v", res)
	}
	obj := b.s3.object("ssh-mcp/" + name)
	if len(obj) != len(b.exec.evid) || sha256.Sum256(obj) != sum {
		t.Fatal("object in the sink differs")
	}
	if side := string(b.s3.object("ssh-mcp/" + name + ".sha256")); !strings.HasPrefix(side, res.SHA256) {
		t.Fatalf("sidecar %q", side)
	}
	if b.s3.parts() != 2 {
		t.Fatalf("%d parts", b.s3.parts())
	}
}

// Requests an agent can make with its own valid certificate, but that
// the server must refuse.
func TestUploadScoping(t *testing.T) {
	b := newBed(t)
	b.start()
	client := &agent.Client{Cfg: b.cfg}
	st, key, _ := b.cfg.LoadState()
	_ = client.SetIdentity([]byte(st.Cert), key)
	sum := sha256.Sum256([]byte("x"))
	pr := agentproto.PartRequest{N: 1, SHA256: base64.StdEncoding.EncodeToString(sum[:]), Size: 1}
	if _, err := client.PartURL(context.Background(), "tsk_doesnotexist", pr); err == nil {
		t.Error("part URL for a task that does not exist")
	}
	// Results for tasks that are not this agent's are refused.
	if err := client.Report(context.Background(), agentproto.Result{TaskID: "tsk_doesnotexist", OK: true}); err == nil {
		t.Error("result for unknown task accepted")
	}
}

// A forged task (wrong key) put in front of the agent is never run.
func TestForgedTaskNeverRuns(t *testing.T) {
	b := newBed(t)
	b.start()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	b.hub.Signer = other // a server key the agent does not trust
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := b.hub.Exec(ctx, b.host, "k1", protocol.Request{Tool: "ps"})
	if err == nil {
		t.Fatal("forged task produced a result")
	}
	b.exec.mu.Lock()
	defer b.exec.mu.Unlock()
	if len(b.exec.tasks) != 0 {
		t.Fatalf("forged task ran: %v", b.exec.tasks)
	}
}

func TestSilenceIsAudited(t *testing.T) {
	b := newBed(t)
	var mu sync.Mutex
	var events []string
	b.hub.Audit = func(_ context.Context, host, tool, decision, reason string) {
		mu.Lock()
		events = append(events, tool+" "+host)
		mu.Unlock()
	}
	var skew atomic.Int64
	b.hub.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	b.start()
	skew.Store(int64(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.hub.WatchSilence(ctx, 15*time.Minute, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	skew.Store(0) // the agent's polls are recent again
	time.Sleep(100 * time.Millisecond)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	var got []string
	for _, e := range events {
		if strings.HasPrefix(e, "agent_silent") || strings.HasPrefix(e, "agent_back") {
			got = append(got, e)
		}
	}
	if len(got) != 2 || got[0] != "agent_silent web-1" || got[1] != "agent_back web-1" {
		t.Fatalf("events %v", events)
	}
}
