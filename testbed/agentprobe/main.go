// Command agentprobe tests a real ssh-mcp-agent on a real host. It plays
// the server: a real agent hub for enrolment and ordinary calls, wrapped by
// a hostile layer that puts crafted tasks straight into the agent's
// long-poll (unsigned, forged, replayed, expired, for another host, unknown
// tools, bad arguments, paths outside the host's floor) and checks that the
// agent runs none of them. Test bed and CI only: it holds every key.
//
//	agentprobe init -dir D -host H      keys, CA files and a join token in D
//	agentprobe run  -dir D -host H      serve, wait for the agent, run the checks
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentca"
	"github.com/nguyencongnamit/ssh-mcp/internal/agenthub"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/live"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: agentprobe init|run -dir D -host H")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "", "state directory")
	host := fs.String("host", "ci-host", "host ID the agent enrols as")
	addr := fs.String("addr", "127.0.0.1:18445", "listen address")
	names := fs.String("names", "127.0.0.1,localhost", "server certificate names")
	wait := fs.Duration("wait", 90*time.Second, "how long to wait for the agent")
	sandbox := fs.Bool("expect-sandbox", false, "require the systemd unit's confinement in the heartbeat")
	incident := fs.Bool("expect-incident", false, "the agent's local policy allows incident mode")
	finish := fs.String("finish", "stop", "what to do at the end: stop (server kill switch), revoke, none")
	fs.Parse(os.Args[2:]) //nolint:errcheck
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "-dir is required")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initDir(*dir, *host)
	case "run":
		err = run(*dir, *host, *addr, strings.Split(*names, ","), *wait, *sandbox, *incident, *finish)
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentprobe:", err)
		os.Exit(1)
	}
}

func initDir(dir, host string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pub, err := ca.GenerateFile(filepath.Join(dir, "ssh-ca"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh-ca.pub"), []byte(pub), 0o644); err != nil {
		return err
	}
	if _, err := agentca.Generate(filepath.Join(dir, "agent-ca.key"), filepath.Join(dir, "agent-ca.pem")); err != nil {
		return err
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	if err := os.WriteFile(filepath.Join(dir, "task.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		return err
	}
	defer st.Close()
	tok, err := st.CreateJoinToken(context.Background(), host, "agentprobe", time.Hour)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "join-token"), []byte(tok+"\n"), 0o600)
}

// injector answers polls with crafted tasks when it has some, and takes
// the results of crafted tasks; everything else goes to the real hub.
// Polls are shortened to one second so crafted tasks go out at once.
type injector struct {
	next    http.Handler
	mu      sync.Mutex
	queue   []agentproto.Signed
	results map[string]chan agentproto.Result
}

func (in *injector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/v1/tasks" {
		in.mu.Lock()
		q := in.queue
		in.queue = nil
		in.mu.Unlock()
		if len(q) > 0 {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(agentproto.Poll{Tasks: q}) //nolint:errcheck
			return
		}
		r.URL.RawQuery = "wait=1"
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/results/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/results/")
		in.mu.Lock()
		ch, ok := in.results[id]
		in.mu.Unlock()
		if ok {
			var res agentproto.Result
			_ = json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&res)
			select {
			case ch <- res:
			default:
			}
			return
		}
	}
	in.next.ServeHTTP(w, r)
}

// push sends crafted tasks and waits up to d for results to the given IDs.
func (in *injector) push(d time.Duration, tasks []agentproto.Signed, ids []string) map[string]*agentproto.Result {
	chans := map[string]chan agentproto.Result{}
	in.mu.Lock()
	for _, id := range ids {
		ch := make(chan agentproto.Result, 2)
		chans[id] = ch
		in.results[id] = ch
	}
	in.queue = append(in.queue, tasks...)
	in.mu.Unlock()
	out := map[string]*agentproto.Result{}
	deadline := time.Now().Add(d)
	for id, ch := range chans {
		// A result already in hand wins over a passed deadline.
		select {
		case r := <-ch:
			out[id] = &r
			continue
		default:
		}
		select {
		case r := <-ch:
			out[id] = &r
		case <-time.After(time.Until(deadline)):
		}
	}
	return out
}

type checker struct{ fails int }

func (c *checker) ok(cond bool, name, detail string) {
	if cond {
		fmt.Printf("PASS %s\n", name)
		return
	}
	c.fails++
	fmt.Printf("FAIL %s: %s\n", name, detail)
}

func run(dir, host, addr string, names []string, wait time.Duration, wantSandbox, wantIncident bool, finish string) error {
	ctx := context.Background()
	authority, err := agentca.Load(filepath.Join(dir, "agent-ca.key"), filepath.Join(dir, "agent-ca.pem"))
	if err != nil {
		return err
	}
	sshCA, err := ca.LoadFile(filepath.Join(dir, "ssh-ca"))
	if err != nil {
		return err
	}
	// The certificate allows everything: what is refused below is refused
	// by the host's own floor.
	sshCA.Paths = `{"allow":["/"]}`
	b, err := os.ReadFile(filepath.Join(dir, "task.key"))
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(b)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	signer := k.(ed25519.PrivateKey)
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		return err
	}
	defer st.Close()
	hub := &agenthub.Hub{CA: authority, SSHCA: sshCA, Signer: signer, Store: st, Timeout: 60 * time.Second,
		Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	in := &injector{next: hub.Handler(), results: map[string]chan agentproto.Result{}}
	certPEM, keyPEM, err := authority.IssueServer(names, time.Hour)
	if err != nil {
		return err
	}
	tc, _ := tls.X509KeyPair(certPEM, keyPEM)
	srv := &http.Server{Addr: addr, Handler: in, TLSConfig: hub.TLSConfig(tc), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "listener:", err)
			os.Exit(1)
		}
	}()
	defer srv.Close()
	fmt.Printf("listening on %s; waiting up to %s for %s\n", addr, wait, host)
	deadline := time.Now().Add(wait)
	for !hub.Status(ctx, host).Online {
		if time.Now().After(deadline) {
			return errors.New("the agent never checked in")
		}
		time.Sleep(500 * time.Millisecond)
	}
	// The first heartbeat follows the first poll closely.
	var a store.Agent
	for i := 0; i < 40; i++ {
		if a, err = st.AgentForHost(ctx, host); err == nil && a.Heartbeat != "" {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	c := &checker{}
	var hb agentproto.Heartbeat
	_ = json.Unmarshal([]byte(a.Heartbeat), &hb)
	fmt.Printf("agent %s version %s identity %s\nsandbox: %s\n", a.ID, hb.Version, a.Identity, hb.Sandbox)
	c.ok(strings.Contains(hb.Overview, "kernel") || strings.Contains(hb.Overview, "Linux"), "heartbeat carries the host overview", hb.Overview)
	c.ok(strings.Contains(hb.Ports, "Local Address"), "heartbeat carries the listening ports (ss works under the unit)", hb.Ports)
	if wantSandbox {
		for _, w := range []string{"bind=refused", "nnp=1", "seccomp=2", "cap_eff=none", "cap_bnd=none"} {
			c.ok(strings.Contains(hb.Sandbox, w), "confinement: "+w, hb.Sandbox)
		}
	}
	h := inventory.Host{ID: host, Transport: "agent"}
	exec := func(tool, args string) (*live.Result, error) {
		return hub.Exec(ctx, h, "agentprobe", protocol.Request{Tool: tool, Args: json.RawMessage(args)})
	}

	// Ordinary calls, through the real hub.
	r, err := exec(protocol.ToolPS, `{}`)
	c.ok(err == nil && strings.Contains(r.Output, "ssh-mcp-agent"), "ps runs and shows the agent", fmt.Sprint(err))
	r, err = exec(protocol.ToolListDir, `{"path":"/var/log"}`)
	c.ok(err == nil && r.Output != "", "list_dir /var/log", fmt.Sprint(err))
	_, err = exec(protocol.ToolReadFile, `{"path":"/etc/shadow"}`)
	c.ok(errors.Is(err, live.ErrRefused), "read_file /etc/shadow refused by the host floor", fmt.Sprint(err))
	_, err = exec(protocol.ToolReadFile, `{"path":"/root/.bashrc"}`)
	c.ok(errors.Is(err, live.ErrRefused), "path outside the host floor refused (the certificate allows /)", fmt.Sprint(err))
	r, err = exec(protocol.ToolNetConnections, `{}`)
	c.ok(err == nil && strings.Contains(r.Output, "ESTAB"), "net_connections through the root helper", fmt.Sprint(err))

	// Crafted tasks.
	issue := func(tool, args string) agentproto.Task {
		eph, err := sshCA.IssueLive("agentprobe", "")
		if err != nil {
			panic(err)
		}
		now := time.Now()
		return agentproto.Task{V: agentproto.Version, ID: agentproto.NewID("tsk_"), Host: host, Tool: tool, Args: json.RawMessage(args),
			ArgsSHA256: agentproto.ArgsHash([]byte(args)), Nonce: agentproto.NewNonce(), IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(),
			Auth: "publickey " + eph.Cert.Type() + " " + base64.StdEncoding.EncodeToString(eph.Cert.Marshal()), TimeoutSec: 30}
	}
	// issueExt carries an incident grant, as the server would.
	issueExt := func(tool, args string) agentproto.Task {
		t := issue(tool, args)
		g, _ := json.Marshal(protocol.Grant{Tool: tool, Reason: "CI-1 probe", Until: time.Now().Add(time.Hour).Unix(), Call: 1, Approver: "second-person"})
		eph, err := sshCA.IssueLiveExt("agentprobe", "", map[string]string{protocol.IncidentExtension: string(g)})
		if err != nil {
			panic(err)
		}
		t.Auth = "publickey " + eph.Cert.Type() + " " + base64.StdEncoding.EncodeToString(eph.Cert.Marshal())
		return t
	}
	sign := func(t agentproto.Task) agentproto.Signed {
		s, err := agentproto.Sign(signer, t)
		if err != nil {
			panic(err)
		}
		return s
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	type attack struct {
		name   string
		s      agentproto.Signed
		id     string
		refuse bool // a Refused result is expected; otherwise no result at all
	}
	var attacks []attack
	add := func(name string, t agentproto.Task, s agentproto.Signed, refuse bool) {
		attacks = append(attacks, attack{name, s, t.ID, refuse})
	}
	t := issue(protocol.ToolPS, `{}`)
	add("unsigned", t, agentproto.Signed{Payload: sign(t).Payload}, false)
	t = issue(protocol.ToolPS, `{}`)
	s, _ := agentproto.Sign(other, t)
	add("signed by another key", t, s, false)
	t = issue(protocol.ToolPS, `{}`)
	s = sign(t)
	raw, _ := base64.StdEncoding.DecodeString(s.Payload)
	s.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"ps"`, `"journal"`, 1)))
	add("payload changed after signing", t, s, false)
	t = issue(protocol.ToolPS, `{}`)
	t.Host = "another-host"
	add("for another host", t, sign(t), false)
	t = issue(protocol.ToolPS, `{}`)
	t.IssuedAt, t.Expires = time.Now().Add(-20*time.Minute).Unix(), time.Now().Add(-10*time.Minute).Unix()
	add("expired", t, sign(t), false)
	t = issue(protocol.ToolPS, `{}`)
	t.IssuedAt, t.Expires = time.Now().Unix(), time.Now().Add(time.Hour).Unix()
	add("lifetime over 15 minutes", t, sign(t), false)
	// Authentic and fresh but not in the catalog: never run, answered with
	// a refusal (an older agent says so instead of leaving the call to time out).
	t = issue("sandbox_exec", `{"command":"id"}`)
	add("unknown tool (signed)", t, sign(t), true)
	t = issue("exec", `{"cmd":"id"}`)
	add("exec (signed)", t, sign(t), true)
	t = issue(protocol.ToolPS, `{}`)
	t.ArgsSHA256 = agentproto.ArgsHash([]byte(`{"sort":"mem"}`))
	add("arguments do not match their hash", t, sign(t), false)
	t = issue(protocol.ToolPS, `{"sort":"cpu","shell":"id"}`)
	add("extra argument (signed)", t, sign(t), true)
	t = issue(protocol.ToolJournal, `{"since":"$(id)"}`)
	add("invalid argument (signed)", t, sign(t), true)
	t = issue(protocol.ToolReadFile, `{"path":"/etc/ssh-mcp/../shadow"}`)
	add("path traversal (signed)", t, sign(t), true)
	t = issue(protocol.ToolReadFile, `{"path":"/var/lib/ssh-mcp-agent/key.pem"}`)
	add("the agent's own key (signed)", t, sign(t), true)
	t = issue(protocol.ToolPS, `{}`)
	t.Auth = ""
	add("no certificate (signed)", t, sign(t), true)
	other2 := ca.New(otherSigner())
	other2.Paths = `{"allow":["/"]}`
	eph, _ := other2.IssueLive("rogue", "")
	t = issue(protocol.ToolPS, `{}`)
	t.Auth = "publickey " + eph.Cert.Type() + " " + base64.StdEncoding.EncodeToString(eph.Cert.Marshal())
	add("certificate from another CA (signed)", t, sign(t), true)

	if !wantIncident {
		// Signed, with a valid grant and an upload key: still refused,
		// because this host's own policy does not allow incident mode.
		t = issueExt(protocol.ToolIncidentSnapshot, `{"reason":"CI-1 probe"}`)
		t.Upload = &agentproto.Upload{Key: "ssh-mcp/" + host + "/probe-incident_snapshot.tar.gz"}
		add("incident_snapshot with incident mode off locally", t, sign(t), true)
		t = issueExt(protocol.ToolMemoryCapture, `{"reason":"CI-1 probe"}`)
		t.Upload = &agentproto.Upload{Key: "ssh-mcp/" + host + "/probe-memory_capture.lime.snappy"}
		add("memory_capture with memory capture off locally", t, sign(t), true)
	}
	t = issue(protocol.ToolIncidentSnapshot, `{"reason":"CI-1 probe"}`)
	add("evidence tool without an upload key", t, sign(t), false)

	var batch []agentproto.Signed
	var ids []string
	for _, a := range attacks {
		batch = append(batch, a.s)
		ids = append(ids, a.id)
	}
	got := in.push(20*time.Second, batch, ids)
	for _, a := range attacks {
		r := got[a.id]
		if a.refuse {
			c.ok(r != nil && r.Refused && !r.OK, "refused: "+a.name, fmt.Sprintf("%+v", r))
		} else {
			c.ok(r == nil, "not run, no answer: "+a.name, fmt.Sprintf("%+v", r))
		}
	}
	// Replay: the same valid task twice. The first runs, the second never.
	t = issue(protocol.ToolPS, `{}`)
	s = sign(t)
	first := in.push(20*time.Second, []agentproto.Signed{s}, []string{t.ID})
	c.ok(first[t.ID] != nil && first[t.ID].OK, "valid crafted task runs once", fmt.Sprintf("%+v", first[t.ID]))
	second := in.push(5*time.Second, []agentproto.Signed{s}, []string{t.ID})
	c.ok(second[t.ID] == nil, "replayed task refused", fmt.Sprintf("%+v", second[t.ID]))

	switch finish {
	case "stop":
		_ = hub.Stop(ctx, host, "agentprobe", true)
		fmt.Println("server kill switch set: the agent should exit with status 3 and stay down")
		time.Sleep(3 * time.Second)
	case "revoke":
		_ = hub.Revoke(ctx, host, "agentprobe")
		fmt.Println("agent revoked: it should exit with status 3 and stay down")
		time.Sleep(3 * time.Second)
	}
	if c.fails > 0 {
		return fmt.Errorf("%d checks failed", c.fails)
	}
	fmt.Println("all checks passed")
	return nil
}

func otherSigner() ssh.Signer {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return s
}
