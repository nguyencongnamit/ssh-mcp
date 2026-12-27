package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentca"
	"github.com/nguyencongnamit/ssh-mcp/internal/agenthub"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/cloudid"
	"github.com/nguyencongnamit/ssh-mcp/internal/config"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
)

// agentCommand runs "ssh-mcp agent ...".
func agentCommand(sub string, rest []string) error {
	var host, reason string
	var ttl time.Duration
	flags := func(fs *flag.FlagSet) {
		switch sub {
		case "token", "revoke", "stop", "start", "baseline":
			fs.StringVar(&host, "host", "", "inventory host ID")
		}
		if sub == "token" {
			fs.DurationVar(&ttl, "ttl", time.Hour, "join token lifetime (max 24h)")
		}
		if sub == "revoke" || sub == "stop" {
			fs.StringVar(&reason, "reason", "", "why (recorded in the audit log)")
		}
	}
	cfg, err := loadConfig("agent "+sub, rest, flags)
	if err != nil {
		return err
	}
	if cfg.Agents == nil {
		return errors.New("agents: is not configured")
	}
	if sub != "ca-init" && sub != "list" && host == "" {
		return errors.New("-host is required")
	}
	ctx := context.Background()
	switch sub {
	case "ca-init":
		return agentCAInit(cfg.Agents)
	case "token":
		return withStore(cfg, func(st *store.Store) error {
			tok, err := st.CreateJoinToken(ctx, host, cliUser(), ttl)
			if err != nil {
				return err
			}
			if err := cliAudit(st, "agent_join_token", host, "ttl "+ttl.String()); err != nil {
				return err
			}
			fmt.Println(tok)
			fmt.Fprintf(os.Stderr, "Single use, for host %s only, valid %s. Put it in the agent's state directory as join-token (0600, owned by the agent user).\n", host, ttl)
			return nil
		})
	case "list":
		return withStore(cfg, func(st *store.Store) error {
			as, err := st.ListAgents(ctx)
			if err != nil {
				return err
			}
			for _, a := range as {
				state := "active"
				switch {
				case !a.Revoked.IsZero():
					state = "revoked"
				case a.Stopped:
					state = "stopped"
				}
				seen := "never"
				if !a.LastSeen.IsZero() {
					seen = a.LastSeen.UTC().Format(time.RFC3339)
				}
				fmt.Printf("%-22s %-8s last_seen=%-20s version=%-10s identity=%s policy=%s\n", a.Host, state, seen, a.Version, a.Identity, a.PolicyHash)
			}
			return nil
		})
	case "revoke":
		return withStore(cfg, func(st *store.Store) error {
			if err := st.RevokeAgent(ctx, host, "cli:"+cliUser()); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "Revoked: the agent's next request is refused (within 30 s) and it exits. Enrol again with a new join token.")
			return cliAudit(st, "agent_revoke", host, reason)
		})
	case "stop", "start":
		return withStore(cfg, func(st *store.Store) error {
			if err := st.SetAgentStopped(ctx, host, sub == "stop"); err != nil {
				return err
			}
			return cliAudit(st, "agent_"+sub, host, reason)
		})
	case "baseline":
		return withStore(cfg, func(st *store.Store) error {
			bs, err := st.Baselines(ctx, host)
			if err != nil {
				return err
			}
			for _, b := range bs {
				fmt.Printf("=== %s %s\n%s\n", b.At.UTC().Format(time.RFC3339), b.Hash, b.Content)
			}
			return nil
		})
	}
	return errors.New("usage: ssh-mcp agent ca-init|token|list|revoke|stop|start|baseline")
}

func cliUser() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}

// agentCAInit creates the agent CA and, when task_key is a file, the task
// signing key. It never overwrites.
func agentCAInit(a *config.Agents) error {
	if _, err := agentca.Generate(a.CAKey, a.CACert); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Agent CA written: %s (key), %s (certificate: ship it to agents as server_ca).\n", a.CAKey, a.CACert)
	if a.TaskKey == "" {
		fmt.Fprintln(os.Stderr, "Tasks are signed by task_kms.")
		return nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.TaskKey, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	fmt.Fprintf(os.Stderr, "Task signing key written: %s.\n", a.TaskKey)
	return f.Close()
}

func loadTaskSigner(ctx context.Context, a *config.Agents) (crypto.Signer, error) {
	if a.TaskKMS != nil {
		return ca.NewKMSSigner(ctx, *a.TaskKMS)
	}
	fi, err := os.Stat(a.TaskKey)
	if err != nil {
		return nil, fmt.Errorf("agents.task_key: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("agents.task_key %s is readable by group or others", a.TaskKey)
	}
	b, err := os.ReadFile(a.TaskKey)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("agents.task_key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("agents.task_key: %w", err)
	}
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return k, nil
	case *ecdsa.PrivateKey:
		return k, nil
	}
	return nil, errors.New("agents.task_key must be Ed25519 or ECDSA P-256")
}

// startAgents builds the hub and serves the agent listener until ctx ends.
func startAgents(ctx context.Context, cfg *config.Config, hub *agenthub.Hub, log *slog.Logger) (*http.Server, error) {
	a := cfg.Agents
	authority, err := agentca.Load(a.CAKey, a.CACert)
	if err != nil {
		return nil, fmt.Errorf("agent CA: %w", err)
	}
	signer, err := loadTaskSigner(ctx, a)
	if err != nil {
		return nil, err
	}
	hub.CA, hub.Signer = authority, signer
	if len(a.Updates) > 0 {
		hub.Updates = map[string]agentproto.UpdateOffer{}
		for _, u := range a.Updates {
			hub.Updates[u.Platform] = agentproto.UpdateOffer{Version: u.Version, URL: u.URL, SHA256: u.SHA256, Sig: u.Sig}
		}
	}
	hub.Heartbeat = time.Duration(a.HeartbeatMinutes) * time.Minute
	hub.RequireIdentity = a.RequireIdentity
	var ids cloudid.Verifiers
	if a.EC2IdentityCerts != "" {
		v, err := cloudid.LoadEC2Verifier(a.EC2IdentityCerts, a.EC2Accounts)
		if err != nil {
			return nil, fmt.Errorf("agents.ec2_identity_certs: %w", err)
		}
		ids.EC2 = v
	}
	if a.GCPAudience != "" {
		v, err := cloudid.LoadGCPVerifier(a.GCPAudience, a.GCPProjects, a.GCPJWKSFile)
		if err != nil {
			return nil, fmt.Errorf("agents.gcp_audience: %w", err)
		}
		ids.GCP = v
	}
	if ids.EC2 != nil || ids.GCP != nil {
		hub.Identity = identityCheck(ids, a.RequireIdentity)
	}
	if a.EvidenceS3 != nil {
		s3, err := a.EvidenceS3.Native()
		if err != nil {
			return nil, err
		}
		hub.S3, hub.Prefix = s3, a.EvidenceS3.Prefix
	}
	// The listener's certificate comes from the agent CA, renewed in
	// memory a week before it ends.
	var mu sync.Mutex
	var cur *tls.Certificate
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if cur != nil && time.Until(cur.Leaf.NotAfter) > 7*24*time.Hour {
			return cur, nil
		}
		certPEM, keyPEM, err := authority.IssueServer(a.ServerNames, 30*24*time.Hour)
		if err != nil {
			return nil, err
		}
		tc, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		tc.Leaf, _ = x509.ParseCertificate(tc.Certificate[0])
		cur = &tc
		return cur, nil
	}
	first, err := get(nil)
	if err != nil {
		return nil, err
	}
	tcfg := hub.TLSConfig(*first)
	tcfg.Certificates = nil
	tcfg.GetCertificate = get
	hs := &http.Server{Addr: a.Listen, Handler: hub.Handler(), TLSConfig: tcfg,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		hs.Close() //nolint:errcheck
	}()
	go func() {
		log.Info("agent listener", "addr", a.Listen, "names", a.ServerNames, "identity_required", a.RequireIdentity)
		if err := hs.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("agent listener stopped", "err", err)
		}
	}()
	if a.SilentAfterMinutes > 0 {
		go hub.WatchSilence(ctx, time.Duration(a.SilentAfterMinutes)*time.Minute, time.Minute)
	}
	if pub, err := agentproto.MarshalPublicKey(signer.Public()); err == nil {
		log.Info("agent task key", "public", string(pub))
	}
	return hs, nil
}

// agentRelease runs "ssh-mcp agent-release keygen|sign": the offline
// release key. Keep it off the server: whoever holds it can ship code to
// every agent that pins its public key.
func agentRelease(sub string, rest []string) error {
	fs := flag.NewFlagSet("agent-release "+sub, flag.ExitOnError)
	key := fs.String("key", "", "release private key (PKCS#8 PEM)")
	out := fs.String("out", "", "keygen: path for the new private key; the public key goes to <out>.pub")
	ver := fs.String("version", "", "sign: release version, e.g. v0.7.0")
	platform := fs.String("platform", "linux/amd64", "sign: GOOS/GOARCH of the binary")
	file := fs.String("file", "", "sign: the release binary")
	url := fs.String("url", "", "sign: where agents download it (https)")
	fs.Parse(rest) //nolint:errcheck
	switch sub {
	case "keygen":
		if *out == "" {
			return errors.New("-out is required")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(priv)
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
			f.Close()
			return err
		}
		f.Close()
		pder, _ := x509.MarshalPKIXPublicKey(pub)
		if err := os.WriteFile(*out+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Release key: %s (keep offline). Public key for hosts (RELEASE_KEY_FILE): %s.pub\n", *out, *out)
		return nil
	case "sign":
		if *key == "" || *ver == "" || *file == "" || !strings.HasPrefix(*url, "https://") {
			return errors.New("-key, -version, -file and an https -url are required")
		}
		b, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return errors.New("no PEM block in -key")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return errors.New("release key must be Ed25519")
		}
		bin, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(bin)
		h := hex.EncodeToString(sum[:])
		fmt.Printf("    - { platform: %s, version: %s, url: %q, sha256: %s, sig: %q }\n", *platform, *ver, *url, h, agent.SignRelease(priv, *ver, h, *platform))
		fmt.Fprintln(os.Stderr, "Add the line above under agents.updates in the server config and reload.")
		return nil
	}
	return errors.New("usage: ssh-mcp agent-release keygen -out KEY | sign -key KEY -version V -platform OS/ARCH -file BIN -url URL")
}

// identityCheck verifies the kinds the server is set up for. An identity
// of another kind (an agent in "auto" mode on a cloud this server does not
// check) counts as none, unless identities are required.
func identityCheck(ids cloudid.Verifiers, required bool) agenthub.IdentityVerifier {
	return func(host string, id *agentproto.Identity) (string, error) {
		if id == nil {
			return "", errors.New("identity: none presented")
		}
		known := (id.Kind == cloudid.KindEC2 && ids.EC2 != nil) || (id.Kind == cloudid.KindGCP && ids.GCP != nil)
		if !known && !required {
			return "none (unverified " + id.Kind + ")", nil
		}
		return ids.Verify(host, id)
	}
}
