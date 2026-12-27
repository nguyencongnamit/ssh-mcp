package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestJoinTokenSingleUseAndHostBound(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	tok, err := s.CreateJoinToken(ctx, "web-1", "admin", time.Hour)
	if err != nil || !strings.HasPrefix(tok, "smja_") {
		t.Fatal(tok, err)
	}
	a := Agent{ID: "agt_aaaaaaaa", Identity: "none", Serial: "01", NotAfter: time.Now().Add(time.Hour)}
	if err := s.Enroll(ctx, tok, "web-2", a); !errors.Is(err, ErrJoinToken) {
		t.Fatalf("other host: %v", err)
	}
	if err := s.Enroll(ctx, "smja_wrong", "web-1", a); !errors.Is(err, ErrJoinToken) {
		t.Fatalf("wrong token: %v", err)
	}
	if err := s.Enroll(ctx, tok, "web-1", a); err != nil {
		t.Fatal(err)
	}
	a2 := a
	a2.ID = "agt_bbbbbbbb"
	if err := s.Enroll(ctx, tok, "web-1", a2); !errors.Is(err, ErrJoinToken) {
		t.Fatalf("reused token: %v", err)
	}
	// A second token cannot take over an enrolled host until it is revoked.
	tok2, _ := s.CreateJoinToken(ctx, "web-1", "admin", time.Hour)
	if err := s.Enroll(ctx, tok2, "web-1", a2); err == nil {
		t.Fatal("second agent enrolled over a live one")
	}
	if _, err := s.CheckAgent(ctx, a.ID, "01"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAgent(ctx, a.ID, "02"); err == nil {
		t.Fatal("old/foreign serial accepted")
	}
	if err := s.RevokeAgent(ctx, "web-1", "console:admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAgent(ctx, a.ID, "01"); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("revoked agent: %v", err)
	}
	if err := s.RotateAgentCert(ctx, a.ID, "01", "03", time.Now()); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("revoked rotation: %v", err)
	}
	tok3, _ := s.CreateJoinToken(ctx, "web-1", "admin", time.Hour)
	if err := s.Enroll(ctx, tok3, "web-1", a2); err != nil {
		t.Fatalf("re-enrol after revoke: %v", err)
	}
	if _, err := s.CreateJoinToken(ctx, "web-1", "admin", 48*time.Hour); err == nil {
		t.Fatal("long-lived join token accepted")
	}
}

func TestJoinTokenExpires(t *testing.T) {
	s := openTest(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	tok, _ := s.CreateJoinToken(context.Background(), "web-1", "admin", time.Minute)
	now = now.Add(2 * time.Minute)
	if err := s.Enroll(context.Background(), tok, "web-1", Agent{ID: "agt_aaaaaaaa", Serial: "01"}); !errors.Is(err, ErrJoinToken) {
		t.Fatalf("expired token: %v", err)
	}
}

func TestHeartbeatBaselines(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	tok, _ := s.CreateJoinToken(ctx, "web-1", "admin", time.Hour)
	_ = s.Enroll(ctx, tok, "web-1", Agent{ID: "agt_aaaaaaaa", Serial: "01"})
	for i, inv := range []string{"a", "a", "b", "b", "a"} {
		if err := s.RecordHeartbeat(ctx, "agt_aaaaaaaa", "v1", "ph", "{}", inv); err != nil {
			t.Fatal(i, err)
		}
	}
	b, _ := s.Baselines(ctx, "web-1")
	if len(b) != 3 || b[0].Content != "a" || b[1].Content != "b" || b[2].Content != "a" {
		t.Fatalf("baselines %+v", b)
	}
	for i := 0; i < MaxBaselines+5; i++ {
		_ = s.RecordHeartbeat(ctx, "agt_aaaaaaaa", "v1", "ph", "{}", strings.Repeat("x", i+1))
	}
	if b, _ = s.Baselines(ctx, "web-1"); len(b) != MaxBaselines {
		t.Fatalf("%d baselines kept", len(b))
	}
	a, _ := s.AgentForHost(ctx, "web-1")
	if a.LastSeen.IsZero() || a.Version != "v1" {
		t.Fatalf("%+v", a)
	}
	if err := s.SetAgentStopped(ctx, "web-1", true); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.AgentForHost(ctx, "web-1"); !a.Stopped {
		t.Fatal("not stopped")
	}
}
