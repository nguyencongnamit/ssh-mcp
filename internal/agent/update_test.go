package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		v, cur string
		want   bool
	}{
		{"v0.7.0", "v0.6.9", true}, {"v0.7.0", "v0.7.0", false}, {"v0.6.0", "v0.7.0", false},
		{"v1.0", "v0.99.99", true}, {"v0.7.1", "dev", true}, {"garbage", "v0.1.0", false}, {"v0.7.0-rc1", "v0.6.0", true},
	} {
		if got := newer(c.v, c.cur); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.v, c.cur, got)
		}
	}
}

func offer(t *testing.T, key ed25519.PrivateKey, version, url string, bin []byte, platform string) agentproto.UpdateOffer {
	sum := sha256.Sum256(bin)
	h := hex.EncodeToString(sum[:])
	return agentproto.UpdateOffer{Version: version, URL: url, SHA256: h, Sig: SignRelease(key, version, h, platform)}
}

func TestVerifyOffer(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("\x7fELF new")
	good := offer(t, key, "v0.7.0", "https://releases.example.test/agent", bin, Platform())
	if err := VerifyOffer(pub, good, "v0.6.0"); err != nil {
		t.Fatal(err)
	}
	bad := map[string]agentproto.UpdateOffer{
		"other key":      offer(t, other, "v0.7.0", good.URL, bin, Platform()),
		"other platform": offer(t, key, "v0.7.0", good.URL, bin, "plan9/mips"),
		"downgrade":      offer(t, key, "v0.5.0", good.URL, bin, Platform()),
		"same version":   offer(t, key, "v0.6.0", good.URL, bin, Platform()),
		"http":           offer(t, key, "v0.7.0", "http://releases.example.test/agent", bin, Platform()),
	}
	relabel := good
	relabel.Version = "v0.8.0" // signature was for v0.7.0
	bad["version changed"] = relabel
	swapped := good
	swapped.SHA256 = strings.Repeat("0", 64)
	bad["hash changed"] = swapped
	for name, o := range bad {
		if err := VerifyOffer(pub, o, "v0.6.0"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUpdaterInstallsAndRollsBack(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	newBin := []byte("\x7fELF the new agent")
	served := newBin
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(served) }))
	defer srv.Close()

	setup := func(t *testing.T) (*Updater, string, *Config) {
		dir := t.TempDir()
		cfg := &Config{StateDir: filepath.Join(dir, "state")}
		_ = os.Mkdir(cfg.StateDir, 0o700)
		bin := filepath.Join(dir, "ssh-mcp-agent")
		_ = os.WriteFile(bin, []byte("\x7fELF the old agent"), 0o755)
		o := offer(t, key, "v0.7.0", srv.URL+"/agent", newBin, Platform())
		b, _ := json.Marshal(o)
		_ = os.WriteFile(filepath.Join(cfg.StateDir, "update-offer.json"), b, 0o600)
		return &Updater{Cfg: cfg, BinPath: bin, Current: "v0.6.0", Key: pub, HTTP: srv.Client(), Wait: 2 * time.Second, Log: t.Logf}, bin, cfg
	}

	t.Run("healthy", func(t *testing.T) {
		u, bin, cfg := setup(t)
		u.Restart = func(context.Context) error {
			b, _ := json.Marshal(map[string]any{"version": "v0.7.0", "at": time.Now().Unix()})
			return os.WriteFile(filepath.Join(cfg.StateDir, "health.json"), b, 0o600)
		}
		if err := u.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(bin); string(b) != string(newBin) {
			t.Fatal("new binary not installed")
		}
		if b, _ := os.ReadFile(bin + ".prev"); !strings.Contains(string(b), "old") {
			t.Fatal("previous binary not kept")
		}
	})
	t.Run("rolls back when the new version never checks in", func(t *testing.T) {
		u, bin, _ := setup(t)
		restarts := 0
		u.Restart = func(context.Context) error { restarts++; return nil }
		err := u.Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "rolled back") || restarts != 2 {
			t.Fatalf("%v (restarts %d)", err, restarts)
		}
		if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "old") {
			t.Fatal("not rolled back")
		}
	})
	t.Run("tampered download is never installed", func(t *testing.T) {
		u, bin, _ := setup(t)
		served = []byte("\x7fELF something else")
		defer func() { served = newBin }()
		u.Restart = func(context.Context) error { t.Fatal("restarted"); return nil }
		if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("%v", err)
		}
		if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "old") {
			t.Fatal("tampered binary installed")
		}
	})
	t.Run("an offer the agent parked is checked again", func(t *testing.T) {
		u, bin, cfg := setup(t)
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		b, _ := json.Marshal(offer(t, other, "v0.7.0", srv.URL+"/agent", newBin, Platform()))
		_ = os.WriteFile(filepath.Join(cfg.StateDir, "update-offer.json"), b, 0o600)
		u.Restart = func(context.Context) error { t.Fatal("restarted"); return nil }
		if err := u.Run(context.Background()); err == nil {
			t.Fatal("forged parked offer accepted")
		}
		if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "old") {
			t.Fatal("forged offer installed")
		}
	})
	t.Run("no offer", func(t *testing.T) {
		u, _, cfg := setup(t)
		_ = os.Remove(filepath.Join(cfg.StateDir, "update-offer.json"))
		if err := u.Run(context.Background()); err != ErrNoOffer {
			t.Fatal(err)
		}
	})
}
