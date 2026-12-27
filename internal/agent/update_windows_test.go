//go:build windows

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestHelperRunning is the stand-in for the running agent and updater: it
// only sleeps, so its image stays mapped.
func TestHelperRunning(t *testing.T) {
	if os.Getenv("SSHMCP_UPDATE_HELPER") != "1" {
		t.Skip("helper process")
	}
	time.Sleep(2 * time.Minute)
}

// The update on Windows, against a binary that is running: Windows refuses
// to overwrite a running image, so the updater renames it out of the way,
// and rolls back over the new one after stopping the service.
func TestUpdaterWindowsRunningBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	newBin := []byte("MZ the new agent")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(newBin) }))
	defer srv.Close()

	setup := func(t *testing.T) (*Updater, string, *Config) {
		dir := t.TempDir()
		cfg := &Config{StateDir: filepath.Join(dir, "state")}
		_ = os.Mkdir(cfg.StateDir, 0o700)
		bin := filepath.Join(dir, "ssh-mcp-agent.exe")
		if err := os.WriteFile(bin, old, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(bin+".prev", []byte("MZ an older release"), 0o755) // left from an earlier update
		cmd := exec.Command(bin, "-test.run=^TestHelperRunning$")
		cmd.Env = append(os.Environ(), "SSHMCP_UPDATE_HELPER=1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		time.Sleep(500 * time.Millisecond)
		// What the Linux updater does would fail here.
		probe := filepath.Join(dir, "probe.exe")
		_ = os.WriteFile(probe, newBin, 0o755)
		if err := os.Rename(probe, bin); err == nil {
			t.Fatal("Windows let a running image be replaced: the test proves nothing")
		}
		b, _ := json.Marshal(offer(t, key, "v0.7.0", srv.URL+"/agent", newBin, Platform()))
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
		if b, _ := os.ReadFile(bin); !bytes.Equal(b, newBin) {
			t.Fatal("new binary not installed")
		}
		if b, _ := os.ReadFile(bin + ".prev"); !bytes.Equal(b, old) {
			t.Fatal("running binary not kept as .prev")
		}
	})
	t.Run("rolls back over the new binary", func(t *testing.T) {
		u, bin, _ := setup(t)
		stops, restarts := 0, 0
		u.Stop = func(context.Context) error { stops++; return nil }
		u.Restart = func(context.Context) error { restarts++; return nil }
		err := u.Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "rolled back") || stops != 1 || restarts != 2 {
			t.Fatalf("%v (stops %d, restarts %d)", err, stops, restarts)
		}
		if b, _ := os.ReadFile(bin); !bytes.Equal(b, old) {
			t.Fatal("not rolled back")
		}
	})
}
