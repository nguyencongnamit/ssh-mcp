package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

// Self-update. The operator signs each release offline with a release key
// the server never holds; the server only relays the signed offer in
// heartbeat replies. The agent (unprivileged) checks the signature and
// parks the offer in its state directory. A root updater (a systemd timer,
// or on Windows a SYSTEM scheduled task, running `ssh-mcp-agent update`)
// checks it again against the pinned public key,
// refuses downgrades, downloads, checks the SHA-256, keeps the running
// binary as .prev, restarts, and rolls back unless the new version reports
// a successful heartbeat in time. A compromised server can withhold
// updates; it cannot ship code.

const releaseContext = "ssh-mcp-agent-release-v1\x00"

// Platform is this build's GOOS/GOARCH.
func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// ReleaseMessage is what a release signature covers.
func ReleaseMessage(version, sha256hex, platform string) []byte {
	return []byte(releaseContext + version + "\x00" + strings.ToLower(sha256hex) + "\x00" + platform)
}

// SignRelease signs a release (operator side, offline).
func SignRelease(key ed25519.PrivateKey, version, sha256hex, platform string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, ReleaseMessage(version, sha256hex, platform)))
}

// LoadReleaseKey reads the pinned Ed25519 public key (PEM).
func LoadReleaseKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("release key: no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("release key must be Ed25519")
	}
	return pub, nil
}

// VerifyOffer checks an offer's signature for this platform, its fields,
// and that it is newer than current.
func VerifyOffer(pub ed25519.PublicKey, o agentproto.UpdateOffer, current string) error {
	sig, err := base64.StdEncoding.DecodeString(o.Sig)
	switch {
	case err != nil || len(sig) != ed25519.SignatureSize:
		return errors.New("update offer: malformed signature")
	case len(o.SHA256) != 64 || strings.Trim(strings.ToLower(o.SHA256), "0123456789abcdef") != "":
		return errors.New("update offer: malformed sha256")
	case !strings.HasPrefix(o.URL, "https://"):
		return errors.New("update offer: URL must be https")
	case !ed25519.Verify(pub, ReleaseMessage(o.Version, o.SHA256, Platform()), sig):
		return errors.New("update offer: signature does not verify for " + Platform())
	}
	if !newer(o.Version, current) {
		return fmt.Errorf("update offer: %s is not newer than %s (no downgrades)", o.Version, current)
	}
	return nil
}

// newer compares dotted numeric versions ("v1.2.3"); a dev build is
// older than every release.
func newer(v, cur string) bool {
	parse := func(s string) ([]int, bool) {
		s = strings.TrimPrefix(s, "v")
		if s == "" {
			return nil, false
		}
		var out []int
		for _, p := range strings.Split(strings.SplitN(s, "-", 2)[0], ".") {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	a, ok := parse(v)
	if !ok {
		return false
	}
	b, ok := parse(cur)
	if !ok {
		return true // dev or unknown current version
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// parkOffer stores a verified offer for the root updater.
func (a *Agent) parkOffer(o *agentproto.UpdateOffer) {
	if o == nil || a.Cfg.ReleaseKey == "" {
		return
	}
	pub, err := LoadReleaseKey(a.Cfg.ReleaseKey)
	if err != nil {
		a.Log.Warn("release key", "err", err)
		return
	}
	if err := VerifyOffer(pub, *o, Version); err != nil {
		a.Log.Warn("update offer refused", "err", err)
		return
	}
	b, _ := json.Marshal(o)
	if err := writeAtomic(a.Cfg.statePath("update-offer.json"), b); err == nil {
		a.Log.Info("update offer parked for the root updater", "version", o.Version)
	}
}

// markHealthy records a successful heartbeat for the root updater.
func (a *Agent) markHealthy() {
	b, _ := json.Marshal(map[string]any{"version": Version, "at": time.Now().UTC().Unix()})
	_ = writeAtomic(a.Cfg.statePath("health.json"), b)
}

// Updater is the root side of self-update.
type Updater struct {
	Cfg     *Config
	BinPath string // the installed agent binary
	Current string // its version
	Key     ed25519.PublicKey
	HTTP    *http.Client
	// Restart restarts the agent service; Healthy waits for a heartbeat
	// from version after since.
	Restart func(ctx context.Context) error
	// Stop, when set, stops the agent service before a rollback.
	Stop func(ctx context.Context) error
	Wait time.Duration
	Log  func(format string, a ...any)
}

// ErrNoOffer means there is nothing to do.
var ErrNoOffer = errors.New("no update offer")

// Run applies a parked offer, if any. The state directory is the agent's:
// every field is checked again here, nothing in it is trusted.
func (u *Updater) Run(ctx context.Context) error {
	p := u.Cfg.statePath("update-offer.json")
	b, err := readSmall(p, 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoOffer
	}
	if err != nil {
		return err
	}
	var o agentproto.UpdateOffer
	if err := json.Unmarshal(b, &o); err != nil {
		return fmt.Errorf("update offer: %w", err)
	}
	if err := VerifyOffer(u.Key, o, u.Current); err != nil {
		_ = os.Remove(p)
		return err
	}
	bin, err := u.fetch(ctx, o.URL)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	if hex.EncodeToString(sum[:]) != strings.ToLower(o.SHA256) {
		return errors.New("update: downloaded binary does not match the signed SHA-256")
	}
	dir := filepath.Dir(u.BinPath)
	tmp, err := os.CreateTemp(dir, ".ssh-mcp-agent-new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(bin); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	prev := u.BinPath + ".prev"
	if err := swapIn(tmp.Name(), u.BinPath, prev); err != nil {
		return fmt.Errorf("update: keep the running binary: %w", err)
	}
	started := time.Now()
	u.Log("installed %s (was %s); restarting", o.Version, u.Current)
	if err := u.Restart(ctx); err == nil && u.healthy(ctx, o.Version, started) {
		_ = os.Remove(p)
		u.Log("update to %s healthy", o.Version)
		return nil
	}
	// Roll back. Where a running binary cannot be replaced (Windows), the
	// service is stopped first.
	if u.Stop != nil {
		_ = u.Stop(ctx)
	}
	if err := os.Rename(prev, u.BinPath); err != nil {
		return fmt.Errorf("update failed and rollback failed: %w", err)
	}
	_ = os.Remove(p)
	_ = u.Restart(ctx)
	return fmt.Errorf("update to %s did not come up healthy within %s: rolled back to %s", o.Version, u.Wait, u.Current)
}

func (u *Updater) healthy(ctx context.Context, version string, since time.Time) bool {
	deadline := time.Now().Add(u.Wait)
	for time.Now().Before(deadline) {
		b, err := readSmall(u.Cfg.statePath("health.json"), 4<<10)
		if err == nil {
			var h struct {
				Version string `json:"version"`
				At      int64  `json:"at"`
			}
			if json.Unmarshal(b, &h) == nil && h.Version == version && h.At >= since.Unix() {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return false
}

func (u *Updater) fetch(ctx context.Context, url string) ([]byte, error) {
	cl := u.HTTP
	if cl == nil {
		cl = &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update download: %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 128<<20))
}

// readSmall reads a regular file (not a link) of at most max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, fmt.Errorf("%s: not a small regular file", path)
	}
	return os.ReadFile(path)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if !isExecutable(b) {
		return errors.New("the installed binary is not an executable")
	}
	return os.WriteFile(dst, b, 0o755)
}

func isExecutable(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(b, []byte("MZ"))
}
