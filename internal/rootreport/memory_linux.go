//go:build linux

package rootreport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func init() {
	streamTools[protocol.ToolMemoryCapture] = func(r *Reporter, ctx context.Context, w io.Writer, _ any) error {
		return r.memory(ctx, w)
	}
}

// ------------------------------------------------------------------ memory

// memory streams an AVML image of physical memory. The parent drops its
// own capabilities as soon as AVML has started; AVML keeps what it got at
// exec, under the same seccomp filter.
func (r *Reporter) memory(ctx context.Context, w io.Writer) error {
	if r.AVML == "" {
		return r.status(w, refuse("memory_capture is not installed on this host (bootstrap with MEMORY_CAPTURE=1)"))
	}
	var st unix.Stat_t
	if err := unix.Stat(r.AVML, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || (r.CheckBinOwner && (st.Uid != 0 || st.Mode&0o022 != 0)) {
		return r.status(w, refuse("memory acquisition binary %s is missing, not root-owned or writable by others", r.AVML))
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return r.status(w, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.AVML, "--compress", "/dev/stdout")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.Stdout = pw
	var stderr bytes.Buffer
	cmd.Stderr = &limitBuf{b: &stderr, max: 8192}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return r.status(w, fmt.Errorf("start memory acquisition: %w", err))
	}
	pw.Close()
	if err := r.drop(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		pr.Close()
		return r.status(w, err)
	}
	if err := protocol.WriteStatus(w, protocol.RootStatus{OK: true}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	fw := &protocol.FrameWriter{W: w}
	h := sha256.New()
	cw := &countWriter{}
	max := r.MaxMemoryBytes
	if max <= 0 {
		max = 256 << 30
	}
	_, cerr := io.Copy(io.MultiWriter(fw, h, cw), io.LimitReader(pr, max))
	pr.Close()
	werr := cmd.Wait()
	t := protocol.Trailer{SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: cw.n}
	switch {
	case cerr != nil:
		t.Error = "copy: " + cerr.Error()
	case cw.n >= max:
		// Checked before the exit status: AVML dies of SIGPIPE here.
		t.Error = fmt.Sprintf("image reached the %d-byte limit and is incomplete", max)
	case werr != nil:
		t.Error = fmt.Sprintf("memory acquisition failed: %v: %s", werr, strings.TrimSpace(stderr.String()))
	case cw.n == 0:
		t.Error = "memory acquisition produced no output"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Error = "memory acquisition timed out after 3 h"
	}
	return fw.Close(t)
}
