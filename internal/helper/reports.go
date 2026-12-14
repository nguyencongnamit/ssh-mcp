package helper

// The root report service answers two fixed questions that agent-ro cannot
// answer on most hosts: the effective sshd configuration (`sshd -T` reads
// the root-only host keys) and the authorized keys of every account (home
// directories are usually 0750 or 0700).
//
// It is opt-in per host (bootstrap with ROOT_REPORTS=1) and follows the
// Docker proxy's pattern: a separate process started by systemd on a socket
// that only agent-ro can open. It accepts one line naming a report, nothing
// else; there is no argument, path or command to pass. The unit keeps only
// CAP_DAC_READ_SEARCH (read any file, write none), has no network and a
// read-only view of the filesystem. See deploy/ssh-mcp-reports.service and
// docs/tools.md#root-reports.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// DefaultReportSocket is where systemd listens for the root report service.
const DefaultReportSocket = "/run/ssh-mcp/reports.sock"

// reportTimeout bounds one report inside the service.
const reportTimeout = 15 * time.Second

// askReport asks the root report service for one report and copies its
// answer to w. It returns false (and writes nothing) when the service is not
// installed or does not answer, so the caller can fall back.
func (h *Helper) askReport(ctx context.Context, name string, w io.Writer) (bool, error) {
	sock := h.ReportSocket
	if sock == "" {
		sock = DefaultReportSocket
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return false, nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(reportTimeout + 5*time.Second))
	if _, err := io.WriteString(conn, name+"\n"); err != nil {
		return false, nil
	}
	br := bufio.NewReader(io.LimitReader(conn, protocol.MaxFileBytes+4096))
	if _, err := br.Peek(1); err != nil {
		return false, nil // closed without an answer (e.g. peer check failed)
	}
	if _, err := io.Copy(w, br); err != nil {
		fmt.Fprintf(w, "\n# report interrupted: %s\n", oneLine(err.Error()))
	}
	return true, nil
}

// ReportServer serves the root report service.
type ReportServer struct {
	Helper *Helper
	// AllowUID is the only peer uid served (agent-ro). Negative disables
	// the check (tests on systems without SO_PEERCRED).
	AllowUID int
	// Logf records refusals (stderr, so the journal, in production).
	Logf func(format string, a ...any)
}

// Serve accepts connections until ctx ends. At most four reports run at
// once; further connections are closed unanswered.
func (s *ReportServer) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); l.Close() }()
	sem := make(chan struct{}, 4)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			s.handle(ctx, c)
		}()
	}
}

func (s *ReportServer) logf(format string, a ...any) {
	if s.Logf != nil {
		s.Logf(format, a...)
	}
}

func (s *ReportServer) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	if s.AllowUID >= 0 {
		uid, err := peerUID(c)
		if err != nil || uid != s.AllowUID {
			s.logf("refused report connection from uid %d (%v)", uid, err)
			return
		}
	}
	_ = c.SetDeadline(time.Now().Add(reportTimeout + 5*time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	w := newCapWriter(c, protocol.MaxFileBytes)
	defer w.finish()
	h := s.Helper
	switch strings.TrimSpace(line) {
	case protocol.ToolSSHDEffective:
		version := h.sshdVersion(ctx)
		cfg, err := h.sshdT(ctx)
		if err != nil {
			fmt.Fprintf(w, "# source: root-report\n# unavailable: sshd -T failed (sshd said: %q)\n", oneLine(err.Error()))
			return
		}
		writeSSHDEffective(w, "root-report", version, cfg)
	case protocol.ToolAuthorizedKeys:
		cfg, _ := h.sshdT(ctx)
		_ = h.writeAuthorizedKeys(ctx, w, "root-report", cfg)
	default:
		s.logf("refused unknown report request")
		fmt.Fprintln(w, "# refused: unknown report")
	}
}
