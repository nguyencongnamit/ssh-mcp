// Package transport opens a byte stream to a target's sshd.
//
// "ssm" tunnels through AWS Systems Manager using the AWS-StartSSHSession
// document, so no inbound port is open on the target and every session lands
// in CloudTrail. "direct" dials host:port (local test bed, or networks where
// SSH is already reachable over VPN).
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

// Dialer opens a connection to a host's sshd.
type Dialer interface {
	Dial(ctx context.Context, h inventory.Host) (net.Conn, error)
}

// Auto picks the transport from the host record.
type Auto struct {
	SSM    *SSM
	Direct *Direct
	Jump   *Jump
}

// Dial implements Dialer.
func (a Auto) Dial(ctx context.Context, h inventory.Host) (net.Conn, error) {
	switch h.Transport {
	case "direct":
		if a.Direct == nil {
			return nil, errors.New("direct transport disabled")
		}
		return a.Direct.Dial(ctx, h)
	case "jump":
		if a.Jump == nil {
			return nil, errors.New("jump transport not configured")
		}
		return a.Jump.Dial(ctx, h)
	case "ssm", "":
		if a.SSM == nil {
			return nil, errors.New("ssm transport disabled")
		}
		return a.SSM.Dial(ctx, h)
	default:
		return nil, fmt.Errorf("unknown transport %q", h.Transport)
	}
}

// Direct dials TCP.
type Direct struct{ Timeout time.Duration }

// Dial implements Dialer.
func (d *Direct) Dial(ctx context.Context, h inventory.Host) (net.Conn, error) {
	nd := net.Dialer{Timeout: d.Timeout}
	return nd.DialContext(ctx, "tcp", h.Address)
}

// SSM tunnels SSH over `aws ssm start-session`. It needs the AWS CLI and the
// session-manager-plugin on the server.
//
// Every call opens its own session and must end it: the AWS CLI starts
// session-manager-plugin as a child, and killing only the CLI leaves the
// plugin (and the ssm-session-worker on the target) running until SSM's idle
// timeout. So the CLI runs in its own process group, Close ends the whole
// group (SIGTERM, then SIGKILL after a grace period), and, when the plugin
// printed its session ID, Close also calls `aws ssm terminate-session` for
// it (the IAM policy grants ssm:TerminateSession on the role's own sessions).
type SSM struct {
	AWSBin string // default "aws"
	Port   int    // default 22
	// Grace is how long Close waits after SIGTERM before SIGKILL
	// (default 2 s).
	Grace time.Duration
	// NoTerminate skips the TerminateSession API call (tests).
	NoTerminate bool

	wg sync.WaitGroup // in-flight terminate-session calls
}

// Wait blocks until every terminate-session call started by Close has
// finished (each is bounded by terminateTimeout).
func (s *SSM) Wait() { s.wg.Wait() }

const terminateTimeout = 15 * time.Second

func (s *SSM) bin() string {
	if s.AWSBin == "" {
		return "aws"
	}
	return s.AWSBin
}

func awsScope(h inventory.Host) []string {
	var a []string
	if h.Region != "" {
		a = append(a, "--region", h.Region)
	}
	if h.Profile != "" {
		a = append(a, "--profile", h.Profile)
	}
	return a
}

// Dial implements Dialer.
func (s *SSM) Dial(ctx context.Context, h inventory.Host) (net.Conn, error) {
	if !validInstanceID(h.ID) {
		return nil, fmt.Errorf("ssm transport needs an EC2 instance ID, got %q", h.ID)
	}
	port := s.Port
	if port == 0 {
		port = 22
	}
	args := []string{
		"ssm", "start-session",
		"--target", h.ID,
		"--document-name", "AWS-StartSSHSession",
		"--parameters", fmt.Sprintf("portNumber=%d", port),
	}
	args = append(args, awsScope(h)...)
	// Not CommandContext: the process must outlive the dial context and is
	// ended when the connection is closed.
	cmd := exec.Command(s.bin(), args...)
	// Own process group, so Close reaches session-manager-plugin too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// A descendant that escaped the group could hold the stderr pipe open;
	// never let that block Close.
	cmd.WaitDelay = 5 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &tailBuffer{max: 4096}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start aws ssm: %w", err)
	}
	c := &procConn{cmd: cmd, w: stdin, stderr: stderr, id: h.ID, done: make(chan struct{}), exited: make(chan struct{}),
		ssm: s, host: h}
	c.r = &sessionSniffer{r: stdout, c: c}
	go func() { _ = cmd.Wait(); close(c.exited) }()
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-c.done:
		}
	}()
	return c, nil
}

// sessionIDRe matches the line session-manager-plugin prints before the
// tunnel starts. SSH clients skip lines before the "SSH-" banner (RFC 4253
// 4.2), so the line is observed and passed through unchanged.
var sessionIDRe = regexp.MustCompile(`Starting session with SessionId: ([A-Za-z0-9][A-Za-z0-9._@=+-]{0,127})\r?\n`)

// sessionSniffer watches the first bytes of the stream for the session ID.
type sessionSniffer struct {
	r    io.Reader
	c    *procConn
	head []byte
	done bool
}

func (s *sessionSniffer) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if !s.done && n > 0 {
		s.head = append(s.head, p[:n]...)
		if m := sessionIDRe.FindSubmatch(s.head); m != nil {
			s.c.setSessionID(string(m[1]))
			s.done = true
		} else if bytes.Contains(s.head, []byte("SSH-")) || len(s.head) > 1024 {
			s.done = true
		}
		if s.done {
			s.head = nil
		}
	}
	return n, err
}

func validInstanceID(s string) bool {
	if len(s) < 10 || len(s) > 19 || s[:2] != "i-" {
		return false
	}
	for _, c := range s[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// procConn adapts a subprocess's stdio to net.Conn.
type procConn struct {
	cmd    *exec.Cmd
	r      io.Reader
	w      io.WriteCloser
	stderr *tailBuffer
	id     string
	ssm    *SSM
	host   inventory.Host

	mu        sync.Mutex
	sessionID string

	once   sync.Once
	done   chan struct{} // closed when Close has finished
	exited chan struct{} // closed when the CLI process has been reaped
}

func (c *procConn) setSessionID(id string) {
	c.mu.Lock()
	c.sessionID = id
	c.mu.Unlock()
}

// SessionID returns the SSM session ID once the plugin has printed it.
func (c *procConn) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

func (c *procConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF && n == 0 {
		if msg := c.stderr.String(); msg != "" {
			return 0, fmt.Errorf("ssm session ended: %s", msg)
		}
	}
	return n, err
}

func (c *procConn) Write(p []byte) (int, error) { return c.w.Write(p) }

// Close ends the session: EOF on stdin, SIGTERM to the process group (the
// CLI and session-manager-plugin), SIGKILL to the group after the grace
// period, and TerminateSession for the session ID when it is known.
func (c *procConn) Close() error {
	c.once.Do(func() {
		_ = c.w.Close()
		grace := 2 * time.Second
		if c.ssm != nil && c.ssm.Grace > 0 {
			grace = c.ssm.Grace
		}
		if p := c.cmd.Process; p != nil {
			_ = syscall.Kill(-p.Pid, syscall.SIGTERM)
			select {
			case <-c.exited:
			case <-time.After(grace):
			}
			// The plugin can outlive the CLI; end whatever is left in the group.
			_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
			<-c.exited
		}
		if id := c.SessionID(); id != "" && c.ssm != nil && !c.ssm.NoTerminate {
			c.ssm.terminate(id, c.host)
		}
		close(c.done)
	})
	return nil
}

// terminate calls TerminateSession in the background, bounded in time, so
// closing a connection never waits on the AWS API.
func (s *SSM) terminate(id string, h inventory.Host) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), terminateTimeout)
		defer cancel()
		args := append([]string{"ssm", "terminate-session", "--session-id", id}, awsScope(h)...)
		cmd := exec.CommandContext(ctx, s.bin(), args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
		_ = cmd.Run()
	}()
}

func (c *procConn) LocalAddr() net.Addr { return &net.TCPAddr{} }

// RemoteAddr has no IP: host keys for SSM hosts are matched on the instance
// ID only (known_hosts "i-0abc... ssh-ed25519 ..."). knownhosts needs a
// host:port shape; an empty host matches no known_hosts line by address.
func (c *procConn) RemoteAddr() net.Addr             { return &net.TCPAddr{Port: 22} }
func (c *procConn) SetDeadline(time.Time) error      { return nil }
func (c *procConn) SetReadDeadline(time.Time) error  { return nil }
func (c *procConn) SetWriteDeadline(time.Time) error { return nil }

// tailBuffer keeps the last max bytes written.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

// LoopbackSource is what sshd sees under AWS-StartSSHSession: the SSM agent
// on the instance connects to sshd from loopback.
const LoopbackSource = "127.0.0.1/32,::1/128"

// Sources are the certificate source-addresses per transport.
type Sources struct {
	Direct string // the server's address, for direct hosts
	Jump   string // the bastion's address, for jump hosts
}

// SourceAddress returns the certificate source-address for a host: loopback
// for SSM, the server's address for direct SSH, the bastion's for jump.
func SourceAddress(h inventory.Host, s Sources) string {
	switch h.Transport {
	case "direct":
		return s.Direct
	case "jump":
		return s.Jump
	}
	return LoopbackSource
}
