// Package rootreport is the root helper: the only part of ssh-mcp that
// reads a target with more than agent-ro's rights.
//
// It exists because runtime evidence (who owns a connection, what binary a
// process really runs, root's crontab, authorized_keys, memory) is invisible
// to an unprivileged user, and is gone after a reboot. It is built so that
// gaining that access does not give the AI, or anyone holding agent-ro, a
// root shell:
//
//   - systemd starts it (ssh-mcp-helper --root-report) on a unix socket that
//     only agent-ro can open, and it checks the peer's uid itself too;
//   - a request is one typed JSON line, decoded strictly and validated with
//     the same rules as every other tool; there is no command, path or
//     pattern argument, only a PID, a day count, an hour count and a reason;
//   - every request carries the CA-signed certificate of the SSH session it
//     came from, re-verified here; the evidence tools also need an incident
//     grant inside that certificate, which the server adds only when the
//     host is in incident mode (and, for memory, after a second person
//     approved);
//   - it keeps four capabilities (read any file, inspect any process, read
//     the firewall), drops the rest from the bounding set at start, runs
//     each request in a fresh child process under a seccomp filter (no
//     network sockets, no ptrace, no mounts, no file system changes), and
//     drops every capability once it has read what it needs, before it
//     formats or sends anything;
//   - it reads files without following symbolic links anywhere on the path,
//     refuses files in a user's home that the user does not own, applies
//     the built-in deny list (shadow, private keys), and returns
//     authorized_keys as fingerprints and environments as names only.
package rootreport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Limits on what one request may read.
const (
	maxEnvBytes     = 256 << 10
	maxCmdline      = 4096
	maxFileRead     = 64 << 10
	maxUnitRead     = 16 << 10
	maxHashBytes    = 512 << 20
	maxChainDepth   = 64
	maxFDs          = 1 << 20
	maxFDTargets    = 200
	maxAccounts     = 10000
	maxDirNames     = 5000
	maxChangedFiles = 20000
)

// Reporter answers root requests.
type Reporter struct {
	// Root is the file system root (tests use a temporary tree).
	Root string
	// Proc is the proc file system.
	Proc string
	// CAKeys is the content of the ssh-mcp CA file (TrustedUserCAKeys).
	CAKeys []byte
	// Deny refuses file reads (the built-in pathpolicy deny list).
	Deny pathpolicy.Policy
	// AVML is the memory acquisition binary; empty disables memory_capture.
	AVML string
	// BinDirs and CheckBinOwner resolve nft, iptables, who and last.
	BinDirs       []string
	CheckBinOwner bool
	// DropCaps runs after collection, before anything is formatted or sent
	// (DropAllCaps in production). A failure refuses the request.
	DropCaps func() error
	// Narrow runs once the request is known to be valid and before anything
	// is read: production drops the memory capabilities for every tool but
	// memory_capture.
	Narrow func(tool string) error
	// MaxMemoryBytes caps a memory image (default 256 GiB).
	MaxMemoryBytes int64
	Now            func() time.Time
}

// New returns a Reporter with production settings for caKeys.
func New(caKeys []byte) *Reporter {
	return &Reporter{
		Root: "/", Proc: "/proc", CAKeys: caKeys,
		Deny:    pathpolicy.Policy{Deny: pathpolicy.Default().Deny},
		BinDirs: helper.TrustedBinDirs, CheckBinOwner: true,
		DropCaps: DropAllCaps, MaxMemoryBytes: protocol.MaxMemoryBytes, Now: time.Now,
	}
}

// Tools register themselves (one file each) so the dispatcher holds no
// list of its own.
var (
	textTools   = map[string]func(r *Reporter, w io.Writer, args any) error{}
	streamTools = map[string]func(r *Reporter, ctx context.Context, w io.Writer, args any) error{}
)

// refusal is an error that the root helper reports as "refused" (the
// agent-ro helper then exits 2, like any other refused request).
type refusal struct{ msg string }

func (r refusal) Error() string { return r.msg }

func refuse(format string, a ...any) error { return refusal{fmt.Sprintf(format, a...)} }

// Serve answers one request on rw.
func (r *Reporter) Serve(ctx context.Context, rw io.ReadWriter) error {
	br := bufio.NewReaderSize(io.LimitReader(rw, protocol.MaxRootRequestBytes+2), 4096)
	line, err := readLine(br, protocol.MaxRootRequestBytes)
	if err != nil {
		return r.status(rw, refuse("%v", err))
	}
	req, args, err := r.check(line)
	if err != nil {
		return r.status(rw, err)
	}
	if r.Narrow != nil {
		if err := r.Narrow(req.Tool); err != nil {
			return r.status(rw, fmt.Errorf("could not narrow capabilities: %w", err))
		}
	}
	if st, ok := streamTools[req.Tool]; ok {
		return st(r, ctx, rw, args)
	}
	tt, ok := textTools[req.Tool]
	if !ok {
		return r.status(rw, refuse("%s is not supported by this helper (Linux only, or an older version)", req.Tool))
	}
	var out bytes.Buffer
	if err := tt(r, &out, args); err != nil {
		return r.status(rw, err)
	}
	if err := protocol.WriteStatus(rw, protocol.RootStatus{OK: true}); err != nil {
		return err
	}
	b := out.Bytes()
	if len(b) > protocol.MaxFileBytes {
		b = append(b[:protocol.MaxFileBytes:protocol.MaxFileBytes], []byte(fmt.Sprintf("\n[output truncated at %d bytes]\n", protocol.MaxFileBytes))...)
	}
	_, err = rw.Write(b)
	return err
}

// check decodes the request and verifies the certificate and, for the
// evidence tools, the incident grant.
func (r *Reporter) check(line []byte) (*protocol.RootRequest, any, error) {
	req, err := protocol.ParseRootRequest(line)
	if err != nil {
		return nil, nil, refusal{err.Error()}
	}
	args, err := protocol.Normalize(req.Tool, req.Args)
	if err != nil {
		return nil, nil, refusal{err.Error()}
	}
	cert, err := helper.VerifyCert([]byte(req.Auth), r.CAKeys)
	if err != nil {
		return nil, nil, refuse("certificate: %v", err)
	}
	if _, ok := cert.Permissions.Extensions[helper.PathsExtension]; !ok {
		return nil, nil, refuse("certificate is not a live-tools certificate")
	}
	if !protocol.IsIncidentTool(req.Tool) {
		return req, args, nil
	}
	js, ok := cert.Permissions.Extensions[protocol.IncidentExtension]
	if !ok {
		return nil, nil, refuse("%s needs incident mode: the certificate carries no incident grant", req.Tool)
	}
	var g protocol.Grant
	dec := json.NewDecoder(strings.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, nil, refuse("incident grant: %v", err)
	}
	var reason string
	switch a := args.(type) {
	case *protocol.SnapshotArgs:
		reason = a.Reason
	case *protocol.MemoryArgs:
		reason = a.Reason
	}
	switch {
	case g.Tool != req.Tool:
		return nil, nil, refuse("incident grant is for %q, not %q", g.Tool, req.Tool)
	case g.Reason != reason:
		return nil, nil, refuse("incident grant reason does not match the request")
	case g.Call <= 0:
		return nil, nil, refuse("incident grant has no audit call ID")
	case !r.now().Before(time.Unix(g.Until, 0)):
		return nil, nil, refuse("incident mode for this host expired at %s", time.Unix(g.Until, 0).UTC().Format(time.RFC3339))
	case req.Tool == protocol.ToolMemoryCapture && g.Approver == "":
		return nil, nil, refuse("memory_capture needs a second person's approval")
	}
	return req, args, nil
}

func (r *Reporter) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

// status writes a failure status line. Refusals are marked so the caller
// exits 2.
func (r *Reporter) status(w io.Writer, err error) error {
	var rf refusal
	st := protocol.RootStatus{Error: err.Error(), Refused: errors.As(err, &rf)}
	return protocol.WriteStatus(w, st)
}

// drop runs DropCaps; a failure is fatal for the request.
func (r *Reporter) drop() error {
	if r.DropCaps == nil {
		return nil
	}
	if err := r.DropCaps(); err != nil {
		return fmt.Errorf("could not drop capabilities after reading: %w", err)
	}
	return nil
}

func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max {
			return nil, fmt.Errorf("request exceeds %d bytes", max)
		}
		if err == nil {
			return bytes.TrimSpace(line), nil
		}
		if err != bufio.ErrBufferFull {
			if len(line) > 0 && errors.Is(err, io.EOF) {
				return bytes.TrimSpace(line), nil
			}
			return nil, fmt.Errorf("read request: %w", err)
		}
	}
}

// denied applies the built-in deny list to a logical path.
func (r *Reporter) denied(p string) bool {
	return !(pathpolicy.Policy{Allow: []string{"/"}, Deny: r.Deny.Deny}).Allowed(p, false)
}
