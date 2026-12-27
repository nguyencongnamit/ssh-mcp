package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/store"
	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

// StreamExecer runs a root-helper evidence tool and copies its framed
// stream to w. live.Client implements it.
type StreamExecer interface {
	ExecStream(ctx context.Context, host inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, w io.Writer) error
}

// AgentEvidencer runs evidence tools over the check-in agent route, where
// the host uploads to the bucket itself (route.Router implements it).
type AgentEvidencer interface {
	UsesAgent(ctx context.Context, h inventory.Host) bool
	Evidence(ctx context.Context, h inventory.Host, keyID string, req protocol.Request, ext map[string]string, timeout time.Duration, name string, max int64) (*evidence.Result, error)
}

// SnapshotArgs for incident_snapshot.
type SnapshotArgs struct {
	Host   string `json:"host" jsonschema:"host ID or Name tag"`
	Reason string `json:"reason" jsonschema:"required: incident or ticket ID and why, e.g. 'INC-0042 outbound beacon from web-1' (3-200 characters; letters, digits, space and _ . , : # / ( ) + = @ -)"`
	Hours  int    `json:"hours,omitempty" jsonschema:"list files changed in the last N hours under the fixed path list (default 24, max 168)"`
	Days   int    `json:"days,omitempty" jsonschema:"persistence window in days (default 14, max 90)"`
}

func (a SnapshotArgs) hostKey() string { return a.Host }

const snapshotTimeout = 15 * time.Minute

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// incidentSnapshot collects a host's runtime evidence into the evidence
// sink. The agent gets the summary, the object URI and its SHA-256; the
// archive itself never passes through the agent.
func (s *Server) incidentSnapshot(ctx context.Context, req *mcp.CallToolRequest, in SnapshotArgs) (*mcp.CallToolResult, any, error) {
	tool := protocol.ToolIncidentSnapshot
	raw, err := helperArgs(in)
	if err != nil {
		return toolError(err.Error()), nil, nil
	}
	cc, refused := s.begin(ctx, req, tool, in.hostKey(), in)
	if refused != nil {
		return refused, nil, nil
	}
	if cc.host.IsMacOS() {
		return s.refuse(ctx, cc, macOnly(tool)), nil, nil
	}
	norm, verr := protocol.Normalize(tool, raw)
	if verr != nil {
		return s.refuse(ctx, cc, verr.Error()), nil, nil
	}
	a := norm.(*protocol.SnapshotArgs)
	inc := s.policy().IncidentFor(cc.host, tool, s.now())
	if !inc.On {
		return s.refuse(ctx, cc, inc.Reason), nil, nil
	}
	if s.Evidence == nil {
		return s.refuse(ctx, cc, "no evidence sink is configured on this server (evidence: in the config)"), nil, nil
	}
	g, _ := json.Marshal(protocol.Grant{Tool: tool, Reason: a.Reason, Until: inc.Until.Unix(), Call: cc.callID})
	ext := map[string]string{protocol.IncidentExtension: string(g)}
	if cc.host.IsWindows() {
		// A Windows host with its check-in agent on the route collects the
		// snapshot itself; otherwise the SSM document does.
		ae, agent := s.Live.(AgentEvidencer)
		if !agent || !ae.UsesAgent(ctx, cc.host) {
			return s.windowsSnapshot(ctx, cc, a, inc.Ticket), nil, nil
		}
		winPaths, jerr := json.Marshal(s.policy().WindowsPaths)
		if jerr != nil {
			return s.fail(ctx, cc, jerr), nil, nil
		}
		ext[ca.WinPathsExtension] = string(winPaths)
	}
	se, _ := s.Live.(StreamExecer)
	if _, agent := s.Live.(AgentEvidencer); se == nil && !agent {
		return s.refuse(ctx, cc, "this server cannot receive evidence streams"), nil, nil
	}
	norm2, _ := json.Marshal(a)
	res, err := s.receive(ctx, cc, se, protocol.Request{Tool: tool, Args: norm2}, ext, snapshotTimeout, protocol.MaxSnapshotBytes, true, "tar.gz")
	if err != nil {
		return s.finish(ctx, cc, "", "", err), nil, nil
	}
	var b strings.Builder
	evidenceFooter(&b, res, inc.Ticket)
	return withServerNote(s.finish(ctx, cc, res.Summary, "0", nil), b.String()), nil, nil
}

// MemoryArgs for memory_capture.
type MemoryArgs struct {
	Host   string `json:"host" jsonschema:"host ID or Name tag"`
	Reason string `json:"reason" jsonschema:"required: incident or ticket ID and why (3-200 characters); the approver sees it"`
}

func (a MemoryArgs) hostKey() string { return a.Host }

const memoryTimeout = 4*time.Hour + 5*time.Minute

// memoryCapture streams a physical memory image from the host to the
// evidence sink. Each capture needs incident mode with memory_capture on
// for the host and a second person's approval in the console: the first
// call opens a request and is refused; once approved, the same call (same
// host and reason) runs once.
func (s *Server) memoryCapture(ctx context.Context, req *mcp.CallToolRequest, in MemoryArgs) (*mcp.CallToolResult, any, error) {
	tool := protocol.ToolMemoryCapture
	raw, err := helperArgs(in)
	if err != nil {
		return toolError(err.Error()), nil, nil
	}
	cc, refused := s.begin(ctx, req, tool, in.hostKey(), in)
	if refused != nil {
		return refused, nil, nil
	}
	if cc.host.IsMacOS() {
		return s.refuse(ctx, cc, macOnly(tool)), nil, nil
	}
	if cc.host.IsWindows() {
		return s.refuse(ctx, cc, "memory_capture is Linux-only; capture Windows memory with your EDR or a forensic image of the instance"), nil, nil
	}
	norm, verr := protocol.Normalize(tool, raw)
	if verr != nil {
		return s.refuse(ctx, cc, verr.Error()), nil, nil
	}
	a := norm.(*protocol.MemoryArgs)
	inc := s.policy().IncidentFor(cc.host, tool, s.now())
	if !inc.On {
		return s.refuse(ctx, cc, inc.Reason), nil, nil
	}
	if s.Evidence == nil {
		return s.refuse(ctx, cc, "no evidence sink is configured on this server (evidence: in the config)"), nil, nil
	}
	se, _ := s.Live.(StreamExecer)
	if _, agent := s.Live.(AgentEvidencer); se == nil && !agent {
		return s.refuse(ctx, cc, "this server cannot receive evidence streams"), nil, nil
	}
	ap, _, err := s.Store.RequestApproval(ctx, tool, cc.host.ID, cc.id.Key(), a.Reason)
	if err != nil {
		return s.fail(ctx, cc, fmt.Errorf("approval: %w", err)), nil, nil
	}
	if ap.State != "approved" {
		return s.refuse(ctx, cc, fmt.Sprintf("memory_capture needs a second person's approval: request #%d is waiting on the console's Approvals page until %s; call again with the same host and reason once it is approved",
			ap.ID, ap.Expires.UTC().Format(time.RFC3339))), nil, nil
	}
	if err := s.Store.ConsumeApproval(ctx, ap.ID); err != nil {
		return s.refuse(ctx, cc, err.Error()), nil, nil
	}
	g, _ := json.Marshal(protocol.Grant{Tool: tool, Reason: a.Reason, Until: inc.Until.Unix(), Call: cc.callID, Approver: ap.Approver})
	norm2, _ := json.Marshal(a)
	res, err := s.receive(ctx, cc, se, protocol.Request{Tool: tool, Args: norm2},
		map[string]string{protocol.IncidentExtension: string(g)}, memoryTimeout, protocol.MaxMemoryBytes, false, "lime.snappy")
	if err != nil {
		return s.finish(ctx, cc, "", "", err), nil, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "memory image (AVML, snappy-compressed LiME) approved by %s, request #%d\n", ap.Approver, ap.ID)
	evidenceFooter(&b, res, inc.Ticket)
	return withServerNote(s.finish(ctx, cc, "", "0", nil), b.String()), nil, nil
}

// withServerNote adds text the server wrote itself (object location and
// hash) after the fenced host output, outside the fence and unredacted.
func withServerNote(r *mcp.CallToolResult, note string) *mcp.CallToolResult {
	r.Content = append(r.Content, &mcp.TextContent{Text: note})
	return r
}

// receive runs an evidence tool and stores its stream. Nothing is stored
// when the host refuses before sending anything.
func (s *Server) receive(ctx context.Context, cc *callCtx, se StreamExecer, req protocol.Request, ext map[string]string, timeout time.Duration, max int64, snapshot bool, ext2 string) (*evidence.Result, error) {
	name, err := evidence.Name(cc.host.ID, s.now(), cc.callID, req.Tool, ext2)
	if err != nil {
		return nil, err
	}
	if ae, ok := s.Live.(AgentEvidencer); ok && ae.UsesAgent(ctx, cc.host) {
		res, err := ae.Evidence(ctx, cc.host, keyID(cc), req, ext, timeout, name, max)
		if err != nil {
			return nil, err
		}
		s.auditEvidence(ctx, cc, res)
		return res, nil
	}
	if se == nil {
		return nil, errors.New("this server cannot receive evidence streams")
	}
	pr, pw := io.Pipe()
	execErr := make(chan error, 1)
	go func() {
		err := se.ExecStream(ctx, cc.host, keyID(cc), req, ext, timeout, pw)
		_ = pw.CloseWithError(err)
		execErr <- err
	}()
	br := bufio.NewReaderSize(pr, 1<<20)
	if _, perr := br.Peek(1); perr != nil {
		_ = pr.Close()
		if err := <-execErr; err != nil {
			return nil, err
		}
		return nil, errors.New("host sent no evidence")
	}
	res, rerr := evidence.Receive(ctx, s.Evidence, name, br, max, snapshot)
	_ = pr.Close()
	xerr := <-execErr
	if rerr != nil {
		return nil, rerr
	}
	if xerr != nil && res.Complete {
		res.Complete, res.Problem = false, xerr.Error()
	}
	s.auditEvidence(ctx, cc, res)
	return res, nil
}

// auditEvidence appends an "evidence" record: where the object is and its
// hash, chained into the audit log like every other record.
func (s *Server) auditEvidence(ctx context.Context, cc *callCtx, res *evidence.Result) {
	state := "complete"
	if !res.Complete {
		state = "INCOMPLETE: " + res.Problem
	}
	_, err := s.Store.Append(ctx, store.Record{
		Call: cc.callID, Identity: cc.id.Key(), Display: cc.id.Display, Client: cc.client, Host: cc.host.ID, Tool: cc.tool, Args: cc.args,
		Decision: "evidence", Rule: cc.rule,
		Reason:   fmt.Sprintf("%s sha256=%s bytes=%d %s", res.URI, res.SHA256, res.Bytes, state),
		BytesOut: res.Bytes, DurationMS: time.Since(cc.start).Milliseconds(),
	})
	if err != nil && s.Log != nil {
		s.Log.Error("audit append failed", "err", err)
	}
}

const windowsSnapshotWait = 17 * time.Minute

// windowsSnapshot runs the fixed ssh-mcp-win-snapshot document with its
// output sent by the SSM Agent straight to the evidence bucket. The server
// reads back only the inline part (summary and per-section manifest).
func (s *Server) windowsSnapshot(ctx context.Context, cc *callCtx, a *protocol.SnapshotArgs, ticket string) *mcp.CallToolResult {
	if s.Windows == nil {
		return s.refuse(ctx, cc, "windows hosts are not enabled on this server (windows.enabled)")
	}
	s3, ok := s.Evidence.(*evidence.S3Sink)
	if !ok {
		return s.refuse(ctx, cc, "Windows snapshots need an S3 evidence sink (evidence.s3): the SSM Agent uploads the output itself")
	}
	raw, _ := json.Marshal(map[string]any{"reason": a.Reason, "hours": a.Hours})
	call, err := winssm.Normalize(protocol.ToolIncidentSnapshot, raw)
	if err != nil {
		return s.refuse(ctx, cc, err.Error())
	}
	name, err := evidence.Name(cc.host.ID, s.now(), cc.callID, protocol.ToolIncidentSnapshot, "ssm")
	if err != nil {
		return s.fail(ctx, cc, err)
	}
	bucket, key, err := s3.Location(name)
	if err != nil {
		return s.fail(ctx, cc, err)
	}
	call.OutputS3Bucket, call.OutputS3Prefix, call.Wait = bucket, key, windowsSnapshotWait
	res, err := s.Windows.Run(ctx, cc.host, call, keyID(cc))
	out, status := "", ""
	if res != nil {
		out, status = res.Output, res.Status
		if res.OutputURI != "" {
			er := &evidence.Result{URI: res.OutputURI, SHA256: "per-section manifest (computed on the host)", Bytes: int64(len(res.Output)), Complete: err == nil}
			if err != nil {
				er.Problem = err.Error()
			}
			s.auditEvidence(ctx, cc, er)
			var b strings.Builder
			b.WriteString("== evidence (from ssh-mcp, not the host) ==\n")
			fmt.Fprintf(&b, "object: %s (SSM Agent output; stdout inside)\n", res.OutputURI)
			b.WriteString("integrity: the manifest above lists the SHA-256 of every section, computed on the host\n")
			if ticket != "" {
				fmt.Fprintf(&b, "incident mode entry ticket: %s\n", ticket)
			}
			return withServerNote(s.finish(ctx, cc, out, status, err), b.String())
		}
	}
	return s.finish(ctx, cc, out, status, err)
}

func evidenceFooter(b *strings.Builder, res *evidence.Result, ticket string) {
	b.WriteString("== evidence (from ssh-mcp, not the host) ==\n")
	fmt.Fprintf(b, "object: %s\nsha256: %s\nbytes:  %d\n", res.URI, res.SHA256, res.Bytes)
	if ticket != "" {
		fmt.Fprintf(b, "incident mode entry ticket: %s\n", ticket)
	}
	if res.Complete {
		b.WriteString("state:  complete (host and server hashes match; checksum in the .sha256 next to it)\n")
	} else {
		fmt.Fprintf(b, "state:  INCOMPLETE - %s\n", res.Problem)
	}
}
