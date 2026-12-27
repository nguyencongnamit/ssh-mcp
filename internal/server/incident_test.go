package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// streamLive is a fake live client that also serves evidence streams.
type streamLive struct {
	fakeLive
	ext     map[string]string
	payload []byte
	corrupt bool
	refuse  error
}

func (f *streamLive) ExecStream(_ context.Context, _ inventory.Host, _ string, req protocol.Request, ext map[string]string, _ time.Duration, w io.Writer) error {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.ext = ext
	f.mu.Unlock()
	if f.refuse != nil {
		return f.refuse
	}
	sum := sha256.Sum256(f.payload)
	t := protocol.Trailer{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(f.payload))}
	if f.corrupt {
		t.SHA256 = strings.Repeat("0", 64)
	}
	fw := &protocol.FrameWriter{W: w}
	_, _ = fw.Write(f.payload)
	return fw.Close(t)
}

func snapshotPayload(t *testing.T, summary string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, m := range []struct{ n, body string }{{"SUMMARY.txt", summary}, {"proc/1.txt", "pid 1"}} {
		_ = tw.WriteHeader(&tar.Header{Name: m.n, Mode: 0o600, Size: int64(len(m.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(m.body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

func incidentPolicy(until string) string {
	return testPolicy + `
incident_mode:
  - { name: web, ticket: INC-0042, ids: [i-0aaaaaaaaaaaaaaa1], until: "` + until + `" }
  - { name: old, ids: [i-0bbbbbbbbbbbbbbb2], until: "2020-01-01T00:00:00Z" }
`
}

func TestIncidentSnapshot(t *testing.T) {
	dir := t.TempDir()
	sl := &streamLive{payload: snapshotPayload(t, "# look first:\n#  - pid 4242 runs a deleted binary\npassword=hunter2fake\n")}
	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	h := newHarnessWith(t, incidentPolicy(until.Format(time.RFC3339)), func(s *Server) {
		s.Live = sl
		s.Evidence = &evidence.Dir{Path: dir}
	})
	cs, _ := h.session(t, h.tok["ops-bot"])
	args := map[string]any{"host": "web-staging", "reason": "INC-0042 outbound beacon"}

	out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, args)
	if isErr || !strings.Contains(out, "deleted binary") || !strings.Contains(out, "state:  complete") || !strings.Contains(out, "untrusted-output") {
		t.Fatalf("snapshot:\n%s", out)
	}
	if strings.Contains(out, "hunter2fake") {
		t.Fatal("summary not redacted")
	}
	// The certificate carried a grant bound to this call, tool, reason and the incident mode's end.
	var g protocol.Grant
	if err := json.Unmarshal([]byte(sl.ext[protocol.IncidentExtension]), &g); err != nil {
		t.Fatal(err)
	}
	if g.Tool != protocol.ToolIncidentSnapshot || g.Reason != "INC-0042 outbound beacon" || g.Until != until.Unix() || g.Call <= 0 || g.Approver != "" {
		t.Fatalf("grant %+v", g)
	}
	// The archive is in the sink, byte for byte, with its checksum; the agent saw only the summary.
	var objs []string
	_ = filepath.Walk(dir, func(p string, i os.FileInfo, _ error) error {
		if !i.IsDir() {
			objs = append(objs, p)
		}
		return nil
	})
	if len(objs) != 2 {
		t.Fatalf("objects %v", objs)
	}
	got, _ := os.ReadFile(strings.TrimSuffix(objs[0], ".sha256"))
	if !bytes.Equal(got, sl.payload) {
		t.Fatal("stored archive differs")
	}
	if strings.Contains(out, "pid 1\n") {
		t.Fatal("archive content reached the agent")
	}
	// Audit: allow (with the reason), evidence (URI and hash), result.
	recs, _ := h.st.Since(context.Background(), 0, 100)
	var seen []string
	for _, r := range recs {
		if r.Tool == protocol.ToolIncidentSnapshot {
			seen = append(seen, r.Decision)
			if r.Decision == "allow" && !strings.Contains(r.Args, "INC-0042") {
				t.Errorf("reason not audited: %s", r.Args)
			}
			if r.Decision == "evidence" && !strings.Contains(r.Reason, "sha256=") {
				t.Errorf("evidence record: %s", r.Reason)
			}
		}
	}
	if strings.Join(seen, ",") != "allow,evidence,result" {
		t.Errorf("audit trail %v", seen)
	}
}

func TestIncidentSnapshotRefusals(t *testing.T) {
	dir := t.TempDir()
	sl := &streamLive{payload: snapshotPayload(t, "x")}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	h := newHarnessWith(t, incidentPolicy(future)+`
  - { name: prod, ids: [i-0bbbbbbbbbbbbbbb2], until: "`+future+`" }
`, func(s *Server) { s.Live = sl; s.Evidence = &evidence.Dir{Path: dir} })
	cs, _ := h.session(t, h.tok["ops-bot"])
	for _, c := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"missing reason", map[string]any{"host": "web-staging"}, "reason"},
		{"bad reason", map[string]any{"host": "web-staging", "reason": "x;id"}, "reason"},
		{"short reason", map[string]any{"host": "web-staging", "reason": "ab"}, "reason"},
		{"no incident mode", map[string]any{"host": "iis-staging", "reason": "INC-0042 check"}, "no incident_mode entry"},
	} {
		out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, c.args)
		if !isErr || !strings.Contains(out, c.want) {
			t.Errorf("%s: %s", c.name, out)
		}
	}
	// db-prod is not visible to ops-bot at all (staging only).
	if out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "db-prod", "reason": "INC-0042 check"}); !isErr || strings.Contains(out, "incident") {
		t.Errorf("db-prod: %s", out)
	}
	// A narrow identity has no rule for the tool.
	cs2, _ := h.session(t, h.tok["log-bot"])
	if _, isErr := call(t, cs2, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 check"}); !isErr {
		t.Error("log-bot allowed")
	}
	if sl.n() != 0 {
		t.Fatalf("refused calls reached the host: %d", sl.n())
	}
	// Host refusal: nothing is stored.
	sl.refuse = errors.New("refused by target helper: incident grant reason does not match the request")
	if out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 check"}); !isErr || !strings.Contains(out, "refused by target helper") {
		t.Errorf("host refusal: %s", out)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("refused call stored evidence: %v", ents)
	}
	// Corrupted stream: stored, marked incomplete.
	sl.refuse, sl.corrupt = nil, true
	out, _ := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 check"})
	if !strings.Contains(out, "INCOMPLETE - hash mismatch") {
		t.Errorf("corrupt stream: %s", out)
	}
}

func TestIncidentModeExpiry(t *testing.T) {
	sl := &streamLive{payload: snapshotPayload(t, "x")}
	until := time.Now().Add(time.Hour)
	clock := time.Now()
	h := newHarnessWith(t, incidentPolicy(until.UTC().Format(time.RFC3339)), func(s *Server) {
		s.Live = sl
		s.Evidence = &evidence.Dir{Path: t.TempDir()}
		s.Now = func() time.Time { return clock }
	})
	cs, _ := h.session(t, h.tok["ops-bot"])
	clock = until.Add(time.Second)
	out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 late"})
	if !isErr || !strings.Contains(out, "expired at") || sl.n() != 0 {
		t.Fatalf("expired: %s", out)
	}
}

func TestIncidentSnapshotNeedsSink(t *testing.T) {
	h := newHarnessWith(t, incidentPolicy(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)), func(s *Server) { s.Live = &streamLive{} })
	cs, _ := h.session(t, h.tok["ops-bot"])
	if out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "web-staging", "reason": "INC-0042 check"}); !isErr || !strings.Contains(out, "no evidence sink") {
		t.Fatal(out)
	}
}

func TestWindowsIncidentSnapshot(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	pol := testPolicy + `
incident_mode:
  - { name: iis, ids: [i-0ccccccccccccccc3], until: "` + future + `" }
`
	s3 := &evidence.S3Sink{Cfg: evidence.S3{Bucket: "example-evidence", Prefix: "ir"}}
	h := newHarnessWith(t, pol, func(s *Server) { s.Evidence = s3 })
	h.win.out = "ssh-mcp incident_snapshot (windows)\n# manifest\nabc  10 chars  ps\n"
	cs, _ := h.session(t, h.tok["ops-bot"])
	out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "iis-staging", "reason": "INC-0042 web shell", "hours": 6})
	if isErr || h.win.n() != 1 {
		t.Fatalf("%s", out)
	}
	c := h.win.calls[0]
	if c.Doc.Tool != "incident_snapshot" || c.Params["Reason"] != "INC-0042 web shell" || c.Params["Hours"] != "6" ||
		c.OutputS3Bucket != "example-evidence" || !strings.HasPrefix(c.OutputS3Prefix, "ir/i-0ccccccccccccccc3/") || c.Wait < 15*time.Minute {
		t.Fatalf("call %+v", c)
	}
	// A directory sink cannot take SSM output.
	h2 := newHarnessWith(t, pol, func(s *Server) { s.Evidence = &evidence.Dir{Path: t.TempDir()} })
	cs2, _ := h2.session(t, h2.tok["ops-bot"])
	if out, isErr := call(t, cs2, protocol.ToolIncidentSnapshot, map[string]any{"host": "iis-staging", "reason": "INC-0042 web shell"}); !isErr || !strings.Contains(out, "S3 evidence sink") {
		t.Fatal(out)
	}
}

// A Windows host whose check-in agent is on the route collects the
// snapshot itself: the agent gets the incident grant and the Windows path
// policy, and the SSM document does not run.
func TestWindowsIncidentSnapshotOverAgent(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	pol := testPolicy + `
incident_mode:
  - { name: iis, ids: [i-0ccccccccccccccc3], until: "` + future + `" }
`
	rl := &routedLive{}
	h := newHarnessWith(t, pol, func(s *Server) {
		s.Live = rl
		s.Evidence = &evidence.S3Sink{Cfg: evidence.S3{Bucket: "example-evidence", Prefix: "ir"}}
	})
	cs, _ := h.session(t, h.tok["ops-bot"])
	out, isErr := call(t, cs, protocol.ToolIncidentSnapshot, map[string]any{"host": "iis-staging", "reason": "INC-0042 web shell", "hours": 6})
	if isErr || h.win.n() != 0 || len(rl.evidence) != 1 || !strings.Contains(out, "state:  complete") {
		t.Fatalf("ssm=%d agent=%d: %s", h.win.n(), len(rl.evidence), out)
	}
	var a protocol.SnapshotArgs
	if err := json.Unmarshal(rl.evidence[0].Args, &a); err != nil || a.Reason != "INC-0042 web shell" || a.Hours != 6 {
		t.Fatalf("args %s", rl.evidence[0].Args)
	}
	var g protocol.Grant
	if err := json.Unmarshal([]byte(rl.ext[protocol.IncidentExtension]), &g); err != nil || g.Tool != protocol.ToolIncidentSnapshot || g.Reason != a.Reason {
		t.Fatalf("grant %+v %v", g, err)
	}
	if !strings.Contains(rl.ext[ca.WinPathsExtension], "allow") {
		t.Fatalf("Windows path policy missing: %v", rl.ext)
	}
}

func TestMemoryCaptureTwoPersonRule(t *testing.T) {
	dir := t.TempDir()
	sl := &streamLive{payload: bytes.Repeat([]byte("EMiL"), 4096)}
	until := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	pol := testPolicy + `
incident_mode:
  - { name: web, ids: [i-0aaaaaaaaaaaaaaa1], until: "` + until + `", memory_capture: true }
`
	h := newHarnessWith(t, pol, func(s *Server) { s.Live = sl; s.Evidence = &evidence.Dir{Path: dir} })
	cs, _ := h.session(t, h.tok["ops-bot"])
	args := map[string]any{"host": "web-staging", "reason": "INC-0042 memory of web"}
	ctx := context.Background()

	out, isErr := call(t, cs, protocol.ToolMemoryCapture, args)
	if !isErr || !strings.Contains(out, "second person's approval: request #1") || sl.n() != 0 {
		t.Fatalf("first call: %s", out)
	}
	// Asking again does not open a second request, and does not run.
	if out, _ = call(t, cs, protocol.ToolMemoryCapture, args); !strings.Contains(out, "request #1") || sl.n() != 0 {
		t.Fatalf("second call: %s", out)
	}
	// The requester cannot approve; a console user can.
	if _, err := h.st.DecideApproval(ctx, 1, "bot:ops-bot", true); err == nil {
		t.Fatal("self approval")
	}
	if _, err := h.st.DecideApproval(ctx, 1, "console:alice", true); err != nil {
		t.Fatal(err)
	}
	// An approval is bound to the reason.
	if out, _ := call(t, cs, protocol.ToolMemoryCapture, map[string]any{"host": "web-staging", "reason": "INC-0042 other"}); !strings.Contains(out, "request #2") || sl.n() != 0 {
		t.Fatalf("other reason: %s", out)
	}
	out, isErr = call(t, cs, protocol.ToolMemoryCapture, args)
	if isErr || sl.n() != 1 || !strings.Contains(out, "approved by console:alice") || !strings.Contains(out, "state:  complete") || strings.Contains(out, "EMiL") {
		t.Fatalf("approved call: %s", out)
	}
	var g protocol.Grant
	_ = json.Unmarshal([]byte(sl.ext[protocol.IncidentExtension]), &g)
	if g.Tool != protocol.ToolMemoryCapture || g.Approver != "console:alice" || g.Reason != "INC-0042 memory of web" {
		t.Fatalf("grant %+v", g)
	}
	// Single use: the next call opens a new request.
	if out, _ := call(t, cs, protocol.ToolMemoryCapture, args); !strings.Contains(out, "request #3") || sl.n() != 1 {
		t.Fatalf("reuse: %s", out)
	}
}

func TestMemoryCaptureNeedsMemoryIncidentMode(t *testing.T) {
	sl := &streamLive{}
	h := newHarnessWith(t, incidentPolicy(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)), func(s *Server) {
		s.Live = sl
		s.Evidence = &evidence.Dir{Path: t.TempDir()}
	})
	cs, _ := h.session(t, h.tok["ops-bot"])
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"host": "web-staging", "reason": "INC-0042 dump"}, "memory_capture: true"},
		{map[string]any{"host": "web-staging"}, "reason"},
		{map[string]any{"host": "iis-staging", "reason": "INC-0042 dump"}, "Linux-only"},
	} {
		if out, isErr := call(t, cs, protocol.ToolMemoryCapture, c.args); !isErr || !strings.Contains(out, c.want) {
			t.Errorf("%v: %s", c.args, out)
		}
	}
	if ap, _ := h.st.ListApprovals(context.Background(), 10); len(ap) != 0 || sl.n() != 0 {
		t.Fatalf("refused calls opened requests or ran: %v", ap)
	}
}
