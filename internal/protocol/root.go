package protocol

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The root helper (ssh-mcp-helper --root-report) listens on a unix socket
// that only agent-ro can open. agent-ro's helper sends ONE line of JSON, a
// RootRequest, and reads back one RootStatus line followed by the body:
// plain text for the report tools, or a framed stream for the evidence
// tools.

// DefaultRootSocket is where the root helper listens.
const DefaultRootSocket = "/run/ssh-mcp/root.sock"

// MaxRootRequestBytes caps a root request line. It carries the session's
// certificate (SSH_USER_AUTH), which is a few kilobytes at most.
const MaxRootRequestBytes = 32 * 1024

// IncidentExtension is the certificate extension that grants one incident
// tool call. The server adds it only when the host is in incident mode
// (and, for memory_capture, a second person approved). The root helper
// re-verifies the certificate against the CA and refuses incident tools
// without a matching, unexpired grant.
const IncidentExtension = "ssh-mcp-incident@ssh-mcp"

// RootRequest is what agent-ro's helper sends to the root helper.
type RootRequest struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args,omitempty"`
	// Auth is the content of the session's SSH_USER_AUTH file (the
	// certificate the session logged in with).
	Auth string `json:"auth"`
}

// RootStatus is the first line of every root helper answer.
type RootStatus struct {
	OK      bool   `json:"ok"`
	Refused bool   `json:"refused,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Grant is the JSON value of IncidentExtension.
type Grant struct {
	Tool   string `json:"tool"`
	Reason string `json:"reason"`
	// Until is the end of the host's incident mode (Unix seconds).
	Until int64 `json:"until"`
	// Call is the audit ID of the call's allow record.
	Call int64 `json:"call"`
	// Approver is the console identity that approved memory_capture.
	Approver string `json:"approver,omitempty"`
}

// CheckGrant decodes an IncidentExtension value and checks it allows one
// call of tool with reason at now. Hosts run it on top of the certificate
// check: the root helper on Linux, the check-in agent on Windows.
func CheckGrant(js, tool, reason string, now time.Time) (*Grant, error) {
	var g Grant
	dec := json.NewDecoder(strings.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("incident grant: %v", err)
	}
	switch {
	case g.Tool != tool:
		return nil, fmt.Errorf("incident grant is for %q, not %q", g.Tool, tool)
	case g.Reason != reason:
		return nil, errors.New("incident grant reason does not match the request")
	case g.Call <= 0:
		return nil, errors.New("incident grant has no audit call ID")
	case !now.Before(time.Unix(g.Until, 0)):
		return nil, fmt.Errorf("incident mode for this host expired at %s", time.Unix(g.Until, 0).UTC().Format(time.RFC3339))
	case tool == ToolMemoryCapture && g.Approver == "":
		return nil, errors.New("memory_capture needs a second person's approval")
	}
	return &g, nil
}

// ParseRootRequest decodes and size-checks a root request line.
func ParseRootRequest(line []byte) (*RootRequest, error) {
	if len(line) == 0 {
		return nil, invalid("empty request")
	}
	if len(line) > MaxRootRequestBytes {
		return nil, invalid("request exceeds %d bytes", MaxRootRequestBytes)
	}
	var r RootRequest
	if err := DecodeStrict(line, &r); err != nil {
		return nil, err
	}
	if !IsRootTool(r.Tool) {
		return nil, invalid("not a root tool: %q", r.Tool)
	}
	return &r, nil
}

// ReadStatus reads the RootStatus line.
func ReadStatus(br *bufio.Reader) (RootStatus, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		return RootStatus{}, fmt.Errorf("root helper status: %w", err)
	}
	var st RootStatus
	if err := json.Unmarshal(line, &st); err != nil {
		return RootStatus{}, fmt.Errorf("root helper status: %w", err)
	}
	return st, nil
}

// WriteStatus writes the RootStatus line.
func WriteStatus(w io.Writer, st RootStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ------------------------------------------------------------------ frames

// MaxFrame is the largest stream frame.
const MaxFrame = 1 << 20

// Trailer ends a framed stream. The root helper computes SHA256 over the
// payload it sent; the server computes it again over what it received and
// refuses to record evidence if they differ.
type Trailer struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	// Error is set when the stream stopped early; the payload is then
	// incomplete and the server marks the object as such.
	Error string `json:"error,omitempty"`
}

// FrameWriter writes a framed stream: 4-byte big-endian length, payload;
// a zero length ends the payload and a JSON Trailer line follows.
type FrameWriter struct {
	W io.Writer
}

// Write sends p as one or more frames.
func (f *FrameWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := p
		if len(c) > MaxFrame {
			c = c[:MaxFrame]
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(c)))
		if _, err := f.W.Write(hdr[:]); err != nil {
			return n, err
		}
		m, err := f.W.Write(c)
		n += m
		if err != nil {
			return n, err
		}
		p = p[len(c):]
	}
	return n, nil
}

// Close ends the stream with t.
func (f *FrameWriter) Close(t Trailer) error {
	if _, err := f.W.Write([]byte{0, 0, 0, 0}); err != nil {
		return err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = f.W.Write(append(b, '\n'))
	return err
}

// ErrNoTrailer means the stream ended without its trailer (connection cut,
// helper killed, size limit reached).
var ErrNoTrailer = errors.New("evidence stream ended without a trailer")

// FrameReader reads a framed stream's payload; after io.EOF, Trailer holds
// the sender's trailer.
type FrameReader struct {
	R       *bufio.Reader
	Trailer *Trailer
	left    uint32
	done    bool
}

// Read implements io.Reader over the payload.
func (f *FrameReader) Read(p []byte) (int, error) {
	if f.done {
		return 0, io.EOF
	}
	for f.left == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(f.R, hdr[:]); err != nil {
			return 0, ErrNoTrailer
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n > MaxFrame {
			return 0, fmt.Errorf("evidence frame of %d bytes exceeds %d", n, MaxFrame)
		}
		if n == 0 {
			line, err := f.R.ReadString('\n')
			if err != nil {
				return 0, ErrNoTrailer
			}
			var t Trailer
			dec := json.NewDecoder(strings.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&t); err != nil {
				return 0, fmt.Errorf("evidence trailer: %w", err)
			}
			f.Trailer = &t
			f.done = true
			return 0, io.EOF
		}
		f.left = n
	}
	if uint32(len(p)) > f.left {
		p = p[:f.left]
	}
	n, err := f.R.Read(p)
	f.left -= uint32(n)
	if err == io.EOF {
		return n, ErrNoTrailer
	}
	return n, err
}
