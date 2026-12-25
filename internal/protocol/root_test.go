package protocol

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRuntimeEvidenceArgs(t *testing.T) {
	bad := map[string][]string{
		ToolProcDetail:  {`{}`, `{"pid":0}`, `{"pid":-1}`, `{"pid":"1"}`, `{"pid":1.5}`, `{"pid":4194305}`, `{"pid":1,"path":"/"}`, `{"pid":1e3}`},
		ToolPersistence: {`{"days":"7"}`, `{"days":1,"path":"/etc"}`},
		ToolIncidentSnapshot: {`{}`, `{"reason":""}`, `{"reason":"ab"}`, `{"reason":"x;id"}`, `{"reason":"-rf"}`,
			`{"reason":"ok reason\n"}`, `{"reason":"` + strings.Repeat("a", 201) + `"}`, `{"reason":"INC-1","command":"id"}`},
		ToolMemoryCapture:  {`{}`, `{"reason":"$(id)"}`, `{"reason":"INC-1","pid":1}`},
		ToolNetConnections: {`{"all":true}`},
	}
	for tool, cases := range bad {
		for _, c := range cases {
			if _, err := Normalize(tool, json.RawMessage(c)); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s %s: accepted", tool, c)
			}
		}
	}
	v, err := Normalize(ToolPersistence, json.RawMessage(`{"days":5000}`))
	if err != nil || v.(*PersistenceArgs).Days != MaxPersistenceDays {
		t.Errorf("days not clamped: %v %v", v, err)
	}
	v, err = Normalize(ToolPersistence, nil)
	if err != nil || v.(*PersistenceArgs).Days != DefaultPersistenceDays {
		t.Errorf("days default: %v %v", v, err)
	}
	v, err = Normalize(ToolIncidentSnapshot, json.RawMessage(`{"reason":"INC-0042 web shell on w3wp","hours":100000,"days":-3}`))
	if err != nil {
		t.Fatal(err)
	}
	a := v.(*SnapshotArgs)
	if a.Hours != MaxChangedHours || a.Days != DefaultPersistenceDays {
		t.Errorf("snapshot not clamped: %+v", a)
	}
	if v, err := Normalize(ToolProcDetail, json.RawMessage(`{"pid":4194304}`)); err != nil || v.(*ProcArgs).PID != MaxPID {
		t.Errorf("max pid refused: %v", err)
	}
}

func TestRootRequest(t *testing.T) {
	if _, err := ParseRootRequest([]byte(`{"tool":"read_file","args":{"path":"/etc/shadow"},"auth":"x"}`)); err == nil {
		t.Error("a non-root tool reached the root helper")
	}
	if _, err := ParseRootRequest(bytes.Repeat([]byte("a"), MaxRootRequestBytes+1)); err == nil {
		t.Error("oversize root request accepted")
	}
	if _, err := ParseRootRequest([]byte(`{"tool":"net_connections","auth":"x","sudo":true}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if r, err := ParseRootRequest([]byte(`{"tool":"net_connections","auth":"x"}`)); err != nil || r.Tool != ToolNetConnections {
		t.Errorf("valid request refused: %v", err)
	}
	for _, tool := range RootTools {
		if !IsRootTool(tool) {
			t.Errorf("%s not a root tool", tool)
		}
	}
	if IsRootTool(ToolReadFile) || IsStreamTool(ToolProcDetail) || !IsIncidentTool(ToolMemoryCapture) {
		t.Error("tool classes wrong")
	}
}

func TestFramesRoundTrip(t *testing.T) {
	payload := make([]byte, 3*MaxFrame+17)
	_, _ = rand.Read(payload)
	var buf bytes.Buffer
	fw := &FrameWriter{W: &buf}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(Trailer{SHA256: "abc", Bytes: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	fr := &FrameReader{R: bufio.NewReader(&buf)}
	got, err := io.ReadAll(fr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) || fr.Trailer == nil || fr.Trailer.Bytes != int64(len(payload)) {
		t.Fatalf("round trip: %d bytes, trailer %+v", len(got), fr.Trailer)
	}
}

func TestFramesCutShort(t *testing.T) {
	var buf bytes.Buffer
	fw := &FrameWriter{W: &buf}
	_, _ = fw.Write([]byte("partial evidence"))
	cut := buf.Bytes()[:buf.Len()-3] // connection dropped mid-frame
	_, err := io.ReadAll(&FrameReader{R: bufio.NewReader(bytes.NewReader(cut))})
	if !errors.Is(err, ErrNoTrailer) {
		t.Fatalf("truncated stream: %v", err)
	}
	// No trailer after the end marker.
	_, err = io.ReadAll(&FrameReader{R: bufio.NewReader(bytes.NewReader([]byte{0, 0, 0, 0}))})
	if !errors.Is(err, ErrNoTrailer) {
		t.Fatalf("missing trailer: %v", err)
	}
	// Oversize frame header.
	_, err = io.ReadAll(&FrameReader{R: bufio.NewReader(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}))})
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("oversize frame accepted: %v", err)
	}
	// Trailer with unknown fields.
	_, err = io.ReadAll(&FrameReader{R: bufio.NewReader(strings.NewReader("\x00\x00\x00\x00{\"sha256\":\"a\",\"bytes\":1,\"x\":1}\n"))})
	if err == nil {
		t.Fatal("trailer with unknown field accepted")
	}
}

func FuzzFrameReader(f *testing.F) {
	var buf bytes.Buffer
	fw := &FrameWriter{W: &buf}
	_, _ = fw.Write([]byte("hello"))
	_ = fw.Close(Trailer{SHA256: "x", Bytes: 5})
	f.Add(buf.Bytes())
	f.Add([]byte{0, 0, 0, 1})
	f.Add([]byte{0, 0, 0, 0, '{', '}', '\n'})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr := &FrameReader{R: bufio.NewReader(bytes.NewReader(b))}
		n, err := io.Copy(io.Discard, fr)
		if n > int64(len(b)) {
			t.Fatalf("read %d payload bytes from %d input bytes", n, len(b))
		}
		if err == nil && fr.Trailer == nil {
			t.Fatal("clean end without a trailer")
		}
	})
}

func FuzzRootRequest(f *testing.F) {
	for _, s := range []string{
		`{"tool":"proc_detail","args":{"pid":1},"auth":"x"}`,
		`{"tool":"incident_snapshot","args":{"reason":"INC-1","hours":5},"auth":""}`,
		`{"tool":"memory_capture","args":{"reason":"INC-1"},"auth":"x"}`,
		`{"tool":"persistence","args":{"days":91}}`,
		`{"tool":"read_file","args":{"path":"/etc/shadow"}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		req, err := ParseRootRequest(line)
		if err != nil {
			return
		}
		if !IsRootTool(req.Tool) {
			t.Fatalf("non-root tool %q accepted", req.Tool)
		}
		v, err := Normalize(req.Tool, req.Args)
		if err != nil {
			return
		}
		switch a := v.(type) {
		case *ProcArgs:
			if a.PID < 1 || a.PID > MaxPID {
				t.Fatalf("pid %d", a.PID)
			}
		case *PersistenceArgs:
			if a.Days < 1 || a.Days > MaxPersistenceDays {
				t.Fatalf("days %d", a.Days)
			}
		case *SnapshotArgs:
			if !ValidReason(a.Reason) || a.Hours < 1 || a.Hours > MaxChangedHours || a.Days < 1 || a.Days > MaxPersistenceDays {
				t.Fatalf("snapshot args %+v", a)
			}
			if strings.ContainsAny(a.Reason, "\n\r\x00$`;|&<>\"'\\") {
				t.Fatalf("reason %q", a.Reason)
			}
		case *MemoryArgs:
			if !ValidReason(a.Reason) {
				t.Fatalf("reason %q", a.Reason)
			}
		}
	})
}
