//go:build linux

package rootreport

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func fakeAVML(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "avml")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n[ \"$1 $2\" = \"--compress /dev/stdout\" ] || exit 9\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMemoryCaptureStreams(t *testing.T) {
	c := testCA(t)
	r := reporter(c)
	r.AVML = fakeAVML(t, "printf 'EMiL'; head -c 3000000 /dev/zero")
	auth := grant(t, c, protocol.Grant{Tool: protocol.ToolMemoryCapture, Reason: "INC-42 dump", Until: time.Now().Add(time.Hour).Unix(), Call: 3, Approver: "console:alice"})
	st, body := ask(t, r, protocol.ToolMemoryCapture, `{"reason":"INC-42 dump"}`, auth)
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	fr := &protocol.FrameReader{R: bufio.NewReader(strings.NewReader(body))}
	img, _ := io.ReadAll(fr)
	sum := sha256.Sum256(img)
	if len(img) != 3000004 || fr.Trailer == nil || fr.Trailer.Error != "" || fr.Trailer.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("len=%d trailer=%+v", len(img), fr.Trailer)
	}
}

func TestMemoryCaptureFailures(t *testing.T) {
	c := testCA(t)
	auth := grant(t, c, protocol.Grant{Tool: protocol.ToolMemoryCapture, Reason: "INC-42 dump", Until: time.Now().Add(time.Hour).Unix(), Call: 3, Approver: "console:alice"})
	ask1 := func(r *Reporter) (protocol.RootStatus, *protocol.Trailer) {
		st, body := ask(t, r, protocol.ToolMemoryCapture, `{"reason":"INC-42 dump"}`, auth)
		if !st.OK {
			return st, nil
		}
		fr := &protocol.FrameReader{R: bufio.NewReader(strings.NewReader(body))}
		_, _ = io.ReadAll(fr)
		return st, fr.Trailer
	}
	r := reporter(c)
	if st, _ := ask1(r); st.OK || !st.Refused || !strings.Contains(st.Error, "not installed") {
		t.Errorf("not installed: %+v", st)
	}
	r.AVML = fakeAVML(t, "printf partial; exit 3")
	if _, tr := ask1(r); tr == nil || !strings.Contains(tr.Error, "memory acquisition failed") {
		t.Errorf("failing tool: %+v", tr)
	}
	r.AVML = fakeAVML(t, "true")
	if _, tr := ask1(r); tr == nil || !strings.Contains(tr.Error, "no output") {
		t.Errorf("empty image: %+v", tr)
	}
	r.AVML = fakeAVML(t, "head -c 5000 /dev/zero")
	r.MaxMemoryBytes = 1000
	if _, tr := ask1(r); tr == nil || tr.Bytes != 1000 || !strings.Contains(tr.Error, "limit") {
		t.Errorf("over the cap: %+v", tr)
	}
	// A binary others can write is refused when owners are checked.
	r = reporter(c)
	r.AVML = fakeAVML(t, "true")
	_ = os.Chmod(r.AVML, 0o777)
	r.CheckBinOwner = true
	if st, _ := ask1(r); st.OK || !strings.Contains(st.Error, "writable by others") {
		t.Errorf("writable binary: %+v", st)
	}
}
