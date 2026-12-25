//go:build linux

package rootreport

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// unpack deframes a snapshot stream, checks its trailer and returns the
// archive members in order.
func unpack(t *testing.T, body string) ([]string, map[string]string) {
	t.Helper()
	fr := &protocol.FrameReader{R: bufio.NewReader(strings.NewReader(body))}
	payload, err := io.ReadAll(fr)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if fr.Trailer == nil || fr.Trailer.Error != "" || fr.Trailer.SHA256 != hex.EncodeToString(sum[:]) || fr.Trailer.Bytes != int64(len(payload)) {
		t.Fatalf("trailer %+v does not match the payload", fr.Trailer)
	}
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var order []string
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		order = append(order, h.Name)
		files[h.Name] = string(b)
	}
	return order, files
}

func TestIncidentSnapshotFindsAnImplant(t *testing.T) {
	// The "implant": a copy of sleep, deleted after start, holding an
	// outbound connection, with a token in its environment.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	sh, _ := exec.LookPath("bash")
	if sh == "" {
		t.Skip("bash needed for /dev/tcp")
	}
	dir := t.TempDir()
	implant := filepath.Join(dir, ".kworkerd")
	b, _ := os.ReadFile(sh)
	_ = os.WriteFile(implant, b, 0o755)
	_, port, _ := net.SplitHostPort(l.Addr().String())
	cmd := exec.Command(implant, "-c", "exec 3<>/dev/tcp/127.0.0.1/"+port+"; read -t 30 <&3")
	cmd.Env = []string{"BEACON_TOKEN=do-not-leak-77", "PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)
	_ = os.Remove(implant)

	c := testCA(t)
	r := reporter(c)
	auth := grant(t, c, protocol.Grant{Tool: protocol.ToolIncidentSnapshot, Reason: "INC-42 beacon", Until: time.Now().Add(time.Hour).Unix(), Call: 9})
	st, body := ask(t, r, protocol.ToolIncidentSnapshot, `{"reason":"INC-42 beacon","hours":999}`, auth)
	if !st.OK {
		t.Fatalf("%+v", st)
	}
	order, files := unpack(t, body)
	if order[0] != "SUMMARY.txt" || order[len(order)-1] != "MANIFEST.sha256" {
		t.Fatalf("member order %v", order)
	}
	sum := files["SUMMARY.txt"]
	pid := fmt.Sprint(cmd.Process.Pid)
	for _, want := range []string{
		"process " + pid + " (.kworkerd", "runs a DELETED binary", "(deleted)", "INC-42 beacon", "last 168 hours",
	} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary misses %q:\n%s", want, sum)
		}
	}
	// Loopback peers are listed, not flagged (the e2e test flags a real one).
	if !strings.Contains(files["net_connections.txt"], "127.0.0.1:"+port+" ") || !strings.Contains(files["net_connections.txt"], pid+"/.kworkerd") {
		t.Errorf("connection not attributed:\n%s", files["net_connections.txt"])
	}
	if !strings.Contains(files["processes.jsonl"], `"env_names":["BEACON_TOKEN","PATH"`) {
		t.Errorf("env names missing:\n%s", files["processes.jsonl"])
	}
	for name, body := range files {
		if strings.Contains(body, "do-not-leak-77") {
			t.Errorf("environment value in %s", name)
		}
	}
	// Every member is in the manifest with its hash.
	for _, line := range strings.Split(strings.TrimSpace(files["MANIFEST.sha256"]), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			t.Fatalf("manifest line %q", line)
		}
		h := sha256.Sum256([]byte(files[f[1]]))
		if hex.EncodeToString(h[:]) != f[0] {
			t.Errorf("manifest hash wrong for %s", f[1])
		}
	}
	if n := len(strings.Split(strings.TrimSpace(files["MANIFEST.sha256"]), "\n")); n != len(order)-1 {
		t.Errorf("manifest has %d entries for %d members", n, len(order)-1)
	}
}
