//go:build unix

package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// fakeRoot answers one request per connection with st and body, and
// records the request.
func fakeRoot(t *testing.T, st protocol.RootStatus, body []byte) (string, chan protocol.RootRequest) {
	t.Helper()
	dir, err := os.MkdirTemp("", "smr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "r.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan protocol.RootRequest, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			var req protocol.RootRequest
			_ = json.Unmarshal(line, &req)
			got <- req
			_ = protocol.WriteStatus(c, st)
			_, _ = c.Write(body)
			c.Close()
		}
	}()
	return sock, got
}

func TestRootToolsGoToTheRootHelper(t *testing.T) {
	sock, got := fakeRoot(t, protocol.RootStatus{OK: true}, []byte("PROTO STATE\n"))
	h := New(pathpolicy.Default())
	h.Darwin = false // the Linux helper, on any build host
	h.RootSocket = sock
	h.AuthInfo = []byte("publickey ssh-ed25519-cert-v01@openssh.com AAAA\n")
	var out bytes.Buffer
	if err := h.Run(context.Background(), `{"tool":"proc_detail","args":{"pid":77}}`, &out); err != nil {
		t.Fatal(err)
	}
	req := <-got
	if req.Tool != protocol.ToolProcDetail || string(req.Args) != `{"pid":77}` || !strings.Contains(req.Auth, "cert-v01") {
		t.Errorf("forwarded %+v", req)
	}
	if out.String() != "PROTO STATE\n" {
		t.Errorf("output %q", out.String())
	}
	// Arguments are validated before anything is forwarded.
	if err := h.Run(context.Background(), `{"tool":"proc_detail","args":{"pid":"1; id"}}`, &out); !errors.Is(err, protocol.ErrInvalid) {
		t.Errorf("bad pid forwarded: %v", err)
	}
	select {
	case r := <-got:
		t.Errorf("invalid request reached the root helper: %+v", r)
	default:
	}
}

func TestRootRefusalIsARefusal(t *testing.T) {
	sock, _ := fakeRoot(t, protocol.RootStatus{Refused: true, Error: "incident mode is off"}, nil)
	h := New(pathpolicy.Default())
	h.Darwin = false // the Linux helper, on any build host
	h.RootSocket = sock
	err := h.Run(context.Background(), `{"tool":"net_connections"}`, &bytes.Buffer{})
	if !errors.Is(err, protocol.ErrInvalid) || !strings.Contains(err.Error(), "incident mode is off") {
		t.Fatalf("%v", err)
	}
}

func TestRootHelperAbsent(t *testing.T) {
	h := New(pathpolicy.Default())
	h.Darwin = false // the Linux helper, on any build host
	h.RootSocket = filepath.Join(t.TempDir(), "none.sock")
	err := h.Run(context.Background(), `{"tool":"net_connections"}`, &bytes.Buffer{})
	if !errors.Is(err, protocol.ErrInvalid) || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("%v", err)
	}
}

func TestRootTextCappedStreamsNot(t *testing.T) {
	big := bytes.Repeat([]byte("x"), protocol.MaxFileBytes+5000)
	sock, _ := fakeRoot(t, protocol.RootStatus{OK: true}, big)
	h := New(pathpolicy.Default())
	h.Darwin = false // the Linux helper, on any build host
	h.RootSocket = sock
	var out bytes.Buffer
	_ = h.Run(context.Background(), `{"tool":"persistence"}`, &out)
	if out.Len() > protocol.MaxFileBytes+200 || !strings.Contains(out.String(), "truncated") {
		t.Errorf("text not capped: %d", out.Len())
	}
	out.Reset()
	if err := h.Run(context.Background(), `{"tool":"incident_snapshot","args":{"reason":"INC-1"}}`, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != len(big) {
		t.Errorf("stream altered: %d bytes, want %d", out.Len(), len(big))
	}
}
