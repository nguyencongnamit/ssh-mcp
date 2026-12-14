package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Parallel tools/call requests within one MCP session must all succeed
// (observed against a live deployment: parallel calls got HTTP 400, while
// sequential ones worked).
func TestParallelCallsInOneSession(t *testing.T) {
	h := newHarness(t)
	h.live.delay = 200 * time.Millisecond
	h.live.out = "ok\n"
	cs, err := h.session(t, h.tok["ops-bot"])
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan string, n)
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: protocol.ToolPS, Arguments: map[string]any{"host": "web-staging"}})
			if err != nil {
				errs <- err.Error()
				return
			}
			if res.IsError {
				errs <- fmt.Sprint(res.Content)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if h.live.n() != n {
		t.Fatalf("want %d helper calls, got %d", n, h.live.n())
	}
	if took := time.Since(start); took > time.Duration(n)*h.live.delay/2 {
		t.Errorf("calls were serialised: %v for %d calls of %v", took, n, h.live.delay)
	}
}

// rawSession speaks streamable HTTP by hand, as simple scripted clients do.
type rawSession struct {
	t   *testing.T
	url string
	tok string
	sid string
}

func (r *rawSession) post(body string) (int, string, string) {
	r.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.url, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+r.tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if r.sid != "" {
		req.Header.Set("Mcp-Session-Id", r.sid)
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
}

func newRawSession(t *testing.T, h *harness) *rawSession {
	r := &rawSession{t: t, url: h.url, tok: h.tok["ops-bot"]}
	req, _ := http.NewRequest(http.MethodPost, h.url, bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`))
	req.Header.Set("Authorization", "Bearer "+r.tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	r.sid = resp.Header.Get("Mcp-Session-Id")
	if r.sid == "" {
		t.Fatalf("no session id (status %d)", resp.StatusCode)
	}
	if code, _, body := r.post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); code >= 300 {
		t.Fatalf("initialized: %d %s", code, body)
	}
	return r
}

func callBody(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"ps","arguments":{"host":"web-staging"}}}`, id)
}

// Parallel raw POSTs with distinct request IDs all succeed.
func TestParallelRawPOSTs(t *testing.T) {
	h := newHarness(t)
	h.live.delay = 200 * time.Millisecond
	h.live.out = "ok\n"
	r := newRawSession(t, h)
	var wg sync.WaitGroup
	for i := 1; i <= 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, body := r.post(callBody(i))
			if code != http.StatusOK || !strings.Contains(body, "untrusted-output") {
				t.Errorf("call %d: %d %s", i, code, body)
			}
		}()
	}
	wg.Wait()
}

// A plain-text 400 from the MCP layer (here: no Accept header) also comes
// back as a JSON-RPC error.
func TestPlainBadRequestBecomesJSONRPCError(t *testing.T) {
	h := newHarness(t)
	r := newRawSession(t, h)
	req, _ := http.NewRequest(http.MethodPost, r.url, bytes.NewBufferString(callBody(3)))
	req.Header.Set("Authorization", "Bearer "+r.tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", r.sid)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var msg rpcError
	if resp.StatusCode != http.StatusBadRequest || json.Unmarshal(b, &msg) != nil || msg.JSONRPC != "2.0" ||
		!strings.Contains(msg.Error.Message, "Accept") {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
	if h.live.n() != 0 {
		t.Fatal("refused request reached a host")
	}
}

// Reusing a request ID that is still in flight is a client bug (JSON-RPC
// IDs must be unique per session). The answer must be a JSON-RPC error that
// says so, not a bare 400.
func TestDuplicateInFlightIDGetsJSONRPCError(t *testing.T) {
	h := newHarness(t)
	h.live.delay = 500 * time.Millisecond
	r := newRawSession(t, h)
	type answer struct {
		code      int
		ctype     string
		body      string
		succeeded bool
	}
	answers := make(chan answer, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, ct, body := r.post(callBody(7))
			answers <- answer{code, ct, body, code == http.StatusOK && strings.Contains(body, "untrusted-output")}
		}()
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	close(answers)
	ok := 0
	for a := range answers {
		if a.succeeded {
			ok++
			continue
		}
		var msg struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Error   *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if !strings.HasPrefix(a.ctype, "application/json") || json.Unmarshal([]byte(a.body), &msg) != nil ||
			msg.Error == nil || string(msg.ID) != "7" || !strings.Contains(msg.Error.Message, "already in flight") {
			t.Errorf("duplicate ID: want a clear JSON-RPC error, got %d %q %s", a.code, a.ctype, a.body)
		}
	}
	if ok != 1 {
		t.Errorf("want exactly one call to run, got %d", ok)
	}
}
