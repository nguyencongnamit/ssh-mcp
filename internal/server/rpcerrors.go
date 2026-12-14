package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// Concurrent tools/call requests within one MCP session are supported: each
// POST is its own stream and the handlers run in parallel. What a client
// cannot do is reuse a request ID that is still in flight in the same
// session (JSON-RPC IDs must be unique per session); the SDK then answers
// 400. Scripted clients that number every request 1 see exactly that when
// they go parallel. jsonRPCErrors makes every 400 from the MCP handler a
// JSON-RPC error body with a message that says what to fix, instead of a
// terse SDK string or a text/plain line.

var dupIDRe = regexp.MustCompile(`^duplicate in-flight request ID (.+)$`)

// jsonRPCErrors wraps the MCP handler. Successful responses, including SSE
// streams, pass through untouched; only 400 responses are buffered.
func jsonRPCErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ew := &errWriter{ResponseWriter: w}
		next.ServeHTTP(ew, r)
		if ew.captured {
			writeRPCError(w, ew.buf.Bytes(), ew.Header().Get("Content-Type"))
		}
	})
}

type errWriter struct {
	http.ResponseWriter
	captured bool
	wrote    bool
	buf      bytes.Buffer
}

func (e *errWriter) WriteHeader(code int) {
	if !e.wrote && code == http.StatusBadRequest {
		e.wrote, e.captured = true, true
		return
	}
	e.wrote = true
	e.ResponseWriter.WriteHeader(code)
}

func (e *errWriter) Write(b []byte) (int, error) {
	if e.captured {
		return e.buf.Write(b)
	}
	e.wrote = true
	return e.ResponseWriter.Write(b)
}

func (e *errWriter) Flush() {
	if e.captured {
		return
	}
	if f, ok := e.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the real writer.
func (e *errWriter) Unwrap() http.ResponseWriter { return e.ResponseWriter }

type rpcError struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data,omitempty"`
	} `json:"error"`
}

func writeRPCError(w http.ResponseWriter, body []byte, ctype string) {
	var e rpcError
	if !strings.HasPrefix(ctype, "application/json") || json.Unmarshal(body, &e) != nil || e.Error.Message == "" {
		e = rpcError{ID: json.RawMessage("null")}
		e.Error.Code = -32600 // invalid request
		e.Error.Message = "bad request: " + strings.TrimSpace(string(body))
	}
	e.JSONRPC = "2.0"
	if len(e.ID) == 0 {
		e.ID = json.RawMessage("null")
	}
	if m := dupIDRe.FindStringSubmatch(e.Error.Message); m != nil {
		e.Error.Message = "request ID " + m[1] + " is already in flight in this session; " +
			"concurrent calls are supported, but each needs its own JSON-RPC id"
	}
	out, _ := json.Marshal(e)
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write(append(out, '\n'))
}
