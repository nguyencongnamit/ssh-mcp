package agenthub_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/evidence"
)

// fakeS3 is a TLS S3 stand-in for multipart uploads: it checks each part's
// x-amz-checksum-sha256 against the body and refuses overwrites. Signature
// checks are covered by the SigV4 vectors and the MinIO integration test.
type fakeS3 struct {
	mu      sync.Mutex
	srv     *httptest.Server
	caFile  string
	objects map[string][]byte
	uploads map[string]map[int][]byte
	nparts  int
}

func newFakeS3(t *testing.T) *fakeS3 {
	f := &fakeS3{objects: map[string][]byte{}, uploads: map[string]map[int][]byte{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.caFile = filepath.Join(t.TempDir(), "s3-ca.pem")
	_ = os.WriteFile(f.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o644)
	return f
}

func (f *fakeS3) client() *evidence.S3Client {
	return &evidence.S3Client{Bucket: "evidence", Region: "us-east-1", Endpoint: f.srv.URL, HTTP: f.srv.Client(),
		Creds: func(_ context.Context) (evidence.Credentials, error) {
			return evidence.Credentials{AccessKeyID: "AK", SecretAccessKey: "SK"}, nil
		}}
}

func (f *fakeS3) object(k string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[k]
}

func (f *fakeS3) parts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nparts
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/evidence/")
	q := r.URL.Query()
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		id := fmt.Sprintf("up%d", len(f.uploads)+1)
		f.uploads[id] = map[int][]byte{}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", id)
	case r.Method == http.MethodPut && q.Has("partNumber"):
		sum := sha256.Sum256(body)
		if r.Header.Get("x-amz-checksum-sha256") != base64.StdEncoding.EncodeToString(sum[:]) || q.Get("X-Amz-Signature") == "" {
			http.Error(w, "<Error><Code>BadDigest</Code></Error>", http.StatusBadRequest)
			return
		}
		var n int
		fmt.Sscanf(q.Get("partNumber"), "%d", &n)
		f.uploads[q.Get("uploadId")][n] = body
		f.nparts++
		w.Header().Set("ETag", fmt.Sprintf(`"e%d"`, n))
	case r.Method == http.MethodPost && q.Has("uploadId"):
		parts := f.uploads[q.Get("uploadId")]
		var ns []int
		for n := range parts {
			ns = append(ns, n)
		}
		sort.Ints(ns)
		var all []byte
		for _, n := range ns {
			all = append(all, parts[n]...)
		}
		if _, ok := f.objects[key]; ok {
			http.Error(w, "<Error><Code>PreconditionFailed</Code></Error>", http.StatusPreconditionFailed)
			return
		}
		f.objects[key] = all
		fmt.Fprint(w, "<CompleteMultipartUploadResult/>")
	case r.Method == http.MethodDelete:
		delete(f.uploads, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		if _, ok := f.objects[key]; ok {
			http.Error(w, "<Error><Code>PreconditionFailed</Code></Error>", http.StatusPreconditionFailed)
			return
		}
		f.objects[key] = body
	default:
		http.Error(w, "unsupported", http.StatusBadRequest)
	}
}
