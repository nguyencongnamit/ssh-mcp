package evidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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

func snapshotTar(t *testing.T, summary string, extra int) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	add := func(name string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	}
	add("SUMMARY.txt", []byte(summary))
	add("proc/all.txt", bytes.Repeat([]byte("x"), extra))
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

func framed(payload []byte, t *protocol.Trailer) []byte {
	var b bytes.Buffer
	fw := &protocol.FrameWriter{W: &b}
	_, _ = fw.Write(payload)
	if t != nil {
		_ = fw.Close(*t)
	}
	return b.Bytes()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func name(t *testing.T) string {
	n, err := Name("i-0aaaaaaaaaaaaaaa1", time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC), 42, "incident_snapshot", "tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReceiveSnapshot(t *testing.T) {
	dir := t.TempDir()
	sink, _ := New(Config{Dir: dir})
	payload := snapshotTar(t, "== look first ==\n- pid 4242 runs a deleted binary\n", 3<<20)
	res, err := Receive(context.Background(), sink, name(t), bytes.NewReader(framed(payload, &protocol.Trailer{SHA256: sum(payload), Bytes: int64(len(payload))})), 64<<20, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete || res.SHA256 != sum(payload) || !strings.Contains(res.Summary, "deleted binary") {
		t.Fatalf("%+v", res)
	}
	got, _ := os.ReadFile(filepath.Join(dir, name(t)))
	if !bytes.Equal(got, payload) {
		t.Fatal("stored object differs from the payload")
	}
	side, _ := os.ReadFile(filepath.Join(dir, name(t)+".sha256"))
	if string(side) != sum(payload)+"  20261225T010203Z-42-incident_snapshot.tar.gz\n" {
		t.Fatalf("sidecar %q", side)
	}
	st, _ := os.Stat(filepath.Join(dir, name(t)))
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v", st.Mode())
	}
	// Never overwritten.
	if _, err := Receive(context.Background(), sink, name(t), bytes.NewReader(framed(payload, &protocol.Trailer{SHA256: sum(payload), Bytes: int64(len(payload))})), 64<<20, true); err == nil {
		t.Fatal("existing evidence overwritten")
	}
}

func TestReceiveMarksBadStreams(t *testing.T) {
	payload := []byte(strings.Repeat("memory", 1000))
	for _, c := range []struct {
		name   string
		stream []byte
		max    int64
		want   string
	}{
		{"no trailer", framed(payload, nil), 1 << 20, "without a trailer"},
		{"hash mismatch", framed(payload, &protocol.Trailer{SHA256: sum([]byte("other")), Bytes: int64(len(payload))}), 1 << 20, "hash mismatch"},
		{"host error", framed(payload, &protocol.Trailer{SHA256: sum(payload), Bytes: int64(len(payload)), Error: "avml: killed"}), 1 << 20, "host stopped early"},
		{"too big", framed(payload, &protocol.Trailer{SHA256: sum(payload), Bytes: int64(len(payload))}), 100, "exceeded 100 bytes"},
		{"cut mid-frame", framed(payload, nil)[:500], 1 << 20, "without a trailer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			sink, _ := New(Config{Dir: dir})
			res, err := Receive(context.Background(), sink, name(t), bytes.NewReader(c.stream), c.max, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Complete || !strings.Contains(res.Problem, c.want) {
				t.Fatalf("%+v", res)
			}
			side, _ := os.ReadFile(filepath.Join(dir, name(t)+".sha256"))
			if !strings.Contains(string(side), "# INCOMPLETE: ") {
				t.Fatalf("sidecar does not say incomplete: %q", side)
			}
			if c.max == 100 {
				got, _ := os.ReadFile(filepath.Join(dir, name(t)))
				if len(got) != 100 {
					t.Fatalf("stored %d bytes past the cap", len(got))
				}
			}
		})
	}
}

func TestS3Args(t *testing.T) {
	sink, err := New(Config{S3: &S3{Bucket: "example-evidence", Prefix: "ssh-mcp/", Region: "eu-west-1", KMSKeyID: "alias/evidence"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var body []byte
	sink.(*S3Sink).Run = func(_ context.Context, r io.Reader, args ...string) error {
		got = args
		body, _ = io.ReadAll(r)
		return nil
	}
	uri, err := sink.Put(context.Background(), name(t), strings.NewReader("abc"), 3)
	if err != nil {
		t.Fatal(err)
	}
	want := "s3 cp - s3://example-evidence/ssh-mcp/i-0aaaaaaaaaaaaaaa1/20261225T010203Z-42-incident_snapshot.tar.gz --only-show-errors --no-progress --expected-size 3 --sse aws:kms --sse-kms-key-id alias/evidence --region eu-west-1"
	if strings.Join(got, " ") != want || string(body) != "abc" || !strings.HasPrefix(uri, "s3://example-evidence/ssh-mcp/i-0") {
		t.Fatalf("%v\n%s", got, uri)
	}
}

func TestConfigAndNames(t *testing.T) {
	for _, c := range []Config{
		{Dir: "relative/dir"},
		{Dir: "/x", S3: &S3{Bucket: "example-evidence"}},
		{S3: &S3{Bucket: "Bad_Bucket"}},
		{S3: &S3{Bucket: "example-evidence", Prefix: "../up"}},
		{S3: &S3{Bucket: "example-evidence", Prefix: "a b"}},
		{S3: &S3{Bucket: "example-evidence", Region: "--endpoint-url=http://x"}},
		{S3: &S3{Bucket: "example-evidence", KMSKeyID: "--debug"}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if s, err := New(Config{}); s != nil || err != nil {
		t.Fatal("empty config should mean no sink")
	}
	for _, h := range []string{"../etc", "a/b", "", "-x"} {
		if _, err := Name(h, time.Now(), 1, "incident_snapshot", "tar.gz"); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	sink := &Dir{Path: t.TempDir()}
	for _, n := range []string{"../x.sha256", "a/../../x", "/abs"} {
		if _, err := sink.Put(context.Background(), n, strings.NewReader("x"), 1); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
}

func FuzzReceive(f *testing.F) {
	p := []byte("payload")
	f.Add(framed(p, &protocol.Trailer{SHA256: sum(p), Bytes: int64(len(p))}))
	f.Add([]byte{0, 0, 0, 0, '{', '}', '\n'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		dir := t.TempDir()
		sink := &Dir{Path: dir}
		res, err := Receive(context.Background(), sink, name(t), bytes.NewReader(b), 1<<16, true)
		if err != nil {
			return
		}
		got, _ := os.ReadFile(filepath.Join(dir, name(t)))
		if res.Complete && (sum(got) != res.SHA256 || int64(len(got)) != res.Bytes) {
			t.Fatalf("complete but stored object does not match: %+v", res)
		}
	})
}
