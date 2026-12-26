// Package evidence stores incident evidence (snapshots, memory images) in a
// write-only sink, outside the agent's reach.
//
// The server receives an evidence stream from the host's root helper,
// checks its framing and SHA-256 trailer while copying it to the sink, and
// writes a ".sha256" sidecar next to it. Only a short summary ever goes
// back to the agent. The sink is configured by the operator; no tool
// argument can name a bucket, prefix or path.
package evidence

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// Config is the evidence section of the server config. Set exactly one of
// Dir or S3.
type Config struct {
	// Dir is a local directory (the test bed, or a mounted write-once
	// volume). Objects are created 0400 and never overwritten.
	Dir string `yaml:"dir"`
	S3  *S3    `yaml:"s3"`
}

// S3 is an S3 bucket and prefix, written with the AWS CLI (which the SSM
// transport already needs). The server's role needs s3:PutObject on
// bucket/prefix* and nothing else; turn on Object Lock for the bucket.
type S3 struct {
	Bucket  string `yaml:"bucket"`
	Prefix  string `yaml:"prefix"`
	Region  string `yaml:"region"`
	Profile string `yaml:"profile"`
	// KMSKeyID, if set, encrypts objects with this key (SSE-KMS); the
	// role then also needs kms:GenerateDataKey on it.
	KMSKeyID string `yaml:"kms_key_id"`
	// Endpoint is an S3-compatible endpoint (https://host:port, path-style
	// addressing), for stores other than AWS S3 and the test bed. Empty
	// means AWS S3.
	Endpoint string `yaml:"endpoint"`
	// CAFile adds a CA (PEM) for the endpoint's certificate.
	CAFile string `yaml:"ca_file"`
}

// Native returns the SigV4 client for this bucket: the check-in agent
// route uses it to create multipart uploads and presign their parts, so
// evidence goes from the host to the bucket without passing through the
// server.
func (c S3) Native() (*S3Client, error) {
	cl := &S3Client{Bucket: c.Bucket, Region: c.Region, Endpoint: c.Endpoint, KMSKeyID: c.KMSKeyID, Creds: DefaultCredentials(c.Profile)}
	if c.Region == "" {
		cl.Region = "us-east-1"
	}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("evidence.s3.ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("evidence.s3.ca_file: no certificate in %s", c.CAFile)
		}
		cl.HTTP = &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	}
	return cl, nil
}

// Sink stores evidence objects.
type Sink interface {
	// Put stores r under name (validated by the caller) and returns the
	// object's URI. size is an upper bound, used to size multipart uploads.
	Put(ctx context.Context, name string, r io.Reader, size int64) (string, error)
	// Describe is a one-line description for logs and the console.
	Describe() string
}

var (
	bucketRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixRe  = regexp.MustCompile(`^[A-Za-z0-9!_.*'()/-]{0,200}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	profileRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	kmsRe     = regexp.MustCompile(`^[A-Za-z0-9:/_.+=@-]{1,1000}$`)
	// NameRe is the shape of an object name the server builds:
	// <host>/<UTC time>-<call>-<tool>.<ext>.
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[0-9]{8}T[0-9]{6}Z-[0-9]{1,19}-[a-z_]{1,40}\.[a-z0-9.]{1,12}$`)
)

// New builds the configured sink, or returns nil when none is configured.
func New(c Config) (Sink, error) {
	switch {
	case c.Dir != "" && c.S3 != nil:
		return nil, errors.New("evidence: set dir or s3, not both")
	case c.Dir != "":
		if !filepath.IsAbs(c.Dir) {
			return nil, errors.New("evidence.dir must be absolute")
		}
		return &Dir{Path: c.Dir}, nil
	case c.S3 != nil:
		s := c.S3
		switch {
		case !bucketRe.MatchString(s.Bucket) || strings.Contains(s.Bucket, ".."):
			return nil, fmt.Errorf("evidence.s3.bucket %q is not a bucket name", s.Bucket)
		case !prefixRe.MatchString(s.Prefix) || strings.Contains(s.Prefix, ".."):
			return nil, fmt.Errorf("evidence.s3.prefix %q is not accepted", s.Prefix)
		case s.Region != "" && !regionRe.MatchString(s.Region):
			return nil, fmt.Errorf("evidence.s3.region %q is invalid", s.Region)
		case s.Profile != "" && !profileRe.MatchString(s.Profile):
			return nil, fmt.Errorf("evidence.s3.profile %q is invalid", s.Profile)
		case s.Endpoint != "" && !validEndpoint(s.Endpoint):
			return nil, fmt.Errorf("evidence.s3.endpoint %q must be an https:// URL with no path", s.Endpoint)
		case s.KMSKeyID != "" && (!kmsRe.MatchString(s.KMSKeyID) || strings.HasPrefix(s.KMSKeyID, "-")):
			return nil, fmt.Errorf("evidence.s3.kms_key_id %q is invalid", s.KMSKeyID)
		}
		return &S3Sink{Cfg: *s, Run: awsCLI}, nil
	}
	return nil, nil
}

// Name builds an object name for one call. host must be an inventory ID.
func Name(host string, now time.Time, call int64, tool, ext string) (string, error) {
	n := fmt.Sprintf("%s/%s-%d-%s.%s", host, now.UTC().Format("20060102T150405Z"), call, tool, ext)
	if !nameRe.MatchString(n) || strings.Contains(n, "..") {
		return "", fmt.Errorf("evidence object name %q not accepted", n)
	}
	return n, nil
}

func validName(n string) bool {
	return nameRe.MatchString(strings.TrimSuffix(n, ".sha256")) && !strings.Contains(n, "..")
}

// ------------------------------------------------------------------ dir

// Dir writes objects to a local directory.
type Dir struct{ Path string }

// Describe implements Sink.
func (d *Dir) Describe() string { return "dir " + d.Path }

// Put implements Sink. It never overwrites and never follows a link at the
// object itself.
func (d *Dir) Put(_ context.Context, name string, r io.Reader, _ int64) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("evidence object name %q not accepted", name)
	}
	p := filepath.Join(d.Path, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o400)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	return "file://" + filepath.ToSlash(p), f.Close()
}

// ------------------------------------------------------------------ s3

// S3Sink streams objects to S3 with "aws s3 cp - s3://...".
type S3Sink struct {
	Cfg S3
	// Run executes the AWS CLI with stdin; replaced in tests.
	Run func(ctx context.Context, stdin io.Reader, args ...string) error
}

// Describe implements Sink.
func (s *S3Sink) Describe() string { return "s3://" + s.Cfg.Bucket + "/" + s.Cfg.Prefix }

func (s *S3Sink) key(name string) string {
	p := strings.Trim(s.Cfg.Prefix, "/")
	if p == "" {
		return name
	}
	return p + "/" + name
}

// Location returns the bucket and key for name, for writers that upload
// themselves (SSM's own S3 output for Windows snapshots).
func (s *S3Sink) Location(name string) (bucket, key string, err error) {
	if !validName(name) {
		return "", "", fmt.Errorf("evidence object name %q not accepted", name)
	}
	return s.Cfg.Bucket, s.key(name), nil
}

// Put implements Sink.
func (s *S3Sink) Put(ctx context.Context, name string, r io.Reader, size int64) (string, error) {
	if !validName(name) {
		return "", fmt.Errorf("evidence object name %q not accepted", name)
	}
	uri := "s3://" + s.Cfg.Bucket + "/" + s.key(name)
	args := []string{"s3", "cp", "-", uri, "--only-show-errors", "--no-progress"}
	if size > 0 {
		args = append(args, "--expected-size", strconv.FormatInt(size, 10))
	}
	if s.Cfg.KMSKeyID != "" {
		args = append(args, "--sse", "aws:kms", "--sse-kms-key-id", s.Cfg.KMSKeyID)
	}
	if s.Cfg.Region != "" {
		args = append(args, "--region", s.Cfg.Region)
	}
	if s.Cfg.Profile != "" {
		args = append(args, "--profile", s.Cfg.Profile)
	}
	if s.Cfg.Endpoint != "" {
		args = append(args, "--endpoint-url", s.Cfg.Endpoint)
	}
	if s.Cfg.CAFile != "" {
		args = append(args, "--ca-bundle", s.Cfg.CAFile)
	}
	if err := s.Run(ctx, r, args...); err != nil {
		return "", err
	}
	return uri, nil
}

func awsCLI(ctx context.Context, stdin io.Reader, args ...string) error {
	cmd := exec.CommandContext(ctx, "aws", args...)
	cmd.Stdin = stdin
	var stderr strings.Builder
	cmd.Stderr = &limited{w: &stderr, n: 4096}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("aws s3 cp: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	_, _ = l.w.Write(p)
	return n, nil
}

// ------------------------------------------------------------------ receive

// Result describes a stored object.
type Result struct {
	URI    string
	SHA256 string
	Bytes  int64
	// Summary is the stream's SUMMARY.txt (snapshots only), at most
	// MaxSummary bytes. It came from the host: redact and fence it.
	Summary string
	// Complete is false when the stream ended early or the hashes differ;
	// the object is then kept (it may still help) and the sidecar says so.
	Complete bool
	Problem  string
}

// MaxSummary caps the summary taken from a snapshot.
const MaxSummary = 64 << 10

// Receive reads a framed evidence stream from r, stores the payload as name
// in sink and writes name+".sha256". If snapshot is true the payload is a
// tar.gz whose first member, SUMMARY.txt, is returned. max caps the
// payload; past it the stream is cut and marked incomplete.
func Receive(ctx context.Context, sink Sink, name string, r io.Reader, max int64, snapshot bool) (*Result, error) {
	fr := &protocol.FrameReader{R: bufio.NewReaderSize(r, 1<<20)}
	pr, pw := io.Pipe()
	type put struct {
		uri string
		err error
	}
	done := make(chan put, 1)
	go func() {
		uri, err := sink.Put(ctx, name, pr, max)
		_ = pr.CloseWithError(err) // unblock the writer if the upload failed
		done <- put{uri, err}
	}()

	h := sha256.New()
	cnt := &counter{}
	src := io.TeeReader(io.LimitReader(fr, max), io.MultiWriter(h, cnt, pw))
	res := &Result{}
	var readErr error
	if snapshot {
		res.Summary, readErr = firstMember(src)
	}
	if _, err := io.Copy(io.Discard, src); err != nil && readErr == nil {
		readErr = err
	}
	over := false
	if cnt.n == max {
		var b [1]byte
		n, _ := fr.Read(b[:])
		over = n > 0
	}
	_ = pw.Close()
	p := <-done
	if p.err != nil {
		return nil, fmt.Errorf("store evidence: %w", p.err)
	}
	res.URI, res.Bytes = p.uri, cnt.n
	res.SHA256 = hex.EncodeToString(h.Sum(nil))
	switch {
	case over:
		res.Problem = fmt.Sprintf("stream exceeded %d bytes and was cut", max)
	case fr.Trailer == nil:
		res.Problem = protocol.ErrNoTrailer.Error()
		if readErr != nil && !errors.Is(readErr, protocol.ErrNoTrailer) {
			res.Problem = readErr.Error()
		}
	case fr.Trailer.Error != "":
		res.Problem = "host stopped early: " + fr.Trailer.Error
	case fr.Trailer.SHA256 != res.SHA256 || fr.Trailer.Bytes != res.Bytes:
		res.Problem = fmt.Sprintf("hash mismatch: host sent sha256=%s bytes=%d, server received sha256=%s bytes=%d",
			fr.Trailer.SHA256, fr.Trailer.Bytes, res.SHA256, res.Bytes)
	default:
		res.Complete = true
	}
	side := res.SHA256 + "  " + baseName(name) + "\n"
	if !res.Complete {
		side += "# INCOMPLETE: " + res.Problem + "\n"
	}
	if _, err := sink.Put(ctx, name+".sha256", strings.NewReader(side), int64(len(side))); err != nil {
		return res, fmt.Errorf("store evidence checksum: %w", err)
	}
	return res, nil
}

func baseName(n string) string {
	if i := strings.LastIndexByte(n, '/'); i >= 0 {
		return n[i+1:]
	}
	return n
}

// firstMember returns SUMMARY.txt from the start of a tar.gz stream.
func firstMember(r io.Reader) (string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	hdr, err := tr.Next()
	if err != nil {
		return "", err
	}
	if hdr.Name != "SUMMARY.txt" {
		return "", fmt.Errorf("snapshot starts with %q, not SUMMARY.txt", hdr.Name)
	}
	b, err := io.ReadAll(io.LimitReader(tr, MaxSummary))
	return string(b), err
}

type counter struct{ n int64 }

func (c *counter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

func validEndpoint(e string) bool {
	u, err := url.Parse(e)
	return err == nil && u.Scheme == "https" && u.Host != "" && (u.Path == "" || u.Path == "/") && u.User == nil && u.RawQuery == ""
}
