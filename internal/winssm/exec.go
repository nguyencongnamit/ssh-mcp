package winssm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

// Result of one document run.
type Result struct {
	Output    string
	ExitCode  int
	Status    string // SSM invocation status, e.g. Success, Failed, TimedOut
	CommandID string
	// OutputURI is where the full output went (S3Output documents).
	OutputURI string
}

// Runner sends documents with the AWS CLI (already a dependency of the SSM
// SSH transport), polls for the result and returns stdout.
type Runner struct {
	AWSBin string        // default "aws"
	Prefix string        // document name prefix, default DefaultPrefix
	Poll   time.Duration // default 1s
	// Wait bounds a whole call (send, run, poll), default 150s.
	Wait time.Duration
}

var (
	instanceRe = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	regionRe   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	profileRe  = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
	s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	s3PrefixRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9!_.*'()/-]{0,400}$`)
	commandRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Run executes c on host h. comment lands in the SSM command history and
// CloudTrail next to the call; it is cleaned to SSM's allowed characters.
func (r *Runner) Run(ctx context.Context, h inventory.Host, c *Call, comment string) (*Result, error) {
	if !h.IsWindows() {
		return nil, errors.New("not a windows host")
	}
	if !instanceRe.MatchString(h.ID) {
		return nil, fmt.Errorf("windows hosts need an EC2 instance ID, got %q", h.ID)
	}
	if h.Region != "" && !regionRe.MatchString(h.Region) {
		return nil, fmt.Errorf("invalid region %q", h.Region)
	}
	if h.Profile != "" && !profileRe.MatchString(h.Profile) {
		return nil, fmt.Errorf("invalid profile %q", h.Profile)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	prefix := r.Prefix
	if prefix == "" {
		prefix = DefaultPrefix
	}
	if !ValidPrefix(prefix) {
		return nil, fmt.Errorf("invalid document prefix %q", prefix)
	}
	hash, err := c.Doc.Hash()
	if err != nil {
		return nil, err
	}
	wait := r.Wait
	if wait == 0 {
		wait = 150 * time.Second
	}
	if c.Wait > 0 {
		wait = c.Wait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	params := map[string][]string{}
	for k, v := range c.Params {
		params[k] = []string{v}
	}
	pj, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	// pj always starts with '{', so the CLI never treats it as file:// or a URL.
	args := []string{
		"ssm", "send-command", "--output", "json",
		"--instance-ids", h.ID,
		"--document-name", c.Doc.Name(prefix),
		"--document-hash", hash, "--document-hash-type", "Sha256",
		"--parameters", string(pj),
		"--timeout-seconds", "30", // delivery timeout; the script has its own
		"--comment", cleanComment(comment),
	}
	if c.Doc.S3Output {
		if !s3BucketRe.MatchString(c.OutputS3Bucket) || !s3PrefixRe.MatchString(c.OutputS3Prefix) || strings.Contains(c.OutputS3Prefix, "..") {
			return nil, errors.New("this document writes to the evidence bucket, which is not configured")
		}
		args = append(args, "--output-s3-bucket-name", c.OutputS3Bucket, "--output-s3-key-prefix", c.OutputS3Prefix)
	}
	var sent struct {
		Command struct {
			CommandID string `json:"CommandId"`
		} `json:"Command"`
	}
	if err := r.aws(ctx, h, args, &sent); err != nil {
		return nil, fmt.Errorf("send-command: %w", err)
	}
	id := sent.Command.CommandID
	if !commandRe.MatchString(id) {
		return nil, fmt.Errorf("send-command returned no command id")
	}
	poll := r.Poll
	if poll == 0 {
		poll = time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return &Result{CommandID: id, Status: "Waiting"}, fmt.Errorf("gave up waiting for command %s: %w", id, ctx.Err())
		case <-time.After(poll):
		}
		var inv struct {
			Status                string `json:"Status"`
			ResponseCode          int    `json:"ResponseCode"`
			StandardOutputContent string `json:"StandardOutputContent"`
			StandardErrorContent  string `json:"StandardErrorContent"`
		}
		err := r.aws(ctx, h, []string{"ssm", "get-command-invocation", "--output", "json", "--command-id", id, "--instance-id", h.ID}, &inv)
		if err != nil {
			if strings.Contains(err.Error(), "InvocationDoesNotExist") {
				continue // not registered yet
			}
			return nil, fmt.Errorf("get-command-invocation: %w", err)
		}
		switch inv.Status {
		case "Pending", "InProgress", "Delayed":
			continue
		}
		res := &Result{Output: inv.StandardOutputContent, ExitCode: inv.ResponseCode, Status: inv.Status, CommandID: id}
		if c.Doc.S3Output {
			res.OutputURI = fmt.Sprintf("s3://%s/%s/%s/%s/", c.OutputS3Bucket, c.OutputS3Prefix, id, h.ID)
		}
		if inv.Status == "Success" {
			return res, nil
		}
		msg := strings.TrimSpace(inv.StandardErrorContent)
		if i := strings.Index(msg, "ssh-mcp:"); i >= 0 {
			msg = firstLine(msg[i:])
		} else {
			msg = firstLine(msg)
		}
		if msg == "" {
			msg = "no error text"
		}
		return res, fmt.Errorf("document %s ended %s (exit %d): %s", c.Doc.Name(prefix), inv.Status, inv.ResponseCode, msg)
	}
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// cleanComment keeps SSM's comment within 100 printable characters.
func cleanComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '_'
		}
		return r
	}, s)
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}

func (r *Runner) aws(ctx context.Context, h inventory.Host, args []string, out any) error {
	bin := r.AWSBin
	if bin == "" {
		bin = "aws"
	}
	if h.Region != "" {
		args = append(args, "--region", h.Region)
	}
	if h.Profile != "" {
		args = append(args, "--profile", h.Profile)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil
	b, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("%v: %s", err, firstLine(strings.TrimSpace(string(ee.Stderr))))
		}
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("parse aws output: %w", err)
	}
	return nil
}

// DescribeHash asks SSM for the default version's hash of one document, for
// `ssh-mcp windows verify`.
func (r *Runner) DescribeHash(ctx context.Context, h inventory.Host, d Doc) (string, string, error) {
	prefix := r.Prefix
	if prefix == "" {
		prefix = DefaultPrefix
	}
	var out struct {
		Document struct {
			Hash            string `json:"Hash"`
			HashType        string `json:"HashType"`
			DocumentVersion string `json:"DocumentVersion"`
		} `json:"Document"`
	}
	if err := r.aws(ctx, h, []string{"ssm", "describe-document", "--output", "json", "--name", d.Name(prefix)}, &out); err != nil {
		return "", "", err
	}
	if out.Document.HashType != "" && out.Document.HashType != "Sha256" {
		return "", "", fmt.Errorf("unexpected hash type %s", out.Document.HashType)
	}
	return out.Document.Hash, out.Document.DocumentVersion, nil
}
