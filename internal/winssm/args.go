package winssm

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// ErrInvalid wraps argument errors (refusals, not failures).
var ErrInvalid = errors.New("invalid request")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Call is a validated Windows tool call.
type Call struct {
	Doc    Doc
	Params map[string]string
	// PolicyPath is the path checked against windows_paths (file tools only),
	// in the "/c/dir/file" form; IsDir is true for list_dir.
	PolicyPath string
	IsDir      bool
	// OutputS3Bucket and OutputS3Prefix send the document's full output to
	// S3 (incident_snapshot); the server sets them from its evidence
	// config, never from arguments.
	OutputS3Bucket string
	OutputS3Prefix string
	// Wait overrides the runner's wait for this call.
	Wait time.Duration
}

// Args the Windows tools accept. Field names match the MCP schemas.
type (
	pageArgs struct {
		Offset int `json:"cursor,omitempty"`
	}
	psArgs struct {
		Limit  int    `json:"limit,omitempty"`
		Sort   string `json:"sort,omitempty"`
		Offset int    `json:"cursor,omitempty"`
	}
	netArgs struct {
		Scope  string `json:"scope,omitempty"`
		Offset int    `json:"cursor,omitempty"`
	}
	// read_file keeps the Linux meaning of offset (bytes into the file);
	// 16 KiB always fits one output page, so it has no cursor.
	readArgs struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset,omitempty"`
		Length int    `json:"length,omitempty"`
	}
	tailArgs struct {
		Path   string `json:"path"`
		Lines  int    `json:"lines,omitempty"`
		Offset int    `json:"cursor,omitempty"`
	}
	dirArgs struct {
		Path   string `json:"path"`
		Sort   string `json:"sort,omitempty"`
		Offset int    `json:"cursor,omitempty"`
	}
	eventArgs struct {
		Channel   string `json:"channel,omitempty"`
		IDs       []int  `json:"ids,omitempty"`
		Since     string `json:"since,omitempty"`
		Until     string `json:"until,omitempty"`
		MaxEvents int    `json:"max_events,omitempty"`
		Order     string `json:"order,omitempty"`
		Contains  string `json:"contains,omitempty"`
		Offset    int    `json:"cursor,omitempty"`
	}
	servicesArgs struct {
		State  string `json:"state,omitempty"`
		Offset int    `json:"cursor,omitempty"`
	}
	tasksArgs struct {
		IncludeMicrosoft bool `json:"include_microsoft,omitempty"`
		Offset           int  `json:"cursor,omitempty"`
	}
	snapshotArgs struct {
		Reason string `json:"reason"`
		Hours  int    `json:"hours,omitempty"`
		Days   int    `json:"days,omitempty"` // Linux persistence window; unused here
	}
	defenderArgs struct {
		MaxDetections int `json:"max_detections,omitempty"`
		Offset        int `json:"cursor,omitempty"`
	}
)

func clamp(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

// Normalize validates raw MCP arguments (without "host") for tool and
// returns the document parameters. Every parameter is then checked against
// the document's own allowedPattern, so a value SSM would refuse never
// leaves the server.
func Normalize(tool string, raw json.RawMessage) (*Call, error) {
	d, ok := ByTool(tool)
	if !ok {
		return nil, invalid("tool %q is not available on Windows hosts", tool)
	}
	c := &Call{Doc: d, Params: map[string]string{"Contract": "1"}}
	setOffset := func(o int) error {
		if o < 0 || o > 999999999 {
			return invalid("cursor out of range")
		}
		c.Params["Offset"] = strconv.Itoa(o)
		return nil
	}
	var err error
	switch tool {
	case "host_overview", "autoruns", "local_accounts", "iis_overview":
		var a pageArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			err = setOffset(a.Offset)
		}
	case "ps":
		var a psArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			c.Params["Limit"] = strconv.Itoa(clamp(a.Limit, 100, 500))
			c.Params["Sort"] = orDefault(a.Sort, "cpu")
			err = setOffset(a.Offset)
		}
	case "listening_ports":
		var a netArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			c.Params["Scope"] = orDefault(a.Scope, "all")
			err = setOffset(a.Offset)
		}
	case "read_file":
		var a readArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			if err = c.setPath(a.Path, false); err == nil {
				if a.Offset < 0 || a.Offset > 999999999999999 {
					return nil, invalid("offset out of range")
				}
				c.Params["FileOffset"] = strconv.FormatInt(a.Offset, 10)
				c.Params["Length"] = strconv.Itoa(clamp(a.Length, 16384, 16384))
				err = setOffset(0)
			}
		}
	case "tail_file":
		var a tailArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			if err = c.setPath(a.Path, false); err == nil {
				c.Params["Lines"] = strconv.Itoa(clamp(a.Lines, 200, 2000))
				err = setOffset(a.Offset)
			}
		}
	case "list_dir":
		var a dirArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			if err = c.setPath(a.Path, true); err == nil {
				c.Params["Sort"] = orDefault(a.Sort, "name")
				err = setOffset(a.Offset)
			}
		}
	case "event_log":
		var a eventArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			err = c.setEvents(a)
		}
	case "services":
		var a servicesArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			c.Params["State"] = orDefault(a.State, "all")
			err = setOffset(a.Offset)
		}
	case "scheduled_tasks":
		var a tasksArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			c.Params["IncludeMicrosoft"] = strconv.FormatBool(a.IncludeMicrosoft)
			err = setOffset(a.Offset)
		}
	case "defender_status":
		var a defenderArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			c.Params["MaxDetections"] = strconv.Itoa(clamp(a.MaxDetections, 50, 500))
			err = setOffset(a.Offset)
		}
	case "incident_snapshot":
		var a snapshotArgs
		if err = protocol.DecodeStrict(raw, &a); err == nil {
			if !protocol.ValidReason(a.Reason) {
				err = invalid("reason is required: 3-200 characters (letters, digits, space and _ . , : # / ( ) + = @ -)")
				break
			}
			c.Params["Reason"] = a.Reason
			c.Params["Hours"] = strconv.Itoa(clamp(a.Hours, protocol.DefaultChangedHours, protocol.MaxChangedHours))
			c.Params["Offset"] = "0"
		}
	default:
		return nil, invalid("tool %q has no argument mapping", tool)
	}
	if err != nil {
		if errors.Is(err, protocol.ErrInvalid) {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return c, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func (c *Call) setPath(p string, isDir bool) error {
	win, pol, err := CleanPath(p)
	if err != nil {
		return invalid("%v", err)
	}
	c.Params["Path"] = win
	c.PolicyPath, c.IsDir = pol, isDir
	return nil
}

const isoUTC = "2006-01-02T15:04:05Z"

func (c *Call) setEvents(a eventArgs) error {
	c.Params["Channel"] = orDefault(a.Channel, "System")
	if len(a.IDs) > 20 {
		return invalid("at most 20 event ids")
	}
	ids := make([]string, 0, len(a.IDs))
	for _, id := range a.IDs {
		if id < 0 || id > 65535 {
			return invalid("event id %d out of range", id)
		}
		ids = append(ids, strconv.Itoa(id))
	}
	c.Params["Ids"] = strings.Join(ids, ",")
	for _, t := range []struct{ name, v string }{{"Since", a.Since}, {"Until", a.Until}} {
		if t.v == "" {
			c.Params[t.name] = ""
			continue
		}
		tm, err := time.Parse(time.RFC3339, t.v)
		if err != nil {
			return invalid("%s must be RFC 3339, like 2026-12-09T10:00:00Z", strings.ToLower(t.name))
		}
		c.Params[t.name] = tm.UTC().Format(isoUTC)
	}
	c.Params["MaxEvents"] = strconv.Itoa(clamp(a.MaxEvents, 100, 500))
	c.Params["Order"] = orDefault(a.Order, "newest")
	c.Params["Contains"] = a.Contains
	if a.Offset < 0 || a.Offset > 999999999 {
		return invalid("cursor out of range")
	}
	c.Params["Offset"] = strconv.Itoa(a.Offset)
	return nil
}

// patterns holds every document parameter pattern, compiled once.
var patterns = func() map[string]*regexp.Regexp {
	m := map[string]*regexp.Regexp{}
	for _, d := range Docs {
		for _, p := range d.AllParams() {
			m[p.Pattern] = regexp.MustCompile(p.Pattern)
		}
	}
	return m
}()

// check validates every parameter against the document's allowedPattern and
// refuses parameters the document does not declare.
func (c *Call) check() error {
	for name, v := range c.Params {
		p, ok := c.Doc.Param(name)
		if !ok {
			return fmt.Errorf("internal: %s has no parameter %s", c.Doc.Tool, name)
		}
		if !patterns[p.Pattern].MatchString(v) {
			return invalid("%s: value not accepted", strings.ToLower(name))
		}
	}
	return nil
}
