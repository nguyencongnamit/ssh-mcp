package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Journal is the optional evidence ring buffer: process starts, new
// established connections and logins, kept on disk for a bounded time and
// size so they are still there after the process that caused them is
// gone. It writes only under its own directory.
type Journal struct {
	Dir   string
	Hours int
	MaxMB int
	Now   func() time.Time
	// Sources produce events; Run polls them. Platform files fill this.
	Sources []func(emit func(Event))
	Every   time.Duration

	mu sync.Mutex
}

// Event is one journal line.
type Event struct {
	T       string `json:"t"`
	Kind    string `json:"kind"` // exec, net, login
	PID     int    `json:"pid,omitempty"`
	PPID    int    `json:"ppid,omitempty"`
	UID     int    `json:"uid"`
	Comm    string `json:"comm,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Local   string `json:"local,omitempty"`
	Remote  string `json:"remote,omitempty"`
	User    string `json:"user,omitempty"`
	TTY     string `json:"tty,omitempty"`
	From    string `json:"from,omitempty"`
	// AtStart marks a connection already open when the journal started:
	// a beacon set up before the agent must still be on the record.
	AtStart bool `json:"at_start,omitempty"`
}

func (j *Journal) now() time.Time {
	if j.Now != nil {
		return j.Now().UTC()
	}
	return time.Now().UTC()
}

// Append writes events to the current hour's segment.
func (j *Journal) Append(evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := os.MkdirAll(j.Dir, 0o700); err != nil {
		return err
	}
	name := filepath.Join(j.Dir, "journal-"+j.now().Format("2006010215")+".jsonl")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND|noFollow, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, e := range evs {
		if e.T == "" {
			e.T = j.now().Format(time.RFC3339)
		}
		b, _ := json.Marshal(e)
		w.Write(b)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (j *Journal) segments() ([]string, error) {
	m, err := filepath.Glob(filepath.Join(j.Dir, "journal-??????????.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Strings(m)
	return m, nil
}

// Prune drops segments older than Hours and the oldest beyond MaxMB.
func (j *Journal) Prune() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	segs, err := j.segments()
	if err != nil {
		return err
	}
	cut := j.now().Add(-time.Duration(j.Hours) * time.Hour).Format("2006010215")
	var keep []string
	for _, s := range segs {
		if strings.TrimSuffix(strings.TrimPrefix(filepath.Base(s), "journal-"), ".jsonl") < cut {
			_ = os.Remove(s)
			continue
		}
		keep = append(keep, s)
	}
	var total int64
	sizes := make([]int64, len(keep))
	for i, s := range keep {
		if fi, err := os.Lstat(s); err == nil {
			sizes[i] = fi.Size()
			total += fi.Size()
		}
	}
	limit := int64(j.MaxMB) << 20
	for i := 0; total > limit && i < len(keep); i++ {
		_ = os.Remove(keep[i])
		total -= sizes[i]
	}
	return nil
}

// Read returns the events of the last hours (0 = all kept), of kind
// ("" = all), newest last, at most max bytes (the newest are kept).
func (j *Journal) Read(hours int, kind string, max int) (string, error) {
	switch kind {
	case "", "exec", "net", "login":
	default:
		return "", fmt.Errorf("kind must be exec, net or login")
	}
	if hours < 0 || hours > j.Hours {
		return "", fmt.Errorf("hours must be 0-%d (the journal keeps %d)", j.Hours, j.Hours)
	}
	if hours == 0 {
		hours = j.Hours
	}
	j.mu.Lock()
	segs, err := j.segments()
	j.mu.Unlock()
	if err != nil {
		return "", err
	}
	from := j.now().Add(-time.Duration(hours) * time.Hour).Format(time.RFC3339)
	var lines []string
	size := 0
	for _, s := range segs {
		f, err := os.OpenFile(s, os.O_RDONLY|noFollow, 0)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.T < from || (kind != "" && e.Kind != kind) {
				continue
			}
			lines = append(lines, sc.Text())
			size += len(sc.Text()) + 1
			for size > max && len(lines) > 0 {
				size -= len(lines[0]) + 1
				lines = lines[1:]
			}
		}
		f.Close()
	}
	if len(lines) == 0 {
		return fmt.Sprintf("(no %s events in the last %d hours)\n", orAll(kind), hours), nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func orAll(k string) string {
	if k == "" {
		return "journal"
	}
	return k
}

// Run polls the sources until ctx ends.
func (j *Journal) Run(ctx context.Context) {
	every := j.Every
	if every == 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	prune := time.NewTicker(10 * time.Minute)
	defer prune.Stop()
	_ = j.Prune()
	for {
		var evs []Event
		for _, src := range j.Sources {
			src(func(e Event) { evs = append(evs, e) })
		}
		_ = j.Append(evs)
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			_ = j.Prune()
		case <-t.C:
		}
	}
}

var errNoJournal = errors.New("the evidence journal is not available on this platform")
