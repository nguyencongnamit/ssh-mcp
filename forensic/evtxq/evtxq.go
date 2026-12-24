// Package evtxq reads Windows .evtx files and emits one JSON object per
// matching event.
//
// Inputs are evidence from a possibly compromised host, so they are hostile:
// every chunk is parsed under recover(), a bad chunk is reported and skipped,
// and nothing is ever written next to the input.
package evtxq

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/evtx"
)

// Filter selects events. Zero values select everything.
type Filter struct {
	IDs      map[int]bool
	Since    time.Time
	Until    time.Time
	Provider string // case-insensitive substring of System.Provider.Name
	Contains string // case-insensitive substring of the event's JSON
	Limit    int    // stop after this many matches (0 = no limit)
}

// Event is the flattened record written as one JSON line.
type Event struct {
	Time     string          `json:"time"` // RFC 3339, UTC
	RecordID uint64          `json:"record_id"`
	ID       int             `json:"id"`
	Channel  string          `json:"channel,omitempty"`
	Provider string          `json:"provider,omitempty"`
	Computer string          `json:"computer,omitempty"`
	User     string          `json:"user_sid,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	File     string          `json:"file,omitempty"`
}

// Stats summarises one file.
type Stats struct {
	Chunks, BadChunks, Records, Matched int
}

// maxRecordsPerChunk bounds the record loop (64 KiB / 24-byte record header).
const maxRecordsPerChunk = 65536 / 24

// ErrLimit is returned by Scan when Filter.Limit was reached.
var ErrLimit = fmt.Errorf("limit reached")

// Scan parses r and calls emit for each event that passes f.
func Scan(r io.ReadSeeker, name string, f Filter, emit func(Event) error) (st Stats, err error) {
	chunks, err := safeChunks(r)
	if err != nil {
		return st, err
	}
	st.Chunks = len(chunks)
	for _, c := range chunks {
		// The parser loops from FirstEventRecNumber to LastEventRecNumber
		// without bounds; a forged header would spin for 2^64 iterations.
		// A 64 KiB chunk cannot hold more than a few thousand records.
		h := c.Header
		if h.LastEventRecNumber < h.FirstEventRecNumber || h.LastEventRecNumber-h.FirstEventRecNumber > maxRecordsPerChunk {
			st.BadChunks++
			continue
		}
		recs, perr := safeParse(c)
		if perr != nil {
			st.BadChunks++
			continue
		}
		for _, rec := range recs {
			st.Records++
			ev, ok := flatten(rec)
			if !ok {
				continue
			}
			ev.File = name
			if !f.match(ev) {
				continue
			}
			st.Matched++
			if err := emit(ev); err != nil {
				return st, err
			}
			if f.Limit > 0 && st.Matched >= f.Limit {
				return st, ErrLimit
			}
		}
	}
	return st, nil
}

func safeChunks(r io.ReadSeeker) (cs []*evtx.Chunk, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("malformed evtx header: %v", p)
		}
	}()
	return evtx.GetChunks(r)
}

func safeParse(c *evtx.Chunk) (recs []*evtx.EventRecord, err error) {
	defer func() {
		if p := recover(); p != nil {
			recs, err = nil, fmt.Errorf("malformed chunk: %v", p)
		}
	}()
	return c.Parse(0)
}

func flatten(rec *evtx.EventRecord) (Event, bool) {
	root, ok := rec.Event.(*ordereddict.Dict)
	if !ok {
		return Event{}, false
	}
	ev, ok := ordereddict.GetMap(root, "Event")
	if !ok {
		return Event{}, false
	}
	out := Event{RecordID: rec.Header.RecordID}
	if id, ok := ordereddict.GetInt(ev, "System.EventID.Value"); ok {
		out.ID = id
	} else if id, ok := ordereddict.GetInt(ev, "System.EventID"); ok {
		out.ID = id
	}
	out.Channel, _ = ordereddict.GetString(ev, "System.Channel")
	out.Provider, _ = ordereddict.GetString(ev, "System.Provider.Name")
	out.Computer, _ = ordereddict.GetString(ev, "System.Computer")
	out.User, _ = ordereddict.GetString(ev, "System.Security.UserID")
	out.Time = filetimeOrHeader(ev, rec.Header.FileTime)

	data := ordereddict.NewDict()
	for _, k := range []string{"EventData", "UserData"} {
		if v, ok := ev.Get(k); ok && v != nil {
			data.Set(k, v)
		}
	}
	if b, err := json.Marshal(data); err == nil && string(b) != "{}" {
		out.Data = b
	}
	return out, true
}

// filetimeOrHeader prefers System.TimeCreated.SystemTime (Unix seconds as a
// float in this parser) and falls back to the record header's FILETIME.
func filetimeOrHeader(ev *ordereddict.Dict, ft uint64) string {
	if v, ok := ev.Get("System"); ok {
		if sys, ok := v.(*ordereddict.Dict); ok {
			if tc, ok := sys.Get("TimeCreated"); ok {
				if tcd, ok := tc.(*ordereddict.Dict); ok {
					if st, ok := tcd.Get("SystemTime"); ok {
						if f, ok := st.(float64); ok && f > 0 && f < 1e11 {
							sec, frac := math.Modf(f)
							return time.Unix(int64(sec), int64(frac*1e9)).UTC().Format(time.RFC3339Nano)
						}
					}
				}
			}
		}
	}
	if ft == 0 {
		return ""
	}
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	if ft < epochDiff {
		return ""
	}
	ns := (ft - epochDiff) * 100
	return time.Unix(0, int64(ns)).UTC().Format(time.RFC3339Nano)
}

func (f Filter) match(ev Event) bool {
	if len(f.IDs) > 0 && !f.IDs[ev.ID] {
		return false
	}
	if !f.Since.IsZero() || !f.Until.IsZero() {
		t, err := time.Parse(time.RFC3339Nano, ev.Time)
		if err != nil {
			return false
		}
		if !f.Since.IsZero() && t.Before(f.Since) {
			return false
		}
		if !f.Until.IsZero() && t.After(f.Until) {
			return false
		}
	}
	if f.Provider != "" && !strings.Contains(strings.ToLower(ev.Provider), strings.ToLower(f.Provider)) {
		return false
	}
	if f.Contains != "" && !strings.Contains(strings.ToLower(string(ev.Data)), strings.ToLower(f.Contains)) {
		return false
	}
	return true
}
