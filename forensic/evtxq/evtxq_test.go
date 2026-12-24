package evtxq

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sample returns a public sample log shipped with the parser module, so the
// repository carries no evidence of its own.
func sample(t testing.TB, name string) []byte {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "www.velocidex.com/golang/evtx").Output()
	if err != nil {
		t.Skipf("module dir: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "testdata", name))
	if err != nil {
		t.Skipf("sample: %v", err)
	}
	return b
}

func scanAll(t *testing.T, b []byte, f Filter) ([]Event, Stats, error) {
	var evs []Event
	st, err := Scan(bytes.NewReader(b), "s.evtx", f, func(e Event) error { evs = append(evs, e); return nil })
	return evs, st, err
}

func TestScanFilters(t *testing.T) {
	b := sample(t, "Security.evtx")
	all, st, err := scanAll(t, b, Filter{})
	if err != nil || len(all) == 0 || st.BadChunks != 0 {
		t.Fatalf("all: n=%d st=%+v err=%v", len(all), st, err)
	}
	logons, _, _ := scanAll(t, b, Filter{IDs: map[int]bool{4624: true}})
	if len(logons) == 0 || len(logons) >= len(all) {
		t.Fatalf("id filter: %d of %d", len(logons), len(all))
	}
	for _, e := range logons {
		if e.ID != 4624 || e.Channel != "Security" || e.Time == "" || e.File != "s.evtx" {
			t.Fatalf("bad event %+v", e)
		}
	}
	first, _ := time.Parse(time.RFC3339Nano, logons[0].Time)
	later, _, _ := scanAll(t, b, Filter{IDs: map[int]bool{4624: true}, Since: first.Add(time.Second)})
	if len(later) >= len(logons) {
		t.Fatalf("since filter did not narrow: %d vs %d", len(later), len(logons))
	}
	none, _, _ := scanAll(t, b, Filter{Until: first.Add(-time.Hour * 24 * 365)})
	if len(none) != 0 {
		t.Fatalf("until filter: %d", len(none))
	}
	lim, _, err := scanAll(t, b, Filter{Limit: 3})
	if err != ErrLimit || len(lim) != 3 {
		t.Fatalf("limit: n=%d err=%v", len(lim), err)
	}
	sys, _, _ := scanAll(t, b, Filter{Contains: "svchost.exe", Provider: "security-auditing"})
	if len(sys) == 0 {
		t.Fatal("contains/provider filter matched nothing")
	}
}

func TestScanRejectsNonEvtx(t *testing.T) {
	if _, _, err := scanAll(t, []byte("not an evtx file at all"), Filter{}); err == nil {
		t.Fatal("want error")
	}
}

// FuzzScan feeds corrupted logs: the parser must never panic out of Scan.
func FuzzScan(f *testing.F) {
	f.Add(sample(f, "Security_1_record.evtx"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Scan(bytes.NewReader(b), "f", Filter{Limit: 50}, func(Event) error { return nil })
	})
}

func TestScanSurvivesCorruption(t *testing.T) {
	b := sample(t, "Security_1_record.evtx")
	for _, off := range []int{0x1000 + 0x200, 0x1000 + 0x210, 0x1000 + 0x400, 0x1000 + 0x800} {
		if off+64 > len(b) {
			continue
		}
		c := append([]byte(nil), b...)
		for i := 0; i < 64; i++ {
			c[off+i] = 0xff
		}
		_, _, _ = scanAll(t, c, Filter{}) // must not panic
	}
}
