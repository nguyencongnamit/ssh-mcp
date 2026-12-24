package hive

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sample(t testing.TB) []byte {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "www.velocidex.com/golang/regparser").Output()
	if err != nil {
		t.Skipf("module dir: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "testdata", "NTUSER.DAT"))
	if err != nil {
		t.Skipf("sample: %v", err)
	}
	return b
}

func TestWalk(t *testing.T) {
	b := sample(t)
	var rows []Row
	err := Walk(bytes.NewReader(b), "NTUSER.DAT", `Software\Microsoft\Windows\CurrentVersion\Run`, Options{}, func(r Row) error {
		rows = append(rows, r)
		return nil
	})
	if err != nil || len(rows) == 0 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if rows[0].Key != `Software\Microsoft\Windows\CurrentVersion\Run` || rows[0].Type != "REG_SZ" || rows[0].Data == "" {
		t.Fatalf("row %+v", rows[0])
	}
	if err := Walk(bytes.NewReader(b), "h", `No\Such\Key`, Options{}, func(Row) error { return nil }); err != ErrNotFound {
		t.Fatalf("missing key: %v", err)
	}
	n := 0
	err = Walk(bytes.NewReader(b), "h", `Software`, Options{Depth: 8, MaxRows: 10}, func(Row) error { n++; return nil })
	if err != ErrLimit || n != 10 {
		t.Fatalf("limit: n=%d err=%v", n, err)
	}
}

func FuzzWalk(f *testing.F) {
	b := sample(f)
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = Walk(bytes.NewReader(b), "f", `Software`, Options{Depth: 3, MaxRows: 100}, func(Row) error { return nil })
	})
}
