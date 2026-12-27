package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEC2Platform(t *testing.T) {
	out := []byte(`{"Reservations":[{"Instances":[
	 {"InstanceId":"i-0aaaaaaaaaaaaaaa1","Platform":"windows","Tags":[{"Key":"ssh-mcp","Value":"enabled"},{"Key":"Name","Value":"win-1"}]},
	 {"InstanceId":"i-0bbbbbbbbbbbbbbb2","Tags":[{"Key":"ssh-mcp","Value":"enabled"}]},
	 {"InstanceId":"i-0ccccccccccccccc3","Platform":"windows","Tags":[{"Key":"ssh-mcp","Value":"no"}]}]}]}`)
	hs, err := parseEC2(out, "us-east-1", "p")
	if err != nil || len(hs) != 2 {
		t.Fatalf("hosts=%v err=%v", hs, err)
	}
	if !hs[0].IsWindows() || hs[1].IsWindows() || hs[1].OS != "linux" {
		t.Fatalf("os: %+v", hs)
	}
}

func TestStaticWindowsNeedsSSM(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "h.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadStatic(write("hosts:\n  - {id: i-0aaaaaaaaaaaaaaa1, os: windows}\n")); err != nil {
		t.Fatalf("windows over ssm: %v", err)
	}
	if _, err := LoadStatic(write("hosts:\n  - {id: w1, os: windows, transport: direct, address: 10.0.0.1:22}\n")); err == nil {
		t.Fatal("windows over direct must be refused")
	}
	if _, err := LoadStatic(write("hosts:\n  - {id: m1, os: macos, transport: agent}\n")); err != nil {
		t.Fatalf("macos over agent: %v", err)
	}
	for _, tr := range []string{"ssm", "direct, address: 10.0.0.2:22"} {
		if _, err := LoadStatic(write("hosts:\n  - {id: m1, os: macos, transport: " + tr + "}\n")); err == nil {
			t.Fatalf("macos over %s must be refused", tr)
		}
	}
	if _, err := LoadStatic(write("hosts:\n  - {id: w1, os: plan9}\n")); err == nil {
		t.Fatal("unknown os must be refused")
	}
}
