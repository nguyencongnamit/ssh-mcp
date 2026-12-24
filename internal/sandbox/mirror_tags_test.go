package sandbox

import (
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

func TestPrefixesForTags(t *testing.T) {
	m := &Mirrors{Prefixes: []string{"/var/log/"}, TagPrefixes: []TagPrefix{{Tag: "role", Value: "forensics", Prefixes: []string{"/forensics/"}}}}
	plain := m.PrefixesFor(inventory.Host{ID: "a", Tags: map[string]string{"role": "web"}})
	if len(plain) != 1 || plain[0] != "/var/log/" {
		t.Fatalf("plain host: %v", plain)
	}
	ir := m.PrefixesFor(inventory.Host{ID: "b", Tags: map[string]string{"role": "forensics"}})
	if len(ir) != 2 || ir[1] != "/forensics/" {
		t.Fatalf("forensic host: %v", ir)
	}
	if all := m.AllPrefixes(); len(all) != 2 {
		t.Fatalf("all: %v", all)
	}
}
