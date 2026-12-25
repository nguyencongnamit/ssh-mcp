package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
)

func TestIncidentMode(t *testing.T) {
	now := time.Now().UTC()
	soon := now.Add(2 * time.Hour).Format(time.RFC3339)
	later := now.Add(48 * time.Hour).Format(time.RFC3339)
	past := now.Add(-time.Hour).Format(time.RFC3339)
	src := `
rules:
  - { who: { token: ir-bot }, hosts: { all: true }, tools: ["*"] }
incident_mode:
  - { name: web, ticket: INC-0042, ids: [i-0aaaaaaaaaaaaaaa1], until: "` + soon + `" }
  - { name: web-mem, ids: [i-0aaaaaaaaaaaaaaa1], until: "` + later + `", memory_capture: true }
  - { name: old, hosts: { tags: { env: [prod] } }, until: "` + past + `" }
`
	p, err := Parse([]byte(src), []string{"incident_snapshot", "memory_capture"})
	if err != nil {
		t.Fatal(err)
	}
	web := inventory.Host{ID: "i-0aaaaaaaaaaaaaaa1"}
	db := inventory.Host{ID: "i-0bbbbbbbbbbbbbbb2", Tags: map[string]string{"env": "prod"}}
	other := inventory.Host{ID: "i-0ccccccccccccccc3"}

	if in := p.IncidentFor(web, "incident_snapshot", now); !in.On || in.Entry != "web-mem" {
		t.Fatalf("latest-ending entry should win: %+v", in)
	}
	if in := p.IncidentFor(web, "memory_capture", now); !in.On || in.Entry != "web-mem" {
		t.Fatalf("%+v", in)
	}
	if in := p.IncidentFor(web, "incident_snapshot", now.Add(72*time.Hour)); in.On || !strings.Contains(in.Reason, "expired") {
		t.Fatalf("after until: %+v", in)
	}
	if in := p.IncidentFor(db, "incident_snapshot", now); in.On || !strings.Contains(in.Reason, "expired at") {
		t.Fatalf("expired entry: %+v", in)
	}
	if in := p.IncidentFor(db, "memory_capture", now); in.On {
		t.Fatalf("memory without memory_capture: %+v", in)
	}
	if in := p.IncidentFor(other, "incident_snapshot", now); in.On || !strings.Contains(in.Reason, "no incident_mode entry") {
		t.Fatalf("uncovered host: %+v", in)
	}
}

func TestIncidentModeValidation(t *testing.T) {
	far := time.Now().Add(40 * 24 * time.Hour).Format(time.RFC3339)
	ok := time.Now().Add(time.Hour).Format(time.RFC3339)
	for _, e := range []string{
		`{ ids: [i-1], until: "` + ok + `" }`,                                      // no name
		`{ name: a, until: "` + ok + `" }`,                                         // no hosts
		`{ name: a, ids: [i-1], hosts: { all: true }, until: "` + ok + `" }`,       // both
		`{ name: a, ids: [i-1] }`,                                                  // no until
		`{ name: a, ids: [i-1], until: "` + far + `" }`,                            // too far
		`{ name: a, ids: [i-1], until: "tomorrow" }`,                               // not a time
		`{ name: a, ids: [i-1], until: "` + ok + `", ticket: "x; rm" }`,            // ticket
		`{ name: a, hosts: { all: true, tags: { a: [b] } }, until: "` + ok + `" }`, // all+tags
		`{ name: a, ids: [i-1], until: "` + ok + `", memory: true }`,               // unknown field
	} {
		if _, err := Parse([]byte("rules: []\nincident_mode:\n  - "+e+"\n"), nil); err == nil {
			t.Errorf("accepted %s", e)
		}
	}
}
