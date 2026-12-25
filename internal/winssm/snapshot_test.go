package winssm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSnapshotDocument(t *testing.T) {
	d, ok := ByTool("incident_snapshot")
	if !ok || !d.S3Output || d.Name(DefaultPrefix) != "ssh-mcp-win-snapshot" {
		t.Fatalf("%+v", d)
	}
	c, err := d.Content()
	if err != nil {
		t.Fatal(err)
	}
	var doc ssmDoc
	if err := json.Unmarshal(c, &doc); err != nil {
		t.Fatal(err)
	}
	src := strings.Join(func() []string {
		var l []string
		for _, x := range doc.MainSteps[0].Inputs["runCommand"].([]any) {
			l = append(l, x.(string))
		}
		return l
	}(), "\n")
	for _, inc := range d.Includes {
		fn := "Get-SshMcpSnap" + strings.ToUpper(inc[:1]) + inc[1:]
		if !strings.Contains(src, "function "+fn+" {") || !strings.Contains(src, "try { "+fn+" }") {
			t.Errorf("%s not defined or not called", fn)
		}
	}
	// The whole rendered document passes the read-only lint, line by line.
	for i, line := range strings.Split(src, "\n") {
		code := line
		if j := strings.Index(code, "#"); j >= 0 && !strings.Contains(code[:j], "'") {
			code = code[:j]
		}
		for _, h := range lintLine(code) {
			t.Errorf("line %d: %q: %s", i+1, h, strings.TrimSpace(line))
		}
	}
	// Only Reason and Hours (plus the common two) come from the caller.
	if len(doc.Parameters) != 4 || doc.Parameters["Reason"].AllowedPattern == "" || doc.Parameters["Hours"].InterpolationType != "ENV_VAR" {
		t.Fatalf("parameters %+v", doc.Parameters)
	}
	if doc.MainSteps[0].Inputs["timeoutSeconds"] != "900" {
		t.Fatal("timeout")
	}
}

func TestSnapshotArgs(t *testing.T) {
	c, err := Normalize("incident_snapshot", json.RawMessage(`{"reason":"INC-0042 web shell","hours":500,"days":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Params["Reason"] != "INC-0042 web shell" || c.Params["Hours"] != "168" || c.Params["Offset"] != "0" {
		t.Fatalf("%v", c.Params)
	}
	for _, raw := range []string{`{}`, `{"reason":"x;id"}`, `{"reason":"ab"}`, `{"reason":"INC-1 ok","path":"C:\\x"}`} {
		if _, err := Normalize("incident_snapshot", json.RawMessage(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	// Output to S3 is mandatory and its location is validated.
	r := &Runner{AWSBin: "/nonexistent"}
	for _, b := range [][2]string{{"", "ir/x"}, {"Bad_Bucket", "ir/x"}, {"example-evidence", "../x"}, {"example-evidence", "a b"}} {
		c.OutputS3Bucket, c.OutputS3Prefix = b[0], b[1]
		if _, err := r.Run(t.Context(), win, c, "x"); err == nil || !strings.Contains(err.Error(), "evidence bucket") {
			t.Errorf("%v: %v", b, err)
		}
	}
}
