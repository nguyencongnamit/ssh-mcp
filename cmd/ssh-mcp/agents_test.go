package main

import (
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/cloudid"
)

// An identity of a kind the server does not check counts as none, unless
// identities are required; a kind it checks is verified.
func TestIdentityCheck(t *testing.T) {
	ec2 := cloudid.Verifiers{EC2: &cloudid.EC2Verifier{}}
	gcpTok := &agentproto.Identity{Kind: cloudid.KindGCP, Document: "a.b.c"}
	if label, err := identityCheck(ec2, false)("h", gcpTok); err != nil || !strings.Contains(label, "unverified gcp") {
		t.Errorf("unchecked kind, not required: %q %v", label, err)
	}
	if _, err := identityCheck(ec2, true)("h", gcpTok); err == nil {
		t.Error("unchecked kind accepted when identities are required")
	}
	if _, err := identityCheck(ec2, false)("h", &agentproto.Identity{Kind: cloudid.KindEC2, Document: "{}", Signature: "AA=="}); err == nil {
		t.Error("a checked kind must verify")
	}
	if _, err := identityCheck(ec2, false)("h", nil); err == nil {
		t.Error("nil identity")
	}
}
