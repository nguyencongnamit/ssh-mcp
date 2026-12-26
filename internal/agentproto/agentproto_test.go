package agentproto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func task(tool string, args string) Task {
	return Task{V: Version, ID: NewID("tsk_"), Host: "web-1", Tool: tool, Args: json.RawMessage(args),
		ArgsSHA256: ArgsHash([]byte(args)), Nonce: NewNonce(), IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix(),
		Auth: "publickey ssh-ed25519-cert-v01@openssh.com AAAA", TimeoutSec: 30}
}

func keys(t *testing.T) []crypto.Signer {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return []crypto.Signer{ed, ec}
}

func TestSignVerify(t *testing.T) {
	for _, k := range keys(t) {
		s, err := Sign(k, task("ps", `{"sort":"cpu"}`))
		if err != nil {
			t.Fatal(err)
		}
		pemKey, _ := MarshalPublicKey(k.Public())
		pub, err := ParsePublicKey(pemKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Verify(s, pub, "web-1", now, &MemoryNonces{})
		if err != nil || got.Tool != "ps" {
			t.Fatalf("%T: %v %+v", k, err, got)
		}
	}
}

func resign(k crypto.Signer, mut func(*Task)) Signed {
	tk := task("ps", `{}`)
	mut(&tk)
	s, _ := Sign(k, tk)
	return s
}

func TestVerifyRefuses(t *testing.T) {
	k := keys(t)[0]
	other := keys(t)[0]
	good, _ := Sign(k, task("ps", `{}`))
	flip := func(s Signed) Signed {
		b, _ := base64.StdEncoding.DecodeString(s.Payload)
		b = []byte(strings.Replace(string(b), `"ps"`, `"sh"`, 1))
		s.Payload = base64.StdEncoding.EncodeToString(b)
		return s
	}
	unsigned := good
	unsigned.Sig = ""
	cases := map[string]struct {
		s    Signed
		want error
	}{
		"unsigned":      {unsigned, ErrBadSignature},
		"tampered tool": {flip(good), ErrBadSignature},
		"other key":     {func() Signed { s, _ := Sign(other, task("ps", `{}`)); return s }(), ErrBadSignature},
		"garbage":       {Signed{Payload: "!!", Sig: "!!"}, ErrMalformed},
		"wrong host":    {resign(k, func(t *Task) { t.Host = "web-2" }), ErrWrongHost},
		"expired":       {resign(k, func(t *Task) { t.IssuedAt -= 600; t.Expires = now.Unix() }), ErrExpired},
		"future":        {resign(k, func(t *Task) { t.IssuedAt += 300; t.Expires += 300 }), ErrExpired},
		"too long":      {resign(k, func(t *Task) { t.Expires = now.Add(2 * time.Hour).Unix() }), ErrMalformed},
		"args hash":     {resign(k, func(t *Task) { t.Args = json.RawMessage(`{"sort":"mem"}`) }), ErrMalformed},
		// Authentic but not in the catalog: refused, and the task comes
		// back so the agent can answer (checked below).
		"unknown tool": {resign(k, func(t *Task) { t.Tool = "exec" }), ErrUnknownTool},
		"shell tool":   {resign(k, func(t *Task) { t.Tool = "sh" }), ErrUnknownTool},
		"version":      {resign(k, func(t *Task) { t.V = 2 }), ErrMalformed},
		"short nonce":  {resign(k, func(t *Task) { t.Nonce = "x" }), ErrMalformed},
		"bad id":       {resign(k, func(t *Task) { t.ID = "../x" }), ErrMalformed},
		"no timeout":   {resign(k, func(t *Task) { t.TimeoutSec = 0 }), ErrMalformed},
		"upload on ps": {resign(k, func(t *Task) { t.Upload = &Upload{Key: "a/b"} }), ErrMalformed},
		"snapshot no upload": {resign(k, func(t *Task) {
			t.Tool, t.Args, t.ArgsSHA256 = "incident_snapshot", json.RawMessage(`{}`), ArgsHash([]byte(`{}`))
		}), ErrMalformed},
		"upload traversal": {resign(k, func(t *Task) {
			t.Tool, t.Upload = "incident_snapshot", &Upload{Key: "evidence/../other/x"}
		}), ErrMalformed},
	}
	for name, c := range cases {
		tk, err := Verify(c.s, k.Public(), "web-1", now, &MemoryNonces{})
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if (tk != nil) != (c.want == ErrUnknownTool) {
			t.Errorf("%s: task returned with a refusal: %v", name, tk)
		}
	}
	// A replayed unknown-tool task is a replay, not an answerable refusal.
	n := &MemoryNonces{}
	unk := cases["unknown tool"].s
	_, _ = Verify(unk, k.Public(), "web-1", now, n)
	if tk, err := Verify(unk, k.Public(), "web-1", now, n); !errors.Is(err, ErrReplay) || tk != nil {
		t.Errorf("replayed unknown tool: %v %v", tk, err)
	}
	// Unknown fields are refused even when signed.
	payload := `{"v":1,"id":"tsk_abcdefgh","host":"web-1","tool":"ps","args":{},"args_sha256":"` + ArgsHash([]byte(`{}`)) +
		`","nonce":"` + NewNonce() + `","iat":` + itoa(now.Unix()) + `,"exp":` + itoa(now.Unix()+60) + `,"auth":"x","timeout_s":5,"exec":"id"}`
	sig, _ := k.Sign(rand.Reader, append([]byte(signContext), payload...), crypto.Hash(0))
	s := Signed{Payload: base64.StdEncoding.EncodeToString([]byte(payload)), Sig: base64.StdEncoding.EncodeToString(sig)}
	if _, err := Verify(s, k.Public(), "web-1", now, &MemoryNonces{}); !errors.Is(err, ErrMalformed) {
		t.Errorf("extra field: %v", err)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestReplay(t *testing.T) {
	k := keys(t)[1]
	s, _ := Sign(k, task("ps", `{}`))
	n := &MemoryNonces{Now: func() time.Time { return now }}
	if _, err := Verify(s, k.Public(), "web-1", now, n); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(s, k.Public(), "web-1", now.Add(time.Second), n); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	// Survives a restart through Snapshot/Restore.
	n2 := &MemoryNonces{Now: func() time.Time { return now }}
	n2.Restore(n.Snapshot())
	if _, err := Verify(s, k.Public(), "web-1", now.Add(2*time.Second), n2); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after restore: %v", err)
	}
	// A full store refuses rather than forgetting.
	full := &MemoryNonces{Max: 1, Now: func() time.Time { return now }}
	s1, _ := Sign(k, task("ps", `{}`))
	s2, _ := Sign(k, task("ps", `{}`))
	_, _ = Verify(s1, k.Public(), "web-1", now, full)
	if _, err := Verify(s2, k.Public(), "web-1", now, full); !errors.Is(err, ErrReplay) {
		t.Fatalf("full store: %v", err)
	}
}

func TestCatalogHasNoExec(t *testing.T) {
	for _, tool := range Catalog {
		for _, part := range strings.Split(tool, "_") {
			switch part {
			case "exec", "shell", "sh", "bash", "script", "run", "download", "plugin", "eval", "cmd", "powershell", "command", "upload":
				t.Errorf("catalog entry %q looks like generic execution", tool)
			}
		}
	}
	if InCatalog("sandbox_exec") {
		t.Error("sandbox_exec (free-form) must never run on a host")
	}
}

func FuzzVerify(f *testing.F) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := Sign(k, task("ps", `{}`))
	f.Add(good.Payload, good.Sig)
	f.Add("", "")
	f.Fuzz(func(t *testing.T, payload, sig string) {
		tk, err := Verify(Signed{Payload: payload, Sig: sig}, k.Public(), "web-1", now, &MemoryNonces{})
		if err == nil && (payload != good.Payload || tk.Host != "web-1" || !InCatalog(tk.Tool)) {
			t.Fatalf("accepted a task it did not sign: %q", payload)
		}
	})
}
