# Architecture

ssh-mcp is one central server that AI agents talk to over the
[Model Context Protocol](https://modelcontextprotocol.io). It holds every
sensitive part: the SSH certificate authority, the policy and the audit log.
Targets trust only its short-lived certificates, and only as two read-only
users.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <img src="assets/architecture-light.svg" alt="ssh-mcp architecture: callers connect over MCP; the server authenticates, applies the kill switch and policy, then either issues a per-call SSH certificate to run a typed tool through the forced helper on the target, or runs free-form search in a no-network bubblewrap sandbox over a read-only sshfs mirror served by the helper's SFTP mode. Output passes size cap, redaction and an untrusted fence back to the caller, and every decision and result goes to the hash-chained audit log viewed in the admin console." width="100%">
</picture>

## Two tool paths

| Path | Used by | Runs where | Enforced by |
|---|---|---|---|
| **Live** | `host_overview`, `ps`, `listening_ports`, `journal`, `systemctl_status`, `failed_units`, `read_file`, `tail_file`, `list_dir` | on the target, as `agent-ro` | `ssh-mcp-helper`: fixed `execve` per tool, no shell |
| **Sandbox** | `sandbox_exec` (free-form `grep`, `awk`, `find`, `jq`) | on the server, inside bubblewrap | read-only sshfs mirror served by `ssh-mcp-helper --sftp` as `agent-sftp` |
| **Root report** (opt-in) | `net_connections`, `proc_detail`, `persistence`, `incident_snapshot`, `memory_capture` | on the target: `agent-ro`'s helper relays one typed request to the root helper over a unix socket | `ssh-mcp-helper --root-report`: systemd unit, seccomp, capability drop, signed grant |

No tool sends a raw command string to a target.

### Root report path

```mermaid
sequenceDiagram
  participant A as agent
  participant S as ssh-mcp server
  participant H as helper (agent-ro)
  participant R as root helper
  participant E as evidence sink
  A->>S: incident_snapshot(host, reason)
  S->>S: policy + incident_mode + sink check, audit allow
  S->>H: SSH, certificate with incident grant
  H->>R: /run/ssh-mcp/root.sock: {tool, args, certificate}
  R->>R: SO_PEERCRED, verify cert + grant, fork child, seccomp, read, drop caps
  R-->>H: status, then frames + SHA-256 trailer
  H-->>S: relayed unchanged
  S->>E: create-only object + .sha256
  S->>S: audit evidence (URI, hash), alert
  S-->>A: SUMMARY.txt (fenced) + server note (URI, hash)
```

Small reports (`net_connections`, `proc_detail`, `persistence`) come back
as text through the normal output pipeline. Archives and memory images go
only to the evidence sink. On Windows, `incident_snapshot` is collected by
the check-in agent when it is on the route (the same archive layout,
uploaded the same way); otherwise it is the fixed SSM document
`ssh-mcp-win-snapshot`, whose output the SSM Agent writes to the S3 sink.

## Two routes to a host

The tool paths above are reached over one of two routes, chosen per host by
`internal/route` ([routing](configuration.md#routing)):

- **ssh** (agentless): the server dials the host (SSM, direct or a jump host)
  with a per-call certificate.
- **agent**: the host's [check-in agent](agent.md) long-polls the server's
  agent listener over mTLS and runs the same helper code in-process. The
  per-call certificate travels inside a task signed by a separate task key.

```mermaid
sequenceDiagram
  participant A as MCP client
  participant S as ssh-mcp server
  participant Q as agent hub
  participant G as ssh-mcp-agent (agent-ro)
  participant B as evidence bucket
  G->>Q: GET /v1/tasks?wait=25 (mTLS, host cert)
  A->>S: read_file(host, path)
  S->>S: auth, policy, audit allow, route = agent
  S->>Q: task {host, tool, args hash, nonce, iat, exp, cert} signed by task key
  Q-->>G: signed task
  G->>G: verify signature, host, expiry, nonce; floor ∩ cert; run fixed tool
  G->>Q: POST /v1/results/{id}
  Q-->>S: result → size cap, redaction, untrusted fence
  S-->>A: fenced output
  Note over G,B: evidence tools only: presigned part PUTs straight to the bucket
```

## Life of a call

1. **Authenticate.** A bearer token is either an OIDC access token (people,
   keyed on tenant + object ID) or a hashed `smcp_` bot token.
2. **Kill switch.** A disabled identity, or a global stop, is refused first.
3. **Policy.** Deny by default; a rule must match the caller, the host's tags
   and the tool. Rate limits apply per rule.
4. **Audit `allow`/`deny`.** Every decision is appended to a hash-chained,
   optionally HMAC-keyed SQLite log with a call ID.
5. **Issue a certificate.** Ed25519, 5 minutes (live) or 15 minutes (mirror),
   principal `ssh-mcp-live` or `ssh-mcp-sftp`, `force-command` pinned, no
   `permit-*` extensions, `source-address` pinned, and the effective path
   policy embedded as the `ssh-mcp-paths@ssh-mcp` extension.
6. **Transport.** SSH over AWS SSM `AWS-StartSSHSession` (no inbound port 22),
   or direct SSH for non-AWS hosts.
7. **On the target.** sshd's `Match User` block forces the helper again.
   The helper refuses to run as root, re-verifies the certificate's CA from
   `SSH_USER_AUTH`, intersects the signed path policy with the host's own
   floor policy, and runs one fixed argv with a fixed environment and timeout.
8. **Output.** Capped, passed through the redaction filter, wrapped in an
   untrusted-data fence, and returned. Only size and redaction count are
   audited; output is never stored.

## Components

| Package | Responsibility |
|---|---|
| `cmd/ssh-mcp` | server and admin CLI (`serve`, `ca`, `token`, `kill`, `audit`, `policy`, `console`) |
| `cmd/ssh-mcp-helper` | installed on targets; live mode and `--sftp` mode |
| `internal/helper` | target boundary: tools, `secureOpen` (symlink/FIFO safe), read-only SFTP, cert policy |
| `internal/server` | MCP tools and the call pipeline |
| `internal/policy`, `internal/pathpolicy` | rules, rate limits, path allow/deny with `**/` globs |
| `internal/ca` | certificate issuance |
| `internal/transport`, `internal/live` | SSM and direct transports, SSH client |
| `internal/sandbox` | bubblewrap runner, mirror manager, cgroup v2 limits |
| `internal/redact` | secret patterns + entropy pass |
| `internal/rootreport` | root helper: socket server, seccomp, capabilities, the five reports |
| `internal/evidence` | evidence sinks (directory, S3), framed stream receive and hashing |
| `internal/store` | audit chain, kill switch, bot tokens, memory capture approvals, queries |
| `internal/authn`, `internal/identity` | OIDC and token auth, identity keys |
| `internal/console` | server-rendered admin UI |

See [threat-model.md](threat-model.md) for what each layer defends against.
