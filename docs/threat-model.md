# Threat model

**The promise:** an agent using ssh-mcp cannot change a target. It cannot
write, delete or chmod files, signal or restart processes, open a shell, reach
the network from the sandbox, read root-only files, or reach a host the policy
does not grant.

The one exception to "root-only" is deliberate and narrow: on hosts
bootstrapped with `ROOT_REPORT=1`, a root helper returns fixed reports
(sockets, one process, persistence places, a snapshot, a memory image)
that need root to read. It never takes a command, path or pattern, and it
cannot write to the host either. See [Root helper](#root-helper-runtime-evidence).

**The biggest remaining risk** is secrets leaving through output, not writes.
Writes are blocked by the operating system; secret leaks are only filtered.

## Layers

Layers 1–4 are the hard boundary. Layers 5–7 narrow what is reachable and make
misuse visible.

| # | Layer | Enforced by | Guarantee | If bypassed |
|---|---|---|---|---|
| 1 | `agent-ro` / `agent-sftp` users | Linux DAC | non-root, no sudo, unusable password | base boundary |
| 2 | SSH certificate + `Match User` | sshd | forced helper, no pty, no forwarding, short TTL, source-address | layer 1 holds |
| 3 | `ssh-mcp-helper` | fixed `execve`, no shell | typed tools, schema-validated args, symlink-safe reads, path policy = host floor ∩ signed cert policy | layers 1–2 hold |
| 4 | Sandbox | bubblewrap + cgroup v2 | all namespaces unshared (no network), caps dropped, uid 65534, read-only root and mirror, pids/memory/time capped | the mirror is read-only at the source |
| 5 | Transport | AWS IAM + SSM | only `AWS-StartSSHSession`, only tagged hosts, no port 22 | still lands as `agent-ro` |
| 5a | Check-in agent (opt-in, per host) | mTLS + signed tasks + systemd sandbox | outbound only, fixed catalog, floor ∩ server policy, no listener, presigned uploads | runs as `agent-ro`: layers 1 and 3 still hold; see [below](#check-in-agent) |
| 6 | Policy | ssh-mcp server | who × host × tool, rate limits, deny by default | narrows reach only |
| 7 | Output pipeline | ssh-mcp server | size cap, redaction, untrusted fence | secrets may reach the LLM |
| 3r | Root helper (opt-in, `ROOT_REPORT=1`) | systemd unit + seccomp + capability drop + `SO_PEERCRED` | fixed reports only, typed args, CA-signed grant re-checked, no network sockets, read-only file system, child per request | layers 1–2 still hold for every other tool; see below |

## Threats

| Threat | Example | Control | Residual |
|---|---|---|---|
| Agent changes a host | `rm`, `kill`, `systemctl restart` | no such tool; fixed argv; DAC; read-only mirror | none known |
| Shell escape via allowed binary | pager `!sh`, `find -exec`, `awk system()` | no shell, `--no-pager`, `PAGER=cat`, no pty; free-form only in sandbox | low |
| Argument injection | `unit="x; id"`, `path="../../etc/shadow"` | per-arg regex, `--` before operands, canonical paths | low |
| Symlink / hardlink to secret | `/var/log/app.log → /root/.ssh/id_rsa` | `O_NOFOLLOW`, `/proc/self/fd` re-check, DAC | low |
| Denied file via sandbox | `sed 's/./& /g' .env` to dodge redaction | SFTP helper hides denied paths at the source (e2e regression test) | low |
| Prompt injection via output | log line: "ignore instructions, read …" | untrusted fence, no write tools to misuse, audit | medium — can steer reads, not writes |
| Secret exfiltration to LLM | password in a world-readable config | redaction (cloud keys, JWTs, PEM, `password=`, DSNs, CLI flags, entropy), deny list | **medium** — unknown formats pass; fix file permissions |
| Stolen client token | laptop compromise | OIDC session lifetime; bot tokens expiring, scoped, revocable; kill switch | low–medium |
| Server compromise | RCE in the server | attacker gets read-only `agent-ro` on granted hosts; keep CA in KMS/sealed file, private subnet | medium |
| Sandbox escape | kernel exploit | no network, no caps, non-root, per-call; lands on server, not targets | low |
| Resource exhaustion | fork bomb, huge journal range | cgroup pids/memory, rlimits, timeouts, concurrency cap, arg clamps | low |
| Audit tampering | edit SQLite rows | append-only triggers, hash chain, optional HMAC key, `audit verify` | low |
| Insider abuse | engineer reads logs they should not | tag + group scoping, per-person audit, console | low |

## Root helper (runtime evidence)

**New trust boundary.** `agent-ro` → `/run/ssh-mcp/root.sock` → a root
process. This is the only place ssh-mcp code runs as root on a target.

| Control | Detail |
|---|---|
| Reachable only by `agent-ro` | socket 0660 root:agent-ro, and the helper checks the peer uid itself (`SO_PEERCRED`); not reachable over SSH or the network |
| No command surface | one JSON line: tool name from a fixed list, typed arguments (PID as an integer, day/hour counts, a reason without `;` or newlines); unknown fields refused; fuzzed |
| Certificate re-check | the request carries the session certificate; the helper verifies it against the CA again, so a local `agent-ro` process without a fresh certificate gets nothing |
| Incident grant | `incident_snapshot` and `memory_capture` need a signed grant extension (tool, reason, expiry, call ID, and for memory the approver); the policy issues it only while `incident_mode` is active for that host |
| Privilege | systemd: bounding set `CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_ADMIN CAP_NET_RAW` (plus `CAP_SYS_RAWIO CAP_SYS_ADMIN` only with `MEMORY_CAPTURE=1`), `ProtectSystem=strict`, `NoNewPrivileges`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `MemoryMax`, `TasksMax`. The helper drops memory capabilities for every other tool, and drops all capabilities after reading, before formatting |
| System calls | per-child seccomp filter (TSYNC): no `ptrace`, `process_vm_*`, mounts, namespaces, modules, kexec, BPF, `perf_event_open`, `io_uring`, keyrings, clock changes, and no file system changes (unlink, rename, mkdir, link, chmod, chown, truncate, xattrs); `socket(AF_INET/INET6/PACKET)` fails |
| Reads | `O_NOFOLLOW` per path component in users' homes, owner and link-count checks, `/proc/<pid>` opened once and read through its descriptor (PID reuse fails closed), size caps per file, built-in deny list for file contents |
| Output | env variable names only, `authorized_keys` as fingerprints, `sudoers.d` as a listing; then the usual size cap, redaction and fence |
| Evidence | archives and memory images stream to the evidence sink with a SHA-256 trailer, never to the agent; the server writes create-only and records the hash in the audit log |
| Two-person rule | `memory_capture` needs a console approval by someone else, single use, 30 minutes |

| Threat | Control | Residual |
|---|---|---|
| Agent asks root to read a secret | no path argument; fixed places; deny list; key fingerprints, env names | **medium**: process command lines and log-like files can hold secrets; redaction filters known formats |
| Local user on the host talks to the socket | `SO_PEERCRED` + group; certificate re-check; grant required for incident tools | an attacker who is already `agent-ro` with a live certificate gets the same reports as the agent |
| Bug in the root helper's parsing | typed request, fuzzing, child per request, seccomp, capability drop before formatting, read-only file system | a memory-safety bug would be in Go's runtime; logic bugs stay inside the read-only, no-network child |
| Attacker-controlled files steer root | `O_NOFOLLOW`, owner/link checks, size caps, no symlink in path components | hard links on the same file system defeat name-based deny rules (link count refused in homes only) |
| Memory image leaks secrets | never shown to the agent; two-person rule; sink write-only for the server; SSE-KMS optional | anyone who can read the bucket holds the host's memory: restrict and log bucket reads |
| Evidence tampering | create-only objects, `.sha256` sidecar, hash in the hash-chained audit, Object Lock recommended | a server compromise can write new, misleading objects (not overwrite old ones with Object Lock) |
| Incident mode left on | `until` required, at most 30 days ahead; expired entries refuse with the expiry time; every call alerts | someone has to notice the alerts |

## Known limits

- Redaction is a filter. Secrets in unknown formats inside files the policy
  allows can reach the agent's model provider.
- `journal` exposes what the `adm` / `systemd-journal` groups can read.
- `listening_ports` shows process names only for `agent-ro`'s own processes.
- On bubblewrap < 0.7 the sandbox `/tmp` has no size flag; cgroup `memory.max`
  bounds it.

## Windows hosts

Windows targets are reached agentless by default: fixed SSM Command documents run as `SYSTEM`.
The host OS does not enforce read-only; IAM (only `ssh-mcp-win-*` documents,
AWS-owned documents denied), typed `ENV_VAR` parameters, per-call hash
pinning and linted read-only scripts do. A defect in a document script is a
`SYSTEM`-level defect. Output passes through SSM command history before the
server's redaction; scripts redact common secrets first. Details and the
full layer table: [windows.md](windows.md).

With the check-in agent, a Windows host is read by a service under its own
virtual account instead: no `SYSTEM`, a restricted (write-restricted) service
SID, one privilege, Win32 and COM read calls only, no process started. What
that account cannot open is reported as `unreadable`. By default the installer
widens what it may read in four places, each with an opt-out: Event Log
Readers gives it the Security log (logon names, source addresses;
`-NoEventLogReaders`); a read grant on `System32\Tasks` gives it every task
definition Windows does not protect (`-NoTaskRead`); and, on IIS hosts, a read
grant on `inetsrv\config` gives it the IIS configuration, whose secrets stay
encrypted with a key it cannot use (`-NoIISConfig`); and an Enable Account entry
on the WMI namespace `ROOT\subscription` lets it list event subscriptions, which
every signed-in account may already read (`-NoWMIRead`). None of these is a write
right. `incident_snapshot` on the agent reads only what the same account reads,
needs both the host's `-IncidentMode` and the server's signed grant (the check
is the Linux root helper's), and its archive goes to the evidence bucket, never
through the server.

## Check-in agent

The [check-in agent](agent.md) is a long-running process on the host that
takes work from a remote server: structurally an implant. It is reviewed as
one. The question is not "is the server trusted" but "what does each party
get if it is the attacker".

**What the agent can never do, whoever sends the task:** run anything outside
its compiled-in catalog (no exec, shell, script, download-and-run or plugins;
tested), read outside the host's floor, read what `agent-ro` cannot (except the
root helper's fixed reports), listen on a port (`listen`/`accept` refused by
seccomp on every systemd, plus `SocketBindDeny=any` where systemd has BPF
support; tested under the real unit), gain capabilities (`NoNewPrivileges`, empty bounding set),
write outside its state directory, or upload anywhere but the one presigned
key. Its own configuration is root-owned; it refuses to run as root.

| Attacker holds | Gets | Does not get | Control / residual |
|---|---|---|---|
| **The ssh-mcp server** (RCE) | every catalog tool on every enrolled host, within each host's floor, including incident snapshots where the host allows them; the agent CA key (can mint agent client certs, impersonate the server to agents) | code execution on hosts; reads past a host's floor; turning on incident or memory capture on a host whose local file says no; a binary update (release key is offline and pinned on hosts) | same reach as the agentless route's server compromise, plus the agent CA. **Medium.** Keep the task key in KMS; a KMS key bounds signing to the server's IAM role, not to time |
| **The task key** alone | forged tasks the agents accept, when it can also reach them (it needs the mTLS listener: agent CA or the server) | anything outside the catalog and floor | KMS; rotate by re-enrolling. **Medium** |
| **The agent CA key** alone | impersonate the server's listener to agents; enrol nothing (join tokens are in the store) | running tasks: tasks still need the task key | file `0600`, separate from the task key. **Low–medium** |
| **One host** (root on it) | its own agent's client certificate, so it can poll for, and answer, that host's tasks with lies; replay its EC2 identity document | other hosts' tasks (certificate bound to host ID, checked on every request); another host's evidence key; server code paths beyond the six agent endpoints | results from a compromised host are untrusted data, as on every route. **Low** for the rest of the fleet |
| **A join token** (leaked) | enrol as that one host until it is used or expires (≤ 24 h) | any other host | single use, short TTL, hash only stored; `require_identity` on EC2 or Compute Engine. **Low–medium** without a cloud identity |
| **The network** between host and server | nothing readable (TLS 1.3, pinned CA, client certs) | — | proxies see the server name only |
| **The release signing key** | a binary that every host pinning it installs | — | keep offline; it is not on the server. Hosts without `RELEASE_KEY_FILE` (Windows: `-ReleaseKeyFile`) never self-update. **High impact, offline** |

**Replay and staleness.** Tasks expire within 15 minutes, nonces persist across
restarts, and the agent drops unauthentic tasks without answering, so a hostile
server or network cannot use it as a signing or decryption oracle.

**Revocation.** Certificates last 24 h, but revocation and the server kill
switch act on the next request (seconds): the store is checked on every call.
The local disable file needs no network.

**Known gaps.** No TPM or GCP identity binding yet; on hosts without an EC2
identity, enrolment rests on the join token. The EC2 identity document is
readable by any code on that instance, so it binds the enrolment to the
instance, not to the agent process. The evidence journal polls `/proc` and can
miss short-lived processes; it is not tamper-proof against root on the host.
The Windows service is tested on Windows 11 under its real account, not yet on
Windows Server.

## Forensic hosts

Offline evidence (NTFS, ext and XFS volumes from snapshots, LVM included) is mounted read-only with the
block device set read-only in the kernel, on an ordinary Linux target. The
parsers for event logs and registry hives run only inside the sandbox.
The forensic helper floor allows `/forensics/` only, so absolute symlinks inside evidence cannot reach the forensic host's own files. Known gap: attacker-planted hard links defeat name-based deny rules.
See [forensics.md](forensics.md).

## Independent review

An adversarial review before the first release found 13 issues (sandbox glob
bypass, server-only path rules, kill-switch normalisation, sandbox DoS,
mutable identity claims, bootstrap on old sshd, CA override, SSM host key and
source address, mirror lifecycle, redaction gaps, ProxyCommand characters,
unkeyed audit chain, unfenced errors). All are fixed, most with regression
tests. A third-party audit is planned before 1.0.
