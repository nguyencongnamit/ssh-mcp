# Tools

Every tool takes a required `host` (ID or Name tag, from `list_hosts`) and
returns redacted text inside an untrusted-data fence.

| Tool | Path | Runs | Arguments and limits |
|---|---|---|---|
| `list_hosts` | server | inventory | hosts your policy grants; no target contact |
| `host_overview` | live | `uname`, `uptime`, `free`, `df`, `nproc` | none |
| `ps` | live | `ps -eo … --sort=-%cpu` | `limit` ≤ 200 (default 50) |
| `listening_ports` | live | `ss -tulnp` | none |
| `journal` | live | `journalctl --no-pager -o short-iso` | `unit`, `since_seconds` ≤ 7 d, `priority` 0–7, `lines` ≤ 2000 |
| `systemctl_status` | live | `systemctl status --no-pager` | `unit` (validated), `lines` ≤ 200 |
| `failed_units` | live | `systemctl list-units --failed` | none |
| `read_file` | live | `open(O_RDONLY\|O_NOFOLLOW)` in the helper | `path`, `offset`, `length` ≤ 256 KiB |
| `tail_file` | live | same | `path`, `lines` ≤ 2000 |
| `list_dir` | live | `readdir` in the helper | `path`, ≤ 1000 entries |
| `docker_ps` | live | read-only Docker proxy, `GET /containers` | `all`; returns id, names, image, state, status, created, ports only |
| `docker_logs` | live | read-only Docker proxy, `GET /containers/{id}/logs` (never follow) | `container` (validated), `lines` ≤ 2000, `since_seconds` ≤ 7 d |
| `net_connections` | root helper | `/proc/net/{tcp,tcp6,udp,udp6}` + every process's fds | none; every socket with PID, process and user |
| `proc_detail` | root helper | `/proc/<pid>/` through one directory descriptor | `pid` (integer, 1–4194304) |
| `persistence` | root helper | fixed list of cron, systemd, ssh, loader, sudoers and shell start-up locations | `days` ≤ 90 (default 14) |
| `sandbox_exec` | sandbox | `/bin/sh -c` inside bubblewrap | `command`; mirror at `/targets/<host-id>`, read-only; 30 s, 256 KiB output; ssh route only |
| `recent_activity` | check-in agent | the agent's evidence journal ring buffer (off unless the host turns it on) | `hours` ≤ 168, `kind` `exec`\|`net`\|`login`; agent route only ([agent](agent.md#evidence-journal-optional)) |

Adding a live tool means adding a schema in `internal/protocol`, a fixed argv
in `internal/helper`, and attack tests. No tool accepts a raw command for a
target.

Tools marked *root helper* need hosts bootstrapped with `ROOT_REPORT=1`;
see [Runtime evidence](#runtime-evidence).

Windows hosts run a different set of fixed documents for the same tool
names, plus Windows-only tools (`event_log`, `services`, `scheduled_tasks`,
`autoruns`, `local_accounts`, `defender_status`, `iis_overview`); see
[windows.md](windows.md). Offline Windows evidence is read on a forensic
Linux host; see [forensics.md](forensics.md).

## Docker tools

`docker_ps` and `docker_logs` work only on hosts bootstrapped with
`DOCKER_PROXY=1`; elsewhere they answer "not enabled on this host". The
helper never opens the Docker socket, which is root-equivalent. It asks a
separate proxy (`ssh-mcp-helper --docker-proxy`, run by systemd as
`ssh-mcp-docker` in the `docker` group) on `/run/ssh-mcp/docker.sock`, which
only `agent-ro` can open. The proxy:

- accepts `GET` only, on exactly two paths, with an allowlist of parameters;
- builds a new upstream request from the validated values instead of
  forwarding the incoming one (`follow` is always off);
- returns a reduced container view: labels, commands, environment and mounts
  never leave it;
- runs with no network, no capabilities and a system-call filter.

Log output passes through the same redaction and untrusted-data fence as
every other tool. CI installs the proxy with the real bootstrap and units on
a host with Docker and probes it (`.github/workflows/docker-proxy.yml`).

## Runtime evidence

Everything above runs as `agent-ro`, which cannot see other users'
processes, root's crontab, `authorized_keys` or memory. During an incident
that is exactly what you need, and it is lost when someone reboots the
host. The runtime evidence tools read it through the **root helper**
(`ssh-mcp-helper --root-report`), on hosts bootstrapped with
`ROOT_REPORT=1`; elsewhere they answer "not enabled on this host".

The root helper is a separate, single-purpose service, modelled on the
Docker proxy:

- systemd runs it as root with four capabilities (`CAP_DAC_READ_SEARCH`,
  `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`), a read-only file
  system, no `AF_INET`/`AF_INET6` sockets and a system-call filter
  (`deploy/ssh-mcp-root-report.service`);
- it listens on `/run/ssh-mcp/root.sock`, mode 0660, group `agent-ro`,
  and checks the peer's uid itself (`SO_PEERCRED`);
- a request is one typed JSON line: a tool name and validated arguments
  (a PID, a day count, an hour count, a reason). There is no command, path
  or pattern argument;
- the request carries the session's CA-signed certificate, which the root
  helper verifies again;
- each request runs in a fresh child process under the helper's own
  seccomp filter (no network sockets, no `ptrace`, no mounts, no namespace
  or file system changes, no `io_uring`). The child drops every
  capability once it has read what it needs, before it formats or sends
  anything.

| Tool | Returns | Arguments |
|---|---|---|
| `net_connections` | every TCP/UDP socket: protocol, state, local and remote address, owning PID, process name and user; established first | none |
| `proc_detail` | one process: executable path, a `deleted` flag and the SHA-256 of the running binary (read through `/proc/<pid>/exe`, so it works after the file was deleted), parent chain to PID 1, user, start time, command line (4 KiB), cwd, root, open file descriptors, its sockets, deleted mapped files, anonymous writable+executable mappings, and environment variable **names** | `pid` |
| `persistence` | a "look first" list, then: uid-0 accounts and accounts with a login shell; `/etc/ld.so.preload`; `/etc/crontab`, `cron.d`, periodic jobs and their changes; every user crontab and at job; systemd units, timers, sockets and paths (system and per-user) changed in the window, and units enabled in the window; every `authorized_keys` line as type, **SHA-256 fingerprint**, comment and options (never the key); `sudoers.d` as a listing (never content); shell, loader (`ld.so.conf.d`), PAM and motd files changed in the window | `days` |
| `incident_snapshot` | **incident mode only.** Stores one `tar.gz` in the evidence sink and returns its summary, URI and SHA-256. Linux: `processes.jsonl` (every process as `proc_detail` sees it), `net_connections`, `persistence`, kernel modules and taint, mounts, firewall rules (`nft list ruleset`, `iptables -S`, `ip6tables -S`), `who -a`, `last -n 50` and `lastlog`, files changed in the last N hours under a fixed list of trees (metadata only), `SUMMARY.txt` first and `MANIFEST.sha256` last. Windows: see below | `reason` (required), `hours` ≤ 168 (default 24), `days` ≤ 90 |
| `memory_capture` | **incident mode with `memory_capture: true`, plus a second person's approval for every capture.** Linux only, off by default (`MEMORY_CAPTURE=1`). Streams an AVML image of physical memory (snappy-compressed LiME) straight to the evidence sink; returns the object URI and SHA-256, never memory contents | `reason` (required) |

`persistence` reads a fixed list of places; the only argument is the day
count. A file counts as changed if its mtime **or** ctime is in the
window: `touch -d` can backdate mtime, not ctime. In users' homes it
refuses files the user does not own and files with more than one hard
link, and no path component may be a symbolic link. So a planted
`~/.bashrc -> /etc/shadow` is reported as a link and never read with
root's rights. The built-in deny list (`/etc/shadow`, private keys, …)
applies to every file it reads.

### Incident mode and `incident_snapshot`

`incident_snapshot` is refused unless the server's policy has an
`incident_mode` entry for the host that has not expired (see
[deployment.md](deployment.md#incident-mode)), a policy rule grants the
tool, and an evidence sink is configured. Every call needs a `reason`
(ticket ID and why); it is audited and every step alerts (rule `incident`:
start, refusal, evidence stored, failure).

The server puts an incident grant in the session certificate: tool,
reason, the incident mode's end and the audit call ID. The root helper
refuses a snapshot without a grant, with an expired one, or with a reason
that differs from the request. The archive goes from the host to the
server as a framed stream with a SHA-256 trailer; the server hashes it
again while it writes it to the sink, writes `<object>.sha256` next to it,
and appends an `evidence` audit record with the URI and hash. A stream that
is cut short or whose hashes differ is kept and marked `INCOMPLETE`. Only
`SUMMARY.txt` (redacted and fenced) and the server's own note (URI, hash)
reach the agent.

On Windows the same tool runs the fixed document `ssh-mcp-win-snapshot`:
`host_overview`, `ps`, `listening_ports`, `autoruns`, `scheduled_tasks`,
`services`, `local_accounts`, `defender_status`, `iis_overview`, seven
event-log channels for the last 24 hours, and files changed in the last N
hours under fixed folders (walked without following reparse points;
SHA-256 of the first 300). The SSM Agent writes the document's output
straight to the S3 evidence bucket (`--output-s3-bucket-name`), so a
Windows snapshot needs an `s3` sink and an instance role allowed to
`s3:PutObject` there. The output starts with a summary and a SHA-256 per
section (computed on the host, after host-side redaction); the server
reads back only that first part.

### `memory_capture` and the two-person rule

The first `memory_capture` call for a host and reason opens a request on
the console's **Approvals** page and is refused with the request number.
Someone signed in to the console (never the requesting identity) approves
or rejects it; both are audited and alerted. The agent then repeats the
same call. An approval is bound to one tool, host, requester and reason,
can be used once, and lapses 30 minutes after it is given. It is used up
when the capture starts, even if the capture then fails.

The certificate's incident grant names the approver, and the root helper
refuses a memory grant without one. Only for this request does the root
helper keep `CAP_SYS_RAWIO` and `CAP_SYS_ADMIN` (from the
`MEMORY_CAPTURE=1` drop-in). It starts the pinned AVML binary
(`/usr/local/libexec/ssh-mcp-avml`, root-owned, checked against
`AVML_SHA256` at install) with fixed arguments, then drops its own
capabilities and relays the image in frames with a SHA-256 trailer. The
image is capped at 256 GiB, and the capture at 3 hours on the host.

The console has one login, so the "second person" is whoever holds it:
give it to someone other than the people who run the agent.

`proc_detail` opens `/proc/<pid>` once and reads everything through that
directory descriptor, so a PID reused by another process mid-read cannot
swap in a different process: the reads fail and the tool says so.
Environment values never leave the root helper.

Output passes through the same redaction and untrusted-data fence as every
other tool.
