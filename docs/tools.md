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
| `sandbox_exec` | sandbox | `/bin/sh -c` inside bubblewrap | `command`; mirror at `/targets/<host-id>`, read-only; 30 s, 256 KiB output |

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

`persistence` reads a fixed list of places; the only argument is the day
count. A file counts as changed if its mtime **or** ctime is in the
window: `touch -d` can backdate mtime, not ctime. In users' homes it
refuses files the user does not own and files with more than one hard
link, and no path component may be a symbolic link. So a planted
`~/.bashrc -> /etc/shadow` is reported as a link and never read with
root's rights. The built-in deny list (`/etc/shadow`, private keys, …)
applies to every file it reads.

`proc_detail` opens `/proc/<pid>` once and reads everything through that
directory descriptor, so a PID reused by another process mid-read cannot
swap in a different process: the reads fail and the tool says so.
Environment values never leave the root helper.

Output passes through the same redaction and untrusted-data fence as every
other tool.
