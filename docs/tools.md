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
| `packages` | live | `dpkg-query -W --showformat=…` and/or `rpm -qa --queryformat …` | none; TSV `name version arch manager`, sorted |
| `sshd_effective` | live | `sshd -T`, `sshd -V` (version only) | none; one `keyword value` per line, sorted; see [root reports](#root-reports) |
| `authorized_keys` | live | parses each account's `AuthorizedKeysFile` in the helper | none; JSON lines; see [below](#authorized_keys) |
| `auth_summary` | live | reads `auth.log*` / `secure*` (gzip included) in the helper, else `journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10` | `since_seconds` ≤ 31 d (default 1 d), `top` ≤ 100 (default 10); JSON |
| `reboot_required` | live | reads `/run/reboot-required(.pkgs)`, `/proc/sys/kernel/osrelease`, `/boot`, `/lib/modules` | none; JSON |
| `sandbox_exec` | sandbox | `/bin/sh -c` inside bubblewrap | `command`; mirror at `/targets/<host-id>`, read-only; 30 s, 256 KiB output |

Adding a live tool means adding a schema in `internal/protocol`, a fixed argv
in `internal/helper`, and attack tests. No tool accepts a raw command for a
target.

## Collector tools

`packages`, `sshd_effective`, `authorized_keys`, `auth_summary` and
`reboot_required` return machine-readable facts for security collectors. They
take no path or free-form argument, go through the same policy, redaction,
untrusted-data fence and audit as every other tool, and only read. A policy
rule with `tools: ["*"]` grants them; name the tools explicitly to keep a rule
narrower.

### `packages`

Installed packages from `dpkg-query` (Debian, Ubuntu: status `?i`) and/or
`rpm` (Amazon Linux, RHEL family; version is `epoch:version-release` when
an epoch is set). Neither query takes a package-manager lock.

### `sshd_effective`

The output of `sshd -T`, sorted, with `# source:` (`root-report` or
`agent-ro`) and `# version:` header lines. The version comes from
`sshd -V`; OpenSSH before 9.x has no `-V` and exits non-zero after printing
its usage text, which still carries the version, so the exit status is
ignored. `sshd -T` reads the host keys, which are root-only on every
supported distribution, so as `agent-ro` it normally fails. The tool then
answers `# unavailable: sshd -T needs root on this host (…)` with exit 0
instead of failing the call. Enable the [root report service](#root-reports)
to get the configuration. `sshd -T` prints no secrets (key paths, not key
material); its output is still redacted like any other.

### `authorized_keys`

For every account in `/etc/passwd` and every `AuthorizedKeysFile` pattern
(from `sshd -T`, or OpenSSH's default `.ssh/authorized_keys
.ssh/authorized_keys2`), one JSON line per key:

```json
{"kind":"key","user":"alice","uid":1000,"file":"/home/alice/.ssh/authorized_keys","line":3,"type":"ssh-ed25519","bits":256,"fingerprint":"SHA256:…","comment":"alice@example.test","options":["from=\"203.0.113.0/24\"","no-pty"]}
```

plus a leading `meta` line (source, patterns, any `AuthorizedKeysCommand`,
whose keys are not listed), `error` lines for files that cannot be read
(`permission denied`, symlinks, files not owned by the account or root),
`invalid` lines for lines that are not public keys (line number only; the
content is never echoed, in case it is a pasted private key) and a closing
`summary`. The key blob itself is never printed. Files are opened without
following a final symlink, must be regular files owned by the account or
root (what sshd's `StrictModes` accepts) and are read up to 1 MiB.
Accounts from LDAP or SSSD are not listed. As `agent-ro`, private home
directories show up as `permission denied`; the root report service reads
them all.

### `auth_summary`

One JSON document for the window `since_seconds` back from now:
`accepted_logins` grouped by user, method and source with first and last
time; `failed_logins` with the total, invalid-user attempts, unique sources
and top sources, users and methods; `sudo` commands and failures by user;
`account_changes` (useradd, usermod, userdel, group and password changes;
newest 200, with the total); and `sources`, saying which file was read,
skipped as older than the window, or denied. The helper reads
`auth.log`, `secure` and their rotations (`.1`, `.2.gz`, `-YYYYMMDD`,
`.gz`) itself, in Go, through the [path policy](configuration.md) like
`read_file`; it does not start `zcat`. Rotations whose modification time is
before the window are not opened. It understands classic syslog, RFC 3339
and `journalctl -o short-iso` timestamps, rsyslog's `message repeated N
times`, and OpenSSH 9.8+'s `sshd-session` lines. If no file is readable (for
example Amazon Linux 2023 without rsyslog, where `/var/log/secure` does not
exist), it reads the journal's `auth` and `authpriv` facilities instead.
Three weeks of a busy host (about 280,000 lines, mostly gzipped) take well
under a second; if the helper's 20 s budget still runs out, the result says
`"truncated": true` and covers what was read.

### `reboot_required`

`reboot_required_file` and `reboot_required_packages` from
`/run/reboot-required` and `.pkgs` (Debian and Ubuntu); `running_kernel`
against `newest_installed_kernel` (from `/boot/vmlinuz-*` and
`/lib/modules/*` with modules) as `kernel_update_pending`, `null` when no
installed kernel is visible (containers). `reboot_required` is true if
either says so. On the RHEL family only the kernel comparison applies;
`needs-restarting` is not run because it can refresh dnf metadata.

## Root reports

`sshd_effective` and `authorized_keys` need root on most hosts. Instead of
giving `agent-ro` any privilege, a host can opt in to a separate **root report
service**, built like the [Docker proxy](#docker-tools):

```sh
ROOT_REPORTS=1 CA_PUBKEY=... HELPER_URL=... HELPER_SHA256=... ./deploy/bootstrap-target.sh
```

It installs [`ssh-mcp-reports.socket`](../deploy/ssh-mcp-reports.socket) and
[`.service`](../deploy/ssh-mcp-reports.service): systemd listens on
`/run/ssh-mcp/reports.sock` (`root:agent-ro 0660`) and starts
`ssh-mcp-helper --root-reports` on the first connection. The service:

- answers exactly two reports, `sshd_effective` and `authorized_keys`, named
  in one line of at most 64 bytes; there is no argument, path or command to
  pass, and anything else is refused;
- serves only peers whose `SO_PEERCRED` uid is `agent-ro`;
- runs `sshd -T` with a fixed argv and the fixed child environment, and parses
  authorized keys in Go; it returns fingerprints, never key material;
- keeps only `CAP_DAC_READ_SEARCH` (read any file, write none), with
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, no
  network, a system-call filter, and memory and task caps;
- runs at most four reports at once, each for at most 15 s.

The helper asks the service first and falls back to what `agent-ro` can do
when it is not installed. Remove it with `deploy/remove-target.sh`. The test
bed runs it in every target container; the end-to-end suite covers both the
service and the fallback.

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
