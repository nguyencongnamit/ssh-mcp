# Check-in agent

ssh-mcp reaches a machine one of two ways. The tool names, arguments, guards
and answers are the same; the server picks the route per host.

| | Style A: agentless (SSH) | Style B: check-in agent |
|---|---|---|
| Direction | server → host (SSH over SSM, direct or a jump host) | host → server (outbound HTTPS only) |
| On the host | `agent-ro` user, `ssh-mcp-helper`, sshd configuration | the same helper code inside `ssh-mcp-agent`, run as `agent-ro` |
| Inbound port | sshd (22, or none with SSM) | none, and the unit forbids the agent to bind one |
| Per-call grant | short-lived SSH certificate | the same certificate, carried inside a signed task |

See [docs/deployment.md](deployment.md#which-style-to-choose) for when to pick
which, and [docs/coverage.md](coverage.md) for what each tool can use.

## How a call travels

```
 MCP client ──► ssh-mcp server ──(policy, rate limit, audit)──► route.Router
                                                                 │
                                       ┌─────────────────────────┴───────────────┐
                                       ▼                                         ▼
                             SSH (agentless, as today)              agenthub: signed task queued
                                                                         ▲            │
                            host: ssh-mcp-agent ── long-poll (mTLS) ─────┘            │
                              verify task signature, host, expiry, nonce ◄────────────┘
                              ∩ local floor ∩ certificate policy
                              run the fixed tool in-process (helper code)
                              root tools → /run/ssh-mcp/root.sock (ROOT_REPORT=1)
                              result ──► POST /v1/results/{id} (mTLS)
                              evidence ──► presigned PUTs straight to the bucket
```

## Enrolment and identity

1. An operator mints a join token for one host: `ssh-mcp agent token -host web-3 -ttl 1h`
   (or the console's *Agents* page). It is single use, bound to that host ID, at most 24 h,
   and only its hash is stored.
2. The agent generates a P-256 key in its state directory (0700, `agent-ro`), and sends a
   CSR with the token to `POST /v1/enroll`. It pins the agent CA (`server_ca`): no other
   certificate is accepted for the server, whatever the system trust store says.
3. Where available it adds a cloud identity: on EC2 the instance identity document and its
   PKCS#7 signature fetched over IMDSv2. The server checks the signature against the AWS
   certificates the operator configured (`agents.ec2_identity_certs`), that `instanceId`
   equals the host ID, and the account allowlist (`agents.ec2_accounts`).
   On Compute Engine it is an instance identity token from the metadata server, minted for
   the agent's own `server` URL with `format=full`. The server checks Google's RS256
   signature (keys from Google's JWKS endpoint, cached as long as it says, or from
   `agents.gcp_jwks_file` for a server without that egress), the issuer, that the audience
   is `agents.gcp_audience`, that it is unexpired and at most 10 minutes old, the project
   allowlist (`agents.gcp_projects`), and that `instance_id` is the host ID (or
   `instance_name`, when projects are pinned). `identity: auto` tries EC2, then Compute
   Engine. `require_identity: true` refuses enrolment without one; an identity of a kind
   the server is not set up to check counts as none.
4. The server returns a client certificate valid for **24 h** with the URI SAN
   `ssh-mcp-agent:host/<id>`. The agent renews at half-life over mTLS (`/v1/renew`); a
   revoked host cannot renew, and every request checks the store, so revocation is
   immediate, not at certificate expiry.

**Not implemented:** TPM attestation. Hosts without a cloud identity enrol on the join
token alone (`identity=none` in `ssh-mcp agent list`); treat the token like a password and
keep its lifetime short. A cloud identity is not secret inside the instance: anyone with
code execution on that instance can fetch or replay it (an EC2 document for its lifetime,
a Compute Engine token for 10 minutes here), so it binds enrolment to *an instance*, not
to *the agent*.

## Tasks

Every call is a task signed by the server's **task key**, which is separate from the TLS
keys and can live in KMS (`agents.task_kms`, ECC_NIST_P256). A task carries host, tool,
the SHA-256 of its canonical arguments, a nonce, issued-at and expiry (at most 15 minutes,
60 s clock skew), and the per-call SSH certificate the SSH route would have used.

The agent drops, **without answering**, any task that:

- is unsigned, signed by another key, or altered (arguments no longer match their hash);
- names another host, is expired, is issued in the future, or lives longer than 15 minutes;
- reuses a nonce (nonces persist across restarts until their task would have expired).

An authentic task can still be **refused** with a reason, and the refusal is returned:

- the tool is not in the compiled-in catalog, or arguments are unknown or invalid (the same
  strict decoder and validation as `ssh-mcp-helper`);
- the certificate is missing, not signed by the host's trusted SSH CA, expired, or not a
  live-tool certificate;
- a path is outside the host's floor or outside the certificate's path policy;
- `incident_snapshot` or `memory_capture` when the host's own configuration does not allow it.

There is no exec, shell, script, download-and-run or plugin path. The catalog is a fixed
Go list; tests send every one of these and check that nothing ran
(`internal/agent/exec_unix_test.go`, `testbed/agentprobe`).

## Local floor

`/etc/ssh-mcp/agent.json` is root-owned and not writable by anyone else; the agent
refuses to start otherwise, and refuses to run as root. It holds:

| Key | Meaning |
|---|---|
| `incident_mode` | allow `incident_snapshot` on this host (default false) |
| `memory_capture` | allow `memory_capture` (needs `incident_mode`) |
| `journal` | the evidence journal ring buffer (default off) |
| `floor` | path floor file, default `/etc/ssh-mcp/helper-policy.json`: the same floor `ssh-mcp-helper` uses |

The agent enforces the **intersection** of this floor and the server's policy: the server
can narrow what a host allows, never widen it. Each heartbeat carries a hash of the local
configuration; a change is audited (`agent_policy_changed`) and alerted.

## Evidence

Evidence never passes through the server. For `incident_snapshot` and `memory_capture`
the server creates a multipart upload for one key under `agents.evidence_s3` and presigns
each 16 MiB part as the agent asks for it. A part URL is valid for one key, one upload, one
part number and one SHA-256 (`x-amz-checksum-sha256`), for five minutes. The server
completes the upload and writes the `.sha256` sidecar with `If-None-Match: *`; the
custody manifest and hash are the same as on the SSH route.

## Heartbeat and baseline

Every `heartbeat_minutes` (default 5) the agent sends its version, platform, sandbox
report, local policy hash, root helper state, `host_overview` and `listening_ports`. The
server keeps the last of each as the host's baseline (console *Agents → Baselines*, with a
line diff against the previous one), and `list_hosts` shows the route used, the routes
available, the last check-in and the trust level. An enrolled agent not seen for
`silent_after_minutes` (default 15) raises `agent_silence`; its return raises it again.

## Evidence journal (optional)

Off by default, per host (`JOURNAL_HOURS=24 JOURNAL_MAX_MB=64` at install). The agent
records process starts, new TCP connections (and those already open when it starts,
marked `at_start`) and logins from `wtmp` into a size-capped ring in its own state
directory, for at most N hours. `recent_activity` reads it; the tool exists only on the
agent route. It polls `/proc`; it is not an EDR and a short-lived process can be missed.

## Hardening

Linux (`deploy/ssh-mcp-agent.service`):

- `User=agent-ro`, no capabilities (`CapabilityBoundingSet=`), `NoNewPrivileges`;
- `ProtectSystem=strict` (writable: its `StateDirectory` only), `ProtectHome=read-only`, `PrivateTmp`, `PrivateDevices`;
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `SocketBindDeny=any`;
- `listen()`, `accept()` and `accept4()` refused by seccomp. `SocketBindDeny` needs systemd
  built with BPF support; Ubuntu 24.04 ships without it (`systemctl --version` shows
  `-BPF_FRAMEWORK`), where it is silently ignored. The seccomp rule holds on every systemd, so
  no TCP server either way; the agent logs what holds (`bind=refused|allowed`). Where bind is
  allowed, a UDP socket could still be bound: keep the host firewall's inbound default deny;
- `SystemCallFilter=@system-service` without `@privileged @debug @mount @module @raw-io @reboot @swap @clock`, denied calls fail with `EPERM`;
- `CPUQuota=25%`, `MemoryMax=256M`;
- `RestartPreventExitStatus=3`: stopped, revoked or disabled agents stay down.

The agent reports its own sandbox in every heartbeat (`nnp`, seccomp mode, effective and
bounding capabilities, whether a bind is refused). CI runs it under the real unit and checks
that a bind is refused, that it has no listening socket, and that it stays down after exit 3.

Windows (`deploy/windows/install-agent.ps1`): virtual account `NT SERVICE\ssh-mcp-agent`,
restricted service SID, only `SeChangeNotifyPrivilege`, configuration writable only by
Administrators and SYSTEM (checked by the agent: owner must be one of them), an inbound
firewall block rule for the binary, and failure actions that do not restart on exit 3.
The agent refuses to run as SYSTEM.

## Kill switches

- **Server:** `ssh-mcp agent stop -host X` (or the console) answers the agent's next poll —
  within seconds, the hub wakes waiting polls — with *stop*; the agent exits 3 and systemd
  does not restart it. `agent start` lets it back in. `agent revoke` is permanent for that
  enrolment: certificate refused, no renewal, a new join token is needed.
- **Host:** `touch /etc/ssh-mcp/agent.disabled` (Windows: `C:\ProgramData\ssh-mcp\agent.disabled`).
  The unit will not start (`ConditionPathExists=!`), and a running agent exits 3 at its
  next check.

## Self-update

Off unless the host pins a release key (`RELEASE_KEY_FILE` at install). Releases are
signed offline (`ssh-mcp agent-release keygen`, `sign`): the signature covers version,
SHA-256 and platform. The server only relays an offer from `agents.updates`; it cannot
sign one. The agent checks the signature and parks the offer; the root timer
`ssh-mcp-agent-update` checks it again, refuses a downgrade or a different platform,
downloads over HTTPS, checks the SHA-256, keeps the running binary as `.prev`, restarts,
and **rolls back** unless the new version sends a heartbeat within two minutes.

Windows (`install-agent.ps1 -ReleaseKeyFile`): the same, with a scheduled task
`\ssh-mcp\ssh-mcp-agent-update` running as SYSTEM every hour in place of the root timer.
The agent's own account still cannot write its binary (`C:\Program Files\ssh-mcp`);
it only parks the offer in its state directory, which the updater reads as untrusted
and checks again. Windows refuses to overwrite a running image, so the updater
renames the installed binary to `ssh-mcp-agent.exe.prev` (allowed while it runs),
moves the new one in, restarts the service, and on rollback stops the service before
putting `.prev` back. The kill switch (`agent.disabled`) also stops updates. CI runs
the updater against a running binary on Windows Server 2022 and 2025, and the SYSTEM
task itself with nothing parked.

## Offline hosts

An agent that has not polled for two minutes is offline. Calls to it are not queued
forever: the answer is `host offline since <time>` (or *stopped* / *never checked in*),
and the router falls back to the next allowed route if the host has one. A task queued
for an online agent waits at most 60 s for pickup and is never valid after its signed
expiry, so a host that comes back cannot run stale work.

## Operations

```
ssh-mcp agent ca-init                      # agent CA and task key (once)
ssh-mcp agent token  -host ID [-ttl 1h]    # join token, shown once
ssh-mcp agent list                         # state, last seen, version, identity, policy hash
ssh-mcp agent stop|start -host ID -reason "…"
ssh-mcp agent revoke -host ID -reason "…"
ssh-mcp agent baseline -host ID            # last heartbeat's overview and ports
ssh-mcp agent-release keygen -out release.key
ssh-mcp agent-release sign -key release.key -version v0.7.0 -platform linux/amd64 -file ssh-mcp-agent -url https://…
```

Install: `deploy/install-agent.sh` (Linux, systemd) or `deploy/windows/install-agent.ps1`.
Uninstall: `deploy/uninstall-agent.sh`, `deploy/windows/uninstall-agent.ps1`; then revoke
the host on the server.

## Windows status

The Windows service runs the whole Windows catalog through Win32 and COM calls only: no
PowerShell, no child process, and WMI only for three fixed queries of its subscription
classes. Tested on Windows 11 ARM64 under the real service
account, and in CI on Windows Server 2022 and 2025 (`testbed/windows/service-check.ps1`):
the real installer, every tool and `incident_snapshot` under `NT SERVICE\ssh-mcp-agent`,
then the uninstaller, checking every grant is gone.

| Tool | Win32 source | What the service account cannot read |
|---|---|---|
| `host_overview` | `RtlGetVersion`, `GlobalMemoryStatusEx`, disk free space | — |
| `ps` | `NtQuerySystemInformation`: name, parent, start, CPU, memory, session and image path of every process, without opening it; command line and user through a query handle | command line and user of other accounts' processes (needs admin): `unreadable` |
| `listening_ports` | `GetExtendedTcpTable` / `GetExtendedUdpTable` with owning PID | — |
| `services` | Service Control Manager, query rights only | a service whose DACL denies it: `unreadable` |
| `event_log` | `EvtQuery` (XPath built from the validated IDs and times), `EvtRender`, `EvtFormatMessage` | Security needs Event Log Readers (below) |
| `autoruns` | registry Run/RunOnce, Winlogon, AppInit, LSA, IFEO; startup folders; non-default services ; WMI event subscriptions (`__EventFilter`, every `__EventConsumer`, `__FilterToConsumerBinding` in `ROOT\subscription`, through WMI's COM interface) | other users' hives and profiles, and WMI objects WMI will not show the account: `unreadable` rows |
| `local_accounts` | `NetUserEnum`, `NetLocalGroupGetMembers` (groups by SID), WTS sessions | sessions: refused for the virtual account (use `event_log` 4624/4634) |
| `defender_status` | Defender registry keys; detections (1116, 1117) and configuration changes (5001, 5007, 5013) from its event channel | exclusions (SYSTEM only): `unreadable` |
| `scheduled_tasks` | Task Scheduler COM interface (read methods only); it refuses a write-restricted caller, so the agent falls back to the task definitions in `System32\Tasks` (installer grant, below) | on the file fallback, `next_run`; `last_run` and `last_result` come from the Task Scheduler event channel when the host keeps task history (off by default: the output says so). Files Windows protects (owned by TrustedInstaller): `unreadable` |
| `iis_overview` | `applicationHost.config` (installer grant when IIS is installed), `web.config` for the machine key check, `w3wp.exe` and its children from the process list | without the grant, the configuration: `unreadable`; worker command line (which names the pool) |
| `read_file`, `tail_file`, `list_dir` | files, with the SSM documents' path checks plus a no-reparse-point walk; UTF-16 text is decoded and marked | paths outside `windows_paths` |

`incident_snapshot` runs on the agent too, under the same rules as on Linux: the host's
own `incident_mode` must allow it, and the per-call certificate must carry the server's
incident grant for this tool and reason, unexpired. It runs every tool above once, in
full, reads nine event channels for the window (Security, System, Application,
PowerShell, Task Scheduler, Defender, the two Remote Desktop channels, WMI activity) and
lists files changed in the window under fixed folders (Windows\Temp, ProgramData, Users,
inetpub, the task folders, PerfLogs, drivers, wbem), metadata plus a SHA-256 for files the
path policy lets the agent read. Links and junctions are never followed. As on Linux,
sections are stored as read (only the summary comes back, through the server's
redaction); the SSM document masks credentials on the host because its output is read
back inline. The archive is the Linux one: `SUMMARY.txt`
first, a section per file, `MANIFEST.sha256` last, sent straight to the evidence bucket
through presigned, checksummed parts; only the summary comes back. What the account
cannot read is counted in the summary: the SSM document, which runs as SYSTEM, reads it.
`memory_capture` stays Linux-only.

What the account cannot read is reported as a row, never dropped, so "no persistence
found" and "could not look" are told apart.

The non-file tools take the SSM document parameters, which the server validates and the
agent checks again against the same patterns, and page their output with the same
`cursor` marker. On the file tools `list_dir` lists by name, one page: a `cursor` or
`sort` argument is refused there rather than ignored. The per-call certificate carries
the server's `windows_paths` policy in its own extension (`ssh-mcp-winpaths@ssh-mcp`); the
agent enforces it with its local floor and refuses a certificate without one.

**Event Log Readers.** The installer adds `NT SERVICE\ssh-mcp-agent` to the built-in
Event Log Readers group (by SID `S-1-5-32-573`), so `event_log` reads the Security channel:
logons, privilege use, process creation. That is read access to who logged on from where;
`-NoEventLogReaders` leaves it out, and the uninstaller removes it. The service SID is
restricted (write-restricted token): reads use the account's groups, writes need the
service SID itself.

**Task definitions.** The Task Scheduler service refuses callers with a write-restricted
token, which the agent's account is by design, so the installer grants
`NT SERVICE\ssh-mcp-agent` read on `%windir%\System32\Tasks` and `scheduled_tasks` parses
those files. They hold actions, triggers, principal, author (`created_by`, a name the
redactor leaves alone) and registration date, but no run history. That comes from
`Microsoft-Windows-TaskScheduler/Operational` when the host keeps it (Task Scheduler,
"Enable All Tasks History"): the newest start (100, 129) and action result (201) per task,
and `task_registered`, `task_updated` and `task_deleted` rows (106, 140, 141). A deleted
task leaves no file, only that event. The header says how far back the channel goes, or
that it is empty. Security 4698 (task created) is another source. `-NoTaskRead`
leaves the grant out; the uninstaller removes it.

**WMI subscriptions.** Every signed-in account may read `ROOT\subscription` (Enable
Account), but WMI refuses a write-restricted token unless the namespace also names its
service SID. The installer adds one Enable Account entry for `NT SERVICE\ssh-mcp-agent`
there, nothing else; `-NoWMIRead` leaves it out and the uninstaller removes it. Without
it `autoruns` reports the subscriptions `unreadable` with that reason.

**IIS configuration.** When IIS is installed, the installer grants the account read on
`%windir%\System32\inetsrv\config`. Secrets there are encrypted with a key only
Administrators and SYSTEM can use, and `iis_overview` never prints a password attribute
(only the pool identity and user name). `-NoIISConfig` leaves it out; run the installer
again after installing IIS later.

An agent that receives an authentic task for a tool it does not have (an older version)
answers with a refusal naming the tool instead of letting the call time out.

## macOS

`deploy/macos/install-agent.sh` (run as root, for example from your MDM) installs a
`launchd` daemon, `org.ssh-mcp.agent`, running as a dedicated hidden user `_sshmcpagent`
(no shell, no home, no password, not an admin), outbound only. The inventory host gets
`os: macos` and `transport: agent`: a Mac is never reached over SSH.

| Tool | Reads | What the agent's user cannot read |
|---|---|---|
| `host_overview` | `sw_vers`, `uname`, `uptime`, `sysctl hw.memsize vm.swapusage`, `vm_stat`, `df -h`, `sysctl hw.ncpu` | — |
| `ps` | `ps -axo …` sorted by CPU (`ps` is setuid on macOS: every process with its command line) | — |
| `listening_ports` | `netstat -anv` for TCP in LISTEN and unbound UDP, with the owning process and PID for every socket | — |
| `read_file`, `tail_file`, `list_dir` | the helper's own file code (symlinks resolved and re-checked, no-follow open, size caps) | files not readable by a standard user; anything under user homes behind TCC (Full Disk Access is not granted) |

Every other tool is refused on the server and again on the host. The commands are fixed,
root-owned, from the trusted directories, with an empty environment, as on Linux. The
floor (`pathpolicy.DefaultDarwin`) allows `/var/log`, `/etc`, `/Library/Logs` and the
launchd job folders (`/Library/LaunchDaemons`, `/Library/LaunchAgents` and their
`/System` versions), and denies `master.passwd`, keychains and the usual secrets. macOS
resolves `/etc` and `/var` to `/private/etc` and `/private/var`; the floor, the
certificate's paths and the path are all compared in the `/etc` form. The server's own
path policy must allow the Library folders for them to be read.

launchd cannot exempt one exit code from a restart, so on macOS "stopped, disabled or
revoked" exits 0 and the job restarts only on a failure (`KeepAlive` `SuccessfulExit`
false). With `RELEASE_KEY_FILE` the installer adds a root job,
`org.ssh-mcp.agent-update`, every hour (the Linux updater; restart through
`launchctl kickstart`). `deploy/macos/uninstall-agent.sh` removes the jobs, files and the
user. CI runs the installer, every tool as `_sshmcpagent`, the kill switch and the
uninstaller on GitHub's macOS 15 runners (arm64 and Intel) (`testbed/macos/service-check.sh`).

**Not built on macOS:** the runtime evidence tools (`net_connections`, `proc_detail`,
`persistence`, `incident_snapshot`, `memory_capture`: there is no root helper on macOS),
the unified log (`log show` needs an admin), launchd job listing beyond `list_dir` and
`read_file` of the job folders, code signing and notarisation of the binary, and a
sandbox profile (`sandbox-exec` is deprecated). The agent refuses to start on any system
other than Linux, Windows and macOS.
