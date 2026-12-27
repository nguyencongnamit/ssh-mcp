# Coverage

What each tool reads, and over which route it runs. The server picks one route per host
(see [routing](configuration.md#routing)); a tool that a route does not carry is refused
with a reason, never sent another way behind your back.

Routes:

- **ssh**: agentless, SSH over SSM, direct or a jump host (Linux).
- **agent**: the [check-in agent](agent.md), outbound HTTPS from the host (Linux; on Windows
  the tools marked below, routed per call).
- **ssm_doc**: fixed SSM Command documents (Windows).

Trust is what the host-side code runs as: `agent-ro` (unprivileged), `root-report` (the
single-purpose root helper, `ROOT_REPORT=1`), `SSM-doc-root` (SSM Agent runs documents as
SYSTEM on Windows).

## Linux

| Tool | Reads | Route: ssh | Route: agent | Runs as |
|---|---|---|---|---|
| `list_hosts` | inventory, routes, last check-in | server only | server only | — |
| `host_overview` | kernel, uptime, memory, disks | ✓ | ✓ | agent-ro |
| `ps` | process table | ✓ | ✓ | agent-ro |
| `listening_ports` | `ss -tuln` (no owners) | ✓ | ✓ | agent-ro |
| `journal` | `journalctl` | ✓ | ✓ | agent-ro (group `systemd-journal`/`adm`) |
| `systemctl_status`, `failed_units` | systemd | ✓ | ✓ | agent-ro |
| `read_file`, `tail_file`, `list_dir` | files inside floor ∩ certificate | ✓ | ✓ | agent-ro |
| `docker_ps`, `docker_logs` | read-only Docker proxy | ✓ | ✓ | agent-ro |
| `net_connections` | every socket with its owner | ✓ | ✓ | root-report |
| `proc_detail` | one process, binary hash | ✓ | ✓ | root-report |
| `persistence` | cron, systemd, keys, loader, rc files | ✓ | ✓ | root-report |
| `incident_snapshot` | the above plus modules, mounts, firewall, logins, changed files → evidence bucket | ✓ (server relays to the sink) | ✓ (host uploads straight to the bucket) | root-report |
| `memory_capture` | AVML image → evidence bucket, two-person rule | ✓ | ✓ | root-report |
| `sandbox_exec` | read-only SFTP mirror in bubblewrap on the server | ✓ | ✗: no mirror over the agent. A host with both routes uses ssh for it; an agent-only host refuses it | agent-sftp |
| `recent_activity` | the agent's evidence journal (exec, net, login) | ✗ | ✓ when the host turns the journal on | agent-ro |

Besides the tools, the agent route adds a **baseline** (overview and ports from every
heartbeat, diffed in the console) and a **silence alert** for hosts that stop checking in.

## Windows

| Tool | Route: ssm_doc | Route: agent (Win32) | Runs as |
|---|---|---|---|
| `host_overview` | ✓ | ✓ | SSM-doc-root / agent service account |
| `ps` | ✓ | ✓ path, parent, start, CPU, memory for all; command line and user only for the agent's own account (`unreadable` otherwise) | SSM-doc-root / agent service account |
| `read_file`, `tail_file`, `list_dir` | ✓ | ✓ same path rules plus no reparse points; UTF-16 decoded | SSM-doc-root / agent service account |
| `listening_ports` | ✓ | ✓ listening and established, with owning process | SSM-doc-root / agent service account |
| `services` | ✓ | ✓ | SSM-doc-root / agent service account |
| `event_log` | ✓ | ✓ Security with Event Log Readers (installer default) | SSM-doc-root / agent service account |
| `autoruns` | ✓ | ✓ with WMI subscriptions; other users' hives `unreadable` | SSM-doc-root / agent service account |
| `local_accounts` | ✓ | ✓ users and privileged groups; sessions refused to the account | SSM-doc-root / agent service account |
| `defender_status` | ✓ | ✓ settings and detections; exclusions `unreadable` (SYSTEM only) | SSM-doc-root / agent service account |
| `scheduled_tasks` | ✓ | ✓ from the task files (installer grant), last run and result from the task history channel when the host keeps it; protected files `unreadable` | SSM-doc-root / agent service account |
| `iis_overview` | ✓ | ✓ with the installer's read grant on the IIS configuration; worker command line `unreadable` | SSM-doc-root / agent service account |
| `incident_snapshot` | ✓ | ✓ every agent tool, nine event channels and changed files, to the evidence bucket; what the account cannot read is counted in the summary | SSM-doc-root / agent service account |
| `net_connections`, `proc_detail`, `persistence` | ✗ (Linux tools: use `listening_ports`, `ps`, `autoruns`) | ✗ | — |
| `memory_capture` | ✗ | ✗ | — |

The route is chosen per call: every Windows tool goes to a checking-in agent, by the
host's route order. A Windows host with `transport: agent` (no SSM, for example
on-premises) has only the agent. The SSM route runs as SYSTEM and so reads what the
agent's account cannot (other users' hives, Defender exclusions, other accounts' command
lines); where a host has both, pin the route for the host with that in mind.

## macOS

Agent route only (`os: macos`, `transport: agent`), as the hidden user `_sshmcpagent`:
`host_overview`, `ps`, `listening_ports` (with the owning process), `read_file`,
`tail_file`, `list_dir`. Every other tool is refused. See [agent.md](agent.md#macos).

## Forensic hosts

Mounted evidence volumes (`deploy/forensics/`) are read over **ssh** with the forensic
floor; the agent route is not used for them.
