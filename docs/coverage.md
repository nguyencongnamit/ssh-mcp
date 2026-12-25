# Coverage

What each tool reads, and over which route it runs. The server picks one route per host
(see [routing](configuration.md#routing)); a tool that a route does not carry is refused
with a reason, never sent another way behind your back.

Routes:

- **ssh**: agentless, SSH over SSM, direct or a jump host (Linux).
- **agent**: the [check-in agent](agent.md), outbound HTTPS from the host (Linux; on Windows
  the five tools below, routed per call).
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

| Tool | Route: ssm_doc | Route: agent | Runs as |
|---|---|---|---|
| `host_overview`, `ps` | ✓ | ✓ (Win32, no PowerShell) | SSM-doc-root / agent service account |
| `read_file`, `tail_file`, `list_dir` | ✓ | ✓ (same path rules plus no reparse points) | SSM-doc-root / agent service account |
| `listening_ports`, `net_connections`, `proc_detail`, `persistence` | ✓ | ✗ | SSM-doc-root |
| `event_log`, `services`, `scheduled_tasks`, `autoruns`, `local_accounts`, `defender_status`, `iis_overview` | ✓ | ✗ | SSM-doc-root |
| `incident_snapshot` | ✓ | ✗ | SSM-doc-root |
| `memory_capture` | ✗ | ✗ | — |

The route is chosen per call: the five agent tools go to a checking-in agent, the rest
to `ssm_doc`. A Windows host with `transport: agent` (no SSM, for example on-premises)
has only the five; the others are refused with the reason.

## Forensic hosts

Mounted evidence volumes (`deploy/forensics/`) are read over **ssh** with the forensic
floor; the agent route is not used for them.
