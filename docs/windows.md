# Windows hosts

ssh-mcp reaches Windows EC2 instances **without installing anything on
them**. Each tool is a fixed AWS Systems Manager *Command document* that the
SSM Agent (preinstalled on AWS Windows images) runs. No SSH, no WinRM, no
inbound port, no local account.

## The trade-off, stated plainly

On Linux, read-only is enforced by the target's operating system: a
non-root user, a forced helper, a no-network sandbox. **Agentless Windows
cannot offer that.** The SSM Agent runs Command documents as `SYSTEM`. On
Windows the hard boundary therefore moves to AWS and to the documents
themselves:

| # | Layer | Enforced by | Guarantee |
|---|---|---|---|
| 1 | IAM ([`deploy/windows/iam-windows-ssm.json`](../deploy/windows/iam-windows-ssm.json)) | AWS | the server may `ssm:SendCommand` only documents named `ssh-mcp-win-*`, only on instances tagged `ssh-mcp=enabled`; every AWS-owned document (`AWS-RunPowerShellScript`, …) and every document or association write is explicitly denied |
| 2 | Typed parameters | SSM | every parameter has an anchored `allowedPattern`; values reach the script as environment variables (`interpolationType: ENV_VAR`), never as script text |
| 3 | Hash pinning | SSM | every `SendCommand` carries the SHA-256 of the exact document the server binary was built with; an edited document is refused by SSM |
| 4 | Read-only scripts | code review + CI | only read cmdlets and .NET reads; a lint test bans every changing verb, `Invoke-Expression`, the call operator, COM, web clients and file writes; paths re-validated on the host, reparse points refused, credential stores refused by a host-side floor |
| 5–8 | Policy, rate limits, kill switch, redaction, untrusted fence, hash-chained audit | ssh-mcp server | unchanged from Linux |

**Residual risk:** a bug in a document script runs as `SYSTEM`. Documents are
small, generated, reviewed like the helper, linted and tested on a real
Windows Server 2022 runner with hostile inputs on every change
([`testbed/windows/run-scripts.ps1`](../testbed/windows/run-scripts.ps1)).
For a host you believe is compromised, prefer [forensic mode](forensics.md):
live tools run on a machine the attacker may control and can be lied to.

Old SSM Agents (before 3.3.2746.0) ignore `ENV_VAR` and substitute text. The
scripts contain no `{{ }}` placeholders, so nothing is substituted, and a
fixed `Contract` parameter that only `ENV_VAR` delivers makes every script
stop at once on such an agent.

## Tools

Shared tools keep their names and arguments; Windows-only tools refuse Linux
hosts, and Linux-only tools (`journal`, `systemctl_status`, `failed_units`,
`docker_*`, `sandbox_exec`) refuse Windows hosts.

| Tool | Document | What it returns |
|---|---|---|
| `host_overview` | `ssh-mcp-win-overview` | OS build and UBR, install and boot time, latest hotfixes, reboot pending, disks, memory, SSM Agent version, IIS state |
| `ps` | `ssh-mcp-win-ps` | pid, parent, owner, start time, CPU, memory, image path, command line (`limit` ≤ 500) |
| `listening_ports` | `ssh-mcp-win-net` | listening TCP/UDP and established TCP with owning process |
| `read_file` | `ssh-mcp-win-read` | `offset`, `length` ≤ 16 KiB, opened shared-read (never blocks IIS) |
| `tail_file` | `ssh-mcp-win-tail` | last `lines` ≤ 2000 |
| `list_dir` | `ssh-mcp-win-dir` | entries with size, modified and created time, attributes, reparse marker, `[denied]` marker; `sort` = name, modified, created |
| `event_log` | `ssh-mcp-win-events` | one channel, ≤ 20 `ids`, `since`/`until` (UTC), `max_events` ≤ 500, `contains`; named event data as JSON |
| `services` | `ssh-mcp-win-services` | state, start mode, path, account; `state` filter incl. `non-microsoft` |
| `scheduled_tasks` | `ssh-mcp-win-tasks` | actions, triggers, principal, author (`created_by`), registration, last/next run |
| `autoruns` | `ssh-mcp-win-autoruns` | Run keys (machine and loaded user hives), Winlogon, AppInit, LSA packages, IFEO debuggers, startup folders, WMI subscriptions, services outside System32 |
| `local_accounts` | `ssh-mcp-win-accounts` | users, privileged group members, interactive and RDP sessions |
| `defender_status` | `ssh-mcp-win-defender` | health, tamper protection, exclusions (preferences and registry), recent detections |
| `iis_overview` | `ssh-mcp-win-iis` | sites, bindings, physical paths, log folders, pools and identities, machineKey present or not, children of `w3wp.exe` |

Output larger than one SSM page (about 20,000 characters) ends with
`[ssh-mcp: more output; call again with cursor=N]`.

## Paths

Windows paths are validated on the server and again on the host. Only plain
drive paths (`C:\dir\file`) are accepted. Refused outright: `\\?\` and `\\.\`
device paths, UNC, alternate data streams, wildcards, `.`/`..`, segments
ending in a dot or space (Windows strips them), reserved device names, 8.3
short names, control and look-alike separator characters. Reparse points
(junctions, symlinks, mount points) anywhere on the path are refused on the
host.

Policy uses a separate list, `windows_paths`, in lower-case `/c/dir/` form:

```yaml
windows_paths:
  allow: [/c/inetpub/, /c/windows/temp/, /c/users/]   # default: logs, inetpub, inetsrv config, tasks, temp, ProgramData\Amazon
  deny:  [/c/users/public/]                            # added to the built-in deny list
```

The built-in deny list (always applied, on the server and inside every
script) covers SAM/SECURITY hives and their RegBack copies, `ntds.dit`,
DPAPI master keys, Credential Manager and Vault, browser login, cookie and
key stores, page/hibernation/swap files, unattend files, short names, and
the generic secret names Linux also denies.

## Deploy

1. **Generate** the documents this server version pins:
   `ssh-mcp windows documents -out ./win-docs` (writes `hashes.txt` too).
2. **Create** them in each account and region that holds Windows hosts, as
   an AWS admin (the server role cannot):
   `deploy/windows/deploy-documents.sh ./win-docs --region <region> [--profile <admin>]`.
   Use `--dry-run` first.
3. **IAM**: add [`iam-windows-ssm.json`](../deploy/windows/iam-windows-ssm.json)
   to the role the server uses in that account.
4. **Tag** each Windows instance `ssh-mcp=enabled`. EC2 inventory marks
   instances with `Platform=windows` as `os=windows`; static inventory uses
   `os: windows`.
5. **Enable** in `ssh-mcp.yaml`: `windows: {enabled: true}`.
6. **Verify**: `ssh-mcp windows verify -config ssh-mcp.yaml` compares every
   document in AWS with the pinned hash.

After upgrading ssh-mcp, repeat 1, 2 and 6: an old document is refused by
SSM (hash mismatch) until the new one is the default version.

Command output is kept in SSM command history (and in CloudTrail metadata).
Scripts redact common secret patterns before printing; the server redacts
again before anything reaches an agent.
