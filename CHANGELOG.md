# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Check-in agent** (`ssh-mcp-agent`, opt-in per host): a second route to a machine with the same tools,
  guards and answers. Outbound HTTPS only (mTLS, long-poll, proxy support), no listening socket. One-time join
  tokens, 24 h client certificates renewed automatically, optional EC2 instance identity binding, revocation
  and a server kill switch that act within seconds, a local disable file. macOS agent (launchd, hidden `_sshmcpagent` user, `deploy/macos`): `host_overview`, `ps`,
  `listening_ports` and the file tools with the macOS commands; inventory `os: macos` is agent-only.
  Optional Compute Engine instance identity binding too (Google-signed token for the server's
  URL, project allowlist). Tasks are signed by a separate,
  KMS-capable task key (host, tool, argument hash, nonce, expiry); unsigned, forged, replayed, expired and
  wrong-host tasks are dropped. A fixed compiled-in catalog, validated by the agent; the host's root-owned
  floor (paths, incident mode, memory capture) wins over the server's policy. Evidence goes from the host
  straight to the bucket through presigned, checksummed parts. Heartbeats give a baseline (console diff) and a
  silence alert. Optional evidence journal ring buffer and the `recent_activity` tool. systemd sandbox
  (no capabilities, `SocketBindDeny=any`, syscall filter, resource caps), self-update from offline-signed
  releases with rollback (Linux root timer; Windows SYSTEM scheduled task; macOS root launchd job), `install-agent.sh` / `uninstall-agent.sh`. Windows service that runs most of the
  Windows catalog through Win32 calls (processes with command line and user, sockets with owner, services,
  event logs including Security through Event Log Readers, autoruns, local accounts, Defender, scheduled
  tasks from the task definitions with run history and deletions from the task history channel, WMI event
  subscriptions, IIS sites, pools and workers, UTF-16 text files, and the incident snapshot to the evidence
  bucket under the same grant checks as Linux), routed per call. The installer grants the agent's account read on the task
  definitions, the WMI subscription namespace and, when IIS is installed, its configuration (`-NoTaskRead`,
  `-NoWMIRead`, `-NoIISConfig`); `-IncidentMode` allows the snapshot on the host.
  `scheduled_tasks` names the task author `created_by` on both routes (`author` was masked by redaction). An agent
  answers a task for a tool it does not have with a refusal instead of a timeout. See [docs/agent.md](docs/agent.md).
- Redaction keeps fixed Windows event constants (`AuthenticationPackageName`, `ElevatedToken` and two
  more, only with known values) that the assignment rule used to mask.
- **Console behind Cloudflare Access** (`console.access`): the console verifies the Access assertion on every
  request (signature, issuer, audience, expiry, allowed emails) instead of Basic auth; one sign-in.
- **Routing** per host, tag or group (`routing:`; default agent → ssh → ssm_doc), `transport: agent` for
  hosts never reached over SSH, and route, available routes, last check-in and trust in `list_hosts` and the
  console. [docs/coverage.md](docs/coverage.md) lists every tool per route.
- `evidence.s3.endpoint` and `.ca_file` for S3-compatible stores.
- Test bed: the target also runs the agent, an agent-only host with no inbound port, MinIO over TLS; e2e
  parity between routes, implant detection and evidence over the agent route.

- **Windows hosts, agentless**: thirteen fixed SSM Command documents (PowerShell, `ENV_VAR` parameters,
  hash-pinned per call) behind the existing tool names plus `event_log`, `services`, `scheduled_tasks`,
  `autoruns`, `local_accounts`, `defender_status` and `iis_overview`. Windows path validation on the server
  and on the host; `windows_paths` policy; IAM policy, document deploy script, `ssh-mcp windows documents`
  and `ssh-mcp windows verify`. CI runs every script on Windows Server 2022 with hostile inputs.
- **Forensic mode** (Windows and Linux evidence): `deploy/forensics/mount-evidence.sh` mounts NTFS, ext2/3/4
  and XFS snapshot volumes, on partitions or LVM, read-only (kernel read-only device, no journal replay,
  LVM without metadata writes, bindfs view that keeps owners, forensic helper floor `/forensics/` only,
  custody log), `sandbox.tag_prefixes` mirrors `/forensics/` only on tagged hosts, and the
  separate `forensic/` module builds `ssh-mcp-forensic` (EVTX and registry hive parsing, fuzzed).
- Built-in deny list: Linux credential files anywhere in a path (shadow, host keys, TLS private dirs, btmp,
  keytabs) for mounted evidence; Windows credential stores, memory files, unattend files and 8.3 short names;
  multi-element `**/a/b` patterns. Redaction: ASP.NET machine keys, `ConvertTo-SecureString` literals,
  `net user` passwords.

- **Runtime evidence** (opt-in per host, `ROOT_REPORT=1`): a single-purpose root helper on a unix socket
  only `agent-ro` can open (`SO_PEERCRED`, seccomp, capability bounding set and drop, child per request,
  certificate re-check), and the tools `net_connections`, `proc_detail` (integer PID, SHA-256 of the running
  binary, deleted flag, parent chain, env names only), `persistence` (cron, systemd, `ld.so.preload`,
  `authorized_keys` as fingerprints, `sudoers.d` listing, rc files; mtime or ctime in a window ≤ 90 days).
- **Incident mode**: `incident_mode` policy entries with a required expiry; `incident_snapshot` (Linux tar.gz
  with SHA-256 manifest; Windows via the new fixed SSM document `ssh-mcp-win-snapshot`) streamed to an
  evidence sink (directory or S3, create-only, `.sha256` sidecar, hash in the audit log) with only a summary
  returned. Alert rule `incident`.
- **`memory_capture`** (Linux, `MEMORY_CAPTURE=1`, off by default): AVML image streamed to the evidence sink,
  never through the agent, behind incident mode and a two-person rule (console Approvals page, single use).
- **Evidence mirror paths**: `sandbox.evidence_paths` (`opt`, `srv`, `var_www`, `var_spool_cron`,
  `home_ssh`), each off unless named and also opted into by the host (`EVIDENCE_PATHS`). Path policy allow
  entries may use wildcards.
- Design doc: [`kube_read`](docs/design/kube-read.md), read-only Kubernetes evidence (not implemented).

### Fixed

- Data race between the sandbox mirror's `Close` and its refresh loop.

### Security

- Build with Go 1.26.12 (net/http and httputil fixes: GO-2026-7052, -7051, -7049, -7037, -6859) and
  github.com/pkg/sftp v1.13.13 (GO-2026-7077: a data race on pipelined requests could crash the read-only SFTP helper).

## [0.2.0-rc.1] - 2026-11-03

Release candidate. Not yet run on a production fleet; v0.2.0 waits for a
staging pilot on real hosts (see ROADMAP.md).

### Added
- End-to-end attack suite now runs on every pull request against Ubuntu 22.04,
  24.04 and 26.04, Debian 12 and Amazon Linux 2023 targets (#7).
- Go fuzz tests for request decoding, the path policy and the certificate
  path-policy check, run in CI on every pull request (#10).
- Generic OIDC sign-in (`oidc.provider: generic`) for Okta, Keycloak, Google,
  Auth0 and other issuers, with configurable subject, groups and username
  claims (dotted names for nested claims); scopes read from `scp` or `scope`
  (#9).
- Provider-neutral `who: { group: ... }` in policy; `entra_group` remains an
  alias. User subjects other than Entra object IDs are accepted (case-sensitive).
- Policy hot reload: `systemctl reload ssh-mcp` (SIGHUP) re-reads
  `policy.yaml`; invalid files are refused and every attempt is audited.
- CA key in AWS KMS (`ca_kms`): an ECC_NIST_P256 key signs every
  certificate through `kms:Sign`; the private key never leaves KMS (#12).
- `docker_ps` and `docker_logs` tools through a read-only Docker proxy
  (`ssh-mcp-helper --docker-proxy`, opt-in per host with `DOCKER_PROXY=1`).
  The proxy answers only container list and non-following logs, rebuilds
  each upstream request from validated values, and never returns labels,
  commands, environment or mounts. agent-ro never gets the Docker socket (#8).
- Opt-in alerts to Slack and Microsoft Teams (same alerts to both): refusal
  bursts, calls the target refused after the server allowed them, and admin
  actions, each linking to the console call trail. Off by default.
- Jump-host transport (`transport: jump`) for fleets outside AWS or without
  SSM: one bastion connection per call, TCP forwarding only, certificates
  pinned to the bastion's address; sandbox mirrors use `ssh -W` through the
  same bastion. Covered end to end by a bastion container in the test bed.

### Changed
- `tools: ["*"]` in a policy now includes the two Docker tools; they return
  "not enabled" on hosts without the proxy.
- Architecture diagram is now a drawn SVG (light and dark) instead of Mermaid source.

### Fixed
- CLI `kill`, `unkill`, `token create` and `token revoke` now write audit
  records (`cli:<user>`), as the console already did.

### Documentation
- AppArmor profiles for Ubuntu servers (`deploy/apparmor/`), tested on real
  24.04 and 26.04 hosts in CI; deployment guide corrected (24.04 needs the
  user-namespace profile, 26.04 the fusermount3 override) (#11).
- OpenSSH 9.8+ `PerSourcePenalties`: how to exempt the ssh-mcp source address.

## [0.1.0] - 2026-11-03

First public preview.

### Added
- MCP server (streamable HTTP) with 11 tools: `list_hosts`, `host_overview`,
  `ps`, `listening_ports`, `journal`, `systemctl_status`, `failed_units`,
  `read_file`, `tail_file`, `list_dir`, `sandbox_exec`.
- `ssh-mcp-helper` target boundary: fixed argv per tool, no shell,
  symlink/FIFO-safe reads, refuses root, read-only SFTP mode for the mirror.
- Per-call Ed25519 SSH certificates with forced command, no extensions,
  pinned source address and the path policy embedded as a signed extension.
- Transports: SSH over AWS SSM `AWS-StartSSHSession`, and direct SSH.
- bubblewrap sandbox over an sshfs read-only mirror with per-call cgroup v2
  pids/memory limits and a concurrency cap.
- Policy: who (OIDC group/user, bot token) × host tags × tools, rate limits,
  path allow/deny with globs and a built-in deny list.
- Redaction filter (cloud keys, JWTs, PEM, passwords, DSNs, CLI secret flags,
  entropy) and untrusted-output fencing.
- Hash-chained, append-only, optionally HMAC-keyed audit log; kill switch;
  hashed, expiring bot tokens.
- Admin web console: overview, activity with call trails, hosts, identities,
  policy, audit integrity; ⌘K palette; light and dark themes.
- Target bootstrap and removal scripts, IAM policy, systemd unit.
- Docker test bed and an end-to-end suite that attacks the boundary.

### Security
- Build with Go 1.26.10 and current dependencies (govulncheck clean).
- Fixed 13 findings from a pre-release adversarial review (see
  `docs/threat-model.md`).

[Unreleased]: https://github.com/nguyencongnamit/ssh-mcp/compare/v0.2.0-rc.1...HEAD
[0.2.0-rc.1]: https://github.com/nguyencongnamit/ssh-mcp/compare/v0.1.0...v0.2.0-rc.1
[0.1.0]: https://github.com/nguyencongnamit/ssh-mcp/releases/tag/v0.1.0
