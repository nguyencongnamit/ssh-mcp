# Deployment

## Server

1. Run it in a private subnet with no inbound internet. Linux with cgroup v2.
2. Install: `ssh-mcp` binary, AWS CLI + `session-manager-plugin` (SSM
   transport), `bwrap`, `sshfs` / `fusermount3`, `prlimit`.
   **Ubuntu AppArmor.** The live tools need nothing. `sandbox_exec` does:

   | Release | Blocks | Fix |
   |---|---|---|
   | 24.04 | unprivileged user namespaces (bubblewrap) | load [`deploy/apparmor/ssh-mcp`](../deploy/apparmor/ssh-mcp) |
   | 26.04 | fusermount3 mount points (sshfs mirrors under `data_dir`) | add [`deploy/apparmor/fusermount3.local`](../deploy/apparmor/fusermount3.local) as `/etc/apparmor.d/local/fusermount3` |

   Both keep the system-wide restrictions on for everything else; each file
   has its install commands at the top. 26.04 already ships a bwrap profile,
   so the first file is not needed there. CI loads both on real 24.04 and
   26.04 hosts and checks that each is refused without its profile and works
   with it (`.github/workflows/apparmor.yml`). Avoid turning
   `kernel.apparmor_restrict_unprivileged_userns` off host-wide.
3. Keys:
   ```sh
   ssh-mcp ca init -key /etc/ssh-mcp/ca_key
   ssh-mcp audit keygen -out /etc/ssh-mcp/audit.key
   ssh-mcp ca pubkey -config /etc/ssh-mcp/ssh-mcp.yaml > ssh-mcp-ca.pub   # copy to targets
   ```
4. Write `/etc/ssh-mcp/ssh-mcp.yaml` and `policy.yaml` from
   [`deploy/`](../deploy) and validate with `ssh-mcp policy check`.
5. Install [`deploy/ssh-mcp.service`](../deploy/ssh-mcp.service).
   `Delegate=pids memory` gives each sandbox its own cgroup; with
   `sandbox.cgroups: required` the server refuses to start without it.

### CA key in AWS KMS

Instead of `ca_key`, the CA can be an asymmetric KMS key, so the signing key
never exists on the server's disk:

```sh
aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY \
  --description "ssh-mcp user CA"
aws kms create-alias --alias-name alias/ssh-mcp-ca --target-key-id <key-id>
```

```yaml
ca_kms:
  key_id: alias/ssh-mcp-ca
  region: <region>
```

Grant the server role `kms:GetPublicKey` and `kms:Sign` on that key only.
`ssh-mcp ca pubkey -config ...` prints the `ecdsa-sha2-nistp256` public key
for targets. Every certificate is one `kms:Sign` call through the AWS CLI, so
each tool call costs one KMS round trip plus the CLI's start-up time. KMS
signing quotas apply. It has not yet been measured against real KMS.

### AWS

Attach [`deploy/iam-server-role.json`](../deploy/iam-server-role.json) to the
server's instance role. It allows `ssm:StartSession` only with the
`AWS-StartSSHSession` document (`ssm:SessionDocumentAccessCheck`) and only on
instances tagged `ssh-mcp=enabled`. It grants no `ssm:SendCommand`. Without a
NAT route, add VPC endpoints for `ssm`, `ssmmessages` and `ec2messages`.

## Targets

Requirements: systemd Linux with OpenSSH 8.2+. Every pull request runs the
full end-to-end attack suite against these targets:

| Target | OpenSSH |
|---|---|
| Ubuntu 22.04 | 8.9 |
| Ubuntu 24.04 | 9.6 |
| Ubuntu 26.04 | 10.2 |
| Debian 12 | 9.2 |
| Amazon Linux 2023 | 9.9 |

Ubuntu 20.04 and Debian 11 also meet the requirements but are not in CI.
Amazon Linux 2 (OpenSSH 7.4) is refused. Run once, as root (for example
through SSM Run Command):

```sh
CA_PUBKEY="$(cat ssh-mcp-ca.pub)" \
HELPER_URL=https://github.com/nguyencongnamit/ssh-mcp/releases/download/v0.1.0/ssh-mcp-helper-linux-amd64 \
HELPER_SHA256=<sha256 from the release SHA256SUMS> \
  ./deploy/bootstrap-target.sh          # or HELPER_SRC=/path/to/ssh-mcp-helper
```

The script creates `agent-ro` and `agent-sftp` (no sudo, password `*`), adds a
`Match User`-scoped sshd drop-in (forced helper, `ExposeAuthInfo`,
`TrustedUserCAKeys`, principals file), validates with `sshd -t` and rolls back
on failure. Existing corporate SSH CA settings for other users are untouched.
Then tag the instance `ssh-mcp=enabled` and add `<instance-id> <host key>` to
the server's `known_hosts`.

For `docker_ps` / `docker_logs`, add `DOCKER_PROXY=1` and keep
`ssh-mcp-docker-proxy.socket` and `.service` next to the script. It creates
the `ssh-mcp-docker` user (in the `docker` group) and a socket only `agent-ro`
can open. See [tools](tools.md#docker-tools).

Remove with `deploy/remove-target.sh`; untagging alone cuts access at the IAM
layer.

## Runtime evidence

Off by default, per host and per feature. Bootstrap flags (all with the
same `bootstrap-target.sh` run, keep the listed files next to it):

| Flag | Installs | Needs |
|---|---|---|
| `ROOT_REPORT=1` | root helper unit and socket: `net_connections`, `proc_detail`, `persistence`, `incident_snapshot` | `ssh-mcp-root-report.socket`, `.service` |
| `MEMORY_CAPTURE=1` | pinned AVML at `/usr/local/libexec/ssh-mcp-avml` and the drop-in that adds `CAP_SYS_RAWIO`/`CAP_SYS_ADMIN` | `ROOT_REPORT=1`, `ssh-mcp-root-report-memory.conf`, `AVML_SHA256` and `AVML_SRC` or an `https` `AVML_URL` |
| `EVIDENCE_PATHS="opt var_www home_ssh"` | widens the host's path floor for the sandbox mirror's evidence paths | the server's `sandbox.evidence_paths`; see [configuration](configuration.md#evidence-mirror-paths) |

```sh
CA_PUBKEY="$(cat ssh-mcp-ca.pub)" HELPER_URL=... HELPER_SHA256=... \
ROOT_REPORT=1 MEMORY_CAPTURE=1 AVML_URL=https://.../avml AVML_SHA256=<sha256> \
  ./deploy/bootstrap-target.sh
```

Running it again without a flag does not remove that feature; use
`remove-target.sh` (it removes all of them) and bootstrap again.

### Evidence sink

`incident_snapshot` and `memory_capture` refuse to run without one. In
`ssh-mcp.yaml`:

```yaml
evidence:
  s3:
    bucket: example-ir-evidence
    prefix: ssh-mcp
    region: us-east-1
    kms_key_id: alias/example-ir-evidence   # optional, SSE-KMS
  # dir: /var/lib/ssh-mcp/evidence          # or a local, write-once volume
```

Objects are `<prefix>/<host>/<UTC time>-<call id>-<tool>.<ext>` plus a
`.sha256` sidecar, created once and never overwritten.

IAM for the **server's** role: write only, nothing else on the bucket.

```json
{
  "Effect": "Allow",
  "Action": "s3:PutObject",
  "Resource": "arn:aws:s3:::example-ir-evidence/ssh-mcp/*"
}
```

Add `kms:GenerateDataKey` on the key when `kms_key_id` is set. No
`GetObject`, `ListBucket` or `DeleteObject`: the server never reads
evidence back. For Windows snapshots the **instance role** of each
Windows host needs the same `s3:PutObject` on the prefix, because the SSM
Agent writes the output.

Recommended on the bucket: **Object Lock** (compliance or governance mode,
retention to match your incident process), versioning, Block Public
Access, default encryption with a dedicated KMS key, server access logs or
CloudTrail data events for reads, and a bucket policy that allows reads
only to the people handling the incident. The memory images in it are as
sensitive as the hosts themselves.

### Incident mode

**On** for a host: add an entry to `policy.yaml`, check it with
`ssh-mcp policy check`, and reload (`systemctl reload ssh-mcp`, SIGHUP;
the reload is audited).

```yaml
incident_mode:
  - name: web-intrusion
    ticket: INC-1234
    ids: [i-0123456789abcdef0]        # or hosts: { tags: { app: [web] } }
    until: "2027-01-02T00:00:00Z"     # required, at most 30 days ahead
    memory_capture: false             # true allows memory_capture (still two-person)
```

A rule must also grant the tools (`incident_snapshot`, `memory_capture`)
to the responders, like any other tool. **Off**: delete the entry and
reload, or let `until` pass; calls then fail with "incident mode for this
host expired at …". Every call, refusal and stored object alerts through
the `incident` alert rule.

`memory_capture` additionally needs a second person: the first call opens
a request on the console's **Approvals** page; someone other than the
requester approves it there, and the agent repeats the call within 30
minutes. Each approval works once.

### OpenSSH 9.8+ source penalties

OpenSSH 9.8 and later (Amazon Linux 2023 ships 9.9, Ubuntu 26.04 ships 10.2) penalise a source address
after failed logins or crashes (`PerSourcePenalties`, on by default). Every
call from ssh-mcp comes from one address, so a burst of failures, such as a
rotated CA not yet rolled out to a host, can block all agents from that host
for a while. Over SSM the source is the host's own loopback. If you see
`drop connection ... penalty` in the target's sshd log, exempt the ssh-mcp
source rather than turning penalties off:

```
# /etc/ssh/sshd_config.d/40-ssh-mcp-penalties.conf
PerSourcePenaltyExemptList 127.0.0.1/32,::1/128   # SSM transport
# PerSourcePenaltyExemptList 10.0.1.10/32         # direct transport: the server's address
```

The exemption covers only that address; every other source is still
penalised.

## Targets without SSM: jump host

For fleets outside AWS, or without SSM, ssh-mcp can reach targets through an
SSH bastion. The bastion account only forwards TCP to the targets' sshd; it
never gets a shell. On the bastion:

```
# /etc/ssh/sshd_config.d/40-ssh-mcp-jump.conf
Match User ssh-mcp-jump
    AllowTcpForwarding local
    PermitOpen 10.0.1.11:22 10.0.1.12:22   # the targets, nothing else
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    ForceCommand /bin/false
```

On the server:

```yaml
transport:
  jump:
    address: bastion.internal:22
    user: ssh-mcp-jump
    key_file: /etc/ssh-mcp/jump_key            # 0600; its public key goes in the bastion account
    known_hosts: /etc/ssh-mcp/jump_known_hosts # the bastion's host key
    source_address: 10.0.0.5/32                # the bastion's address as targets see it
```

Hosts then use `transport: jump` and `address: <target>:22` in the inventory.
Certificates for jump hosts are pinned to `source_address`, so they are
useless from anywhere but the bastion. Each live call opens one bastion
connection; sandbox mirrors reach the target through the same bastion with
`ssh -W`. The test bed runs this path end to end through a real OpenSSH
bastion container.

## Console

Keep `console.listen` on `127.0.0.1` and reach it with SSM port forwarding:

```sh
aws ssm start-session --target <server-instance-id> \
  --document-name AWS-StartPortForwardingSession \
  --parameters portNumber=8444,localPortNumber=8444
```

## Rollout checklist

- [ ] Test bed green (`make test`, `make e2e`) on your build.
- [ ] One staging host, one bot token, staging tag only.
- [ ] Review console refusals and redaction counts for two weeks.
- [ ] Fix permissions on any world-readable secret the pilot surfaces.
- [ ] Widen to all staging, enable OIDC, then production for on-call groups.
- [ ] Runtime evidence: evidence bucket with Object Lock first, then
      `ROOT_REPORT=1` on staging, one drill with `incident_mode` on and off,
      and `MEMORY_CAPTURE=1` only where memory forensics is in your plan.
