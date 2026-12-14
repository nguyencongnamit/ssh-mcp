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

The script creates `agent-ro` and `agent-sftp` (no sudo, password `*`, fixed
uid == gid from a reserved range, see [account ids](#account-ids)), adds a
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

## Account ids

Container processes appear on the host under their numeric uid. If
`agent-ro` shares a uid with one, for example 999, the default of redis,
postgres and many other images and also what `useradd --system` hands out
first on a fresh Ubuntu, then as far as the kernel is concerned that process
*is* `agent-ro`. `agent-ro` can read its `/proc/<pid>/environ` and the files it
writes to bind mounts, and can signal it.

So the bootstrap gives `agent-ro`, `agent-sftp` and `ssh-mcp-docker` fixed
ids, uid == gid, from a reserved range:

| Variable | Default | |
|---|---|---|
| `SSH_MCP_ID_MIN` / `SSH_MCP_ID_MAX` | `61000` / `61183` | above login.defs `UID_MAX` (60000), so normal `useradd` numbering is unaffected; below systemd's `DynamicUser` range (61184-65519) and `nobody` |
| `SSH_MCP_ID_SCAN_PATHS` | `/var/lib/docker/volumes /var/lib/containers/storage/volumes /srv /opt /data /mnt` | ids owning files here are skipped; add your bind-mount roots |

An id is skipped if an account or group has it (`getent`, so LDAP/SSSD
too), if any process runs with it (real, effective, saved or filesystem
uid/gid), if a file under the scan paths is owned by it, or if it falls in
an `/etc/subuid` / `/etc/subgid` range. Use the same range across a fleet so
ids stay predictable, and pick another one if your directory already uses
it.

The helper checks this on every call. If any process outside an ssh-mcp
session (sshd, the helper and its children, the account's `systemd --user`)
runs under its uid, it warns on stderr. The server records the warning with
the call's audit record, shown as the call's detail in the console, and logs
`helper warning`. The warning never reaches the agent, and the helper never
touches those processes. It cannot see processes hidden by `/proc` mounted
with `hidepid`.

### UID migration

Hosts bootstrapped before fixed ids keep their accounts; re-running the
bootstrap prints `WARNING: agent-ro has uid 999, outside 61000-61183 or
shared with other processes`. To move them:

```sh
MIGRATE_IDS=1 CA_PUBKEY=... HELPER_URL=... HELPER_SHA256=... ./deploy/bootstrap-target.sh
```

With `MIGRATE_IDS=1` the script:

1. stops `ssh-mcp-docker-proxy.socket`/`.service` if installed, and refuses
   to go on while any `ssh-mcp-helper` process runs under the old uid (retry
   when idle);
2. refuses if `/` is owned by the old uid or the account's home is not `/`.
   `usermod -u` re-owns files only inside a home directory that the user
   owns, so with home `/` owned by root nothing on disk changes;
3. `groupmod -g <new>` for the account's own group, then `usermod -u <new>
   -g <new>`. usermod refuses to change a uid that any running process uses,
   and on a colliding host those processes are the containers'. So it runs in
   a private pid namespace (`unshare --pid --fork --mount-proc`), where it sees
   none of them. The containers keep running under the old uid, now no longer
   `agent-ro`;
4. re-owns only the helper's own paths, the sockets under `/run/ssh-mcp`.
   Nothing else is chowned: other files with the old uid belong to whoever
   shared it;
5. starts the Docker proxy socket again (systemd recreates its socket with
   the new group).

By hand, the same steps are:

```sh
systemctl stop ssh-mcp-docker-proxy.socket ssh-mcp-docker-proxy.service   # if installed
pgrep -u agent-ro -x ssh-mcp-helper && echo "busy, retry"                   # must print nothing
stat -c %u /                                                               # must be 0
groupmod -g 61000 agent-ro
unshare --pid --fork --mount-proc usermod -u 61000 -g agent-ro agent-ro
find /run/ssh-mcp -xdev -group <old-gid> -exec chgrp -h agent-ro {} +
systemctl start ssh-mcp-docker-proxy.socket                                # if installed
```

Repeat for `agent-sftp` and `ssh-mcp-docker`, each with its own id. Never use
`pkill -u agent-ro`, `find / -user <old uid> -exec chown` or `userdel -f`
on such a host: with a shared uid they act on the containers' processes and
files. `remove-target.sh` now kills only `ssh-mcp-helper` processes for the
same reason. The test bed runs this migration with a process and a file that
share the old uid (`testbed/target/uid-migration-test.sh`).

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
