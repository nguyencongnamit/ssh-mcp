# Forensic mode (offline evidence, Windows and Linux)

When a host may be compromised, do not run tools on it: anything running
there can be deceived (a rootkit hides files and processes from any live
tool, ssh-mcp's included), and every live check changes the host a little.
Instead, examine a **snapshot of its disks** on a separate Linux host that
ssh-mcp already treats as an ordinary target.

Supported evidence: NTFS (Windows), ext2/3/4 and XFS (Linux), on a
partition, a whole device or an LVM logical volume.

```
compromised host ──snapshot──► volume ──attach──► forensic host (Linux, ssh-mcp target)
                                                  /forensics/<case>/c   read-only NTFS
                                                        │
                                       ssh-mcp: read_file, list_dir, sandbox_exec
                                       + ssh-mcp-forensic (evtx, registry) in the sandbox
```

Nothing new runs on the compromised host. The forensic host gets the same
guarantees as any Linux target, plus:

- the evidence device is set read-only **in the kernel** (`blockdev --setro`)
  before it is mounted;
- the filesystem is mounted `ro,noexec,nodev,nosuid` without replaying a
  journal (ext: `noload`, XFS: `norecovery`; with the device read-only the
  kernel also skips ext orphan cleanup):
  - NTFS through ntfs-3g, alternate data streams hidden, files shown as
    root:`ssh-mcp-evidence` 0440;
  - ext and XFS by the kernel under `/var/lib/ssh-mcp-evidence` (root only),
    then shown read-only by bindfs at `/forensics/<case>/<label>` with
    **original owners kept** and read permission added. Only the
    `ssh-mcp-evidence` group (the two agent users) can enter
    `/forensics/<case>`;
- LVM volume groups are activated with `metadata_read_only` and
  `read_only_volume_list`, and every logical volume is set read-only in the
  kernel. A volume group whose name is already in use on the forensic host is
  refused (renaming it would write metadata): use another forensic host;
- the forensic helper floor allows `/forensics/` **only**. Linux disks are
  full of absolute symlinks (`/etc/localtime`, `/etc/resolv.conf`); the
  helper resolves them on the forensic host, so with this floor they are
  refused instead of silently showing the forensic host's own files;
- an optional SHA-256 of the device and every step go to
  `/forensics/<case>/custody.log`;
- the built-in deny list refuses credential stores anywhere in the path:
  - Windows: SAM, SECURITY, NTDS, DPAPI keys, Credential Manager, browser
    logins and cookies, memory files, unattend files, 8.3 short names
    (case-insensitive);
  - Linux: `etc/shadow`, `gshadow`, `security/opasswd`, SSH host private
    keys, `etc/ssl/private`, `etc/pki/tls/private`, `etc/letsencrypt`,
    `var/log/btmp*` (failed logins often hold mistyped passwords), Kerberos
    keytabs, SSH and other private keys, `.env` files.

  What an investigation needs stays readable: `auth.log`/`secure`, the
  journal, `wtmp`/`lastlog`, `passwd`/`group`, `sudoers`, `sshd_config`,
  `authorized_keys`, shell histories, crontabs, systemd units,
  `ld.so.preload`.

## Set up

1. Snapshot the volumes of the suspect instance; create volumes from the
   snapshots in the forensic host's Availability Zone and attach them. Keep
   the forensic host isolated: no inbound rules, egress only to the SSM VPC
   endpoints, and none of the suspect host's security groups.
2. Enrol the forensic host as an ssh-mcp target (`deploy/bootstrap-target.sh`)
   and install `ntfs-3g`, `bindfs`, `xfsprogs` and `lvm2`. Prefer an Ubuntu
   forensic host: Ubuntu cloud images use no LVM, so a suspect volume group
   cannot collide with the host's own.
3. Mount each volume:
   `sudo deploy/forensics/mount-evidence.sh --case <case> --label c --device /dev/nvme1n1 --hash`
   (Windows) or `--label root` (Linux). The largest supported filesystem on
   the device is mounted; `--source /dev/nvme1n1p3` or `--source /dev/VG/LV`
   picks another one, e.g. a separate `/var` volume.
   This also installs the forensic helper floor
   ([`helper-policy.json`](../deploy/forensics/helper-policy.json)), which
   allows `/forensics/` only (an existing floor is backed up first).
4. Tag the forensic host `role=forensics` (or a tag of your choice) and add
   to `ssh-mcp.yaml`:

   ```yaml
   sandbox:
     tag_prefixes:
       - { tag: role, value: forensics, prefixes: [/forensics/] }
   ```

   and to `policy.yaml`:

   ```yaml
   paths:
     allow: [/var/log/, /etc/, /forensics/]
   rules:
     - name: ir-forensics
       who: { group: <ir-team-group> }
       hosts: { tags: { role: [forensics] } }
       tools: [list_hosts, host_overview, read_file, tail_file, list_dir, sandbox_exec]
   ```

   Other hosts never mirror `/forensics/`, and their helper floor does not
   allow it.
5. Install `ssh-mcp-forensic` on the **server** (the sandbox runs there, over
   the read-only mirror) at `/usr/local/bin/ssh-mcp-forensic`:
   `cd forensic && CGO_ENABLED=0 go build -trimpath -o ssh-mcp-forensic ./cmd/ssh-mcp-forensic`.

Unmount with `mount-evidence.sh --case <case> --label c --unmount`.

## Use

`ssh-mcp-forensic` parses hostile input inside the no-network sandbox and
prints JSON lines:

```sh
M=/targets/<forensic-host-id>/forensics/<case>/c
ssh-mcp-forensic evtx -id 4624,4625 -since 2026-12-09 $M/Windows/System32/winevt/Logs/Security.evtx
ssh-mcp-forensic evtx -id 1116,1117,5007 "$M/Windows/System32/winevt/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx"
ssh-mcp-forensic evtx -id 21,24,25 "$M/Windows/System32/winevt/Logs/Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx"
ssh-mcp-forensic preset defender $M/Windows/System32/config/SOFTWARE     # exclusions, policy, real-time settings
ssh-mcp-forensic preset run      $M/Windows/System32/config/SOFTWARE     # machine autostarts
ssh-mcp-forensic preset services $M/Windows/System32/config/SYSTEM
ssh-mcp-forensic preset user     $M/Users/<name>/NTUSER.DAT              # user autostarts, RDP client history
ssh-mcp-forensic presets                                                 # all presets
grep -h ' 200 ' $M/inetpub/logs/LogFiles/W3SVC1/u_ex2612*.log | awk '{print $9}' | sort | uniq -c | sort -rn
```

For a Linux disk (`L=/targets/<forensic-host-id>/forensics/<case>/root`):

```sh
grep -h -E 'Accepted|Failed|session opened' $L/var/log/auth.log* $L/var/log/secure* 2>/dev/null | tail -200
journalctl -D $L/var/log/journal --utc --since 2026-12-01 -u ssh -u sshd -o short-iso
last -f $L/var/log/wtmp -F
cat $L/root/.ssh/authorized_keys $L/home/*/.ssh/authorized_keys
ls -la --time-style=full-iso $L/etc/systemd/system $L/etc/cron.d $L/var/spool/cron/crontabs
cat $L/etc/ld.so.preload 2>/dev/null; find $L/tmp $L/var/tmp $L/dev/shm -type f -newer $L/etc/hostname
cat $L/root/.bash_history $L/home/*/.bash_history
```

Event times are UTC. `preset timezone` on the SYSTEM hive gives the host's
time zone, for reading local times in application logs.

## Limits

- A hard link planted by an attacker with SYSTEM rights can expose a denied
  file's content under an allowed name. The deny list matches names, not
  file identities.
- Registry hives are read as they are on disk; transaction logs (`.LOG1`,
  `.LOG2`) are not replayed, so the last changes before the snapshot may be
  missing.
- Event log message templates are not resolved (no DLLs are loaded from the
  image); use the named event data fields.
- ext journals and XFS logs are not replayed, so the last writes before the
  snapshot may be missing.
- Not supported: btrfs, ZFS, LUKS-encrypted volumes, Windows dynamic disks
  and BitLocker, Storage Spaces, mdraid.
- Mirrors go over SSH and SSM; parsing a multi-gigabyte log is slow.
