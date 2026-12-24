# Forensic mode (offline Windows evidence)

When a Windows host may be compromised, do not run tools on it: anything
running there can be deceived, and every live check changes the host a
little. Instead, examine a **snapshot of its disks** on a separate Linux
host that ssh-mcp already treats as an ordinary target.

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
- NTFS is mounted with `ro,noexec,nodev,nosuid`, alternate data streams
  hidden, files owned by root and readable only by the `ssh-mcp-evidence`
  group (the two agent users);
- an optional SHA-256 of the device and every step go to
  `/forensics/<case>/custody.log`;
- the built-in deny list refuses Windows credential stores (SAM, SECURITY,
  NTDS, DPAPI keys, Credential Manager, browser logins and cookies, memory
  files, unattend files) and 8.3 short names, case-insensitively.

## Set up

1. Snapshot the volumes of the suspect instance; create volumes from the
   snapshots in the forensic host's Availability Zone and attach them. Keep
   the forensic host isolated: no inbound rules, egress only to the SSM VPC
   endpoints, and none of the suspect host's security groups.
2. Enrol the forensic host as an ssh-mcp target (`deploy/bootstrap-target.sh`)
   and install `ntfs-3g`.
3. Mount each volume:
   `sudo deploy/forensics/mount-evidence.sh --case <case> --label c --device /dev/nvme1n1 --hash`
   This also installs the forensic helper floor
   ([`helper-policy.json`](../deploy/forensics/helper-policy.json)), which
   allows `/forensics/`.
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
- Mirrors go over SSH and SSM; parsing a multi-gigabyte log is slow.
