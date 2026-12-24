#!/usr/bin/env bash
# Mount a Windows evidence volume read-only for ssh-mcp, on a forensic host
# that is already an ssh-mcp target (deploy/bootstrap-target.sh).
#
#   sudo ./mount-evidence.sh --case CASE --label c --device /dev/nvme1n1 [--hash]
#   sudo ./mount-evidence.sh --case CASE --label c --unmount
#
# What it does, in order:
#   1. sets the whole device and every partition read-only in the kernel
#      (blockdev --setro), before anything opens it;
#   2. optionally hashes the device (SHA-256) for the chain of custody;
#   3. mounts the largest NTFS partition with ntfs-3g read-only, no exec,
#      no devices, no setuid, alternate data streams hidden, files owned by
#      root and readable only by the ssh-mcp-evidence group;
#   4. installs the forensic helper floor (allows /forensics/) if missing;
#   5. appends what it did to /forensics/CASE/custody.log.
#
# It never writes to the device, never replays the NTFS journal and never
# removes a hibernation file (blockdev --setro makes the kernel refuse writes
# even if ntfs-3g tried). A volume that ntfs-3g will not mount read-only
# is left alone.
set -euo pipefail

CASE='' LABEL='' DEV='' HASH=0 UNMOUNT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --case) CASE=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --device) DEV=$2; shift 2 ;;
    --hash) HASH=1; shift ;;
    --unmount) UNMOUNT=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[[ "$CASE" =~ ^[a-z0-9][a-z0-9-]{2,62}$ ]] || { echo "--case must be 3-63 chars of a-z 0-9 -" >&2; exit 2; }
[[ "$LABEL" =~ ^[a-z0-9]{1,16}$ ]] || { echo "--label must be 1-16 chars of a-z 0-9 (e.g. c, d)" >&2; exit 2; }

ROOT=/forensics/$CASE
MNT=$ROOT/$LABEL
LOG=$ROOT/custody.log
GROUP=ssh-mcp-evidence
note() { printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${SUDO_USER:-root}" "$*" | tee -a "$LOG"; }

if [ "$UNMOUNT" = 1 ]; then
  mountpoint -q "$MNT" || { echo "$MNT is not mounted" >&2; exit 1; }
  umount "$MNT"
  note "unmounted $MNT"
  exit 0
fi

[ -b "$DEV" ] || { echo "--device must be a block device" >&2; exit 2; }
command -v ntfs-3g >/dev/null || { echo "install ntfs-3g first (apt-get install ntfs-3g)" >&2; exit 1; }
# Refuse the root disk or anything mounted.
if lsblk -nro MOUNTPOINT "$DEV" | grep -q .; then
  echo "$DEV (or a partition on it) is mounted; refusing" >&2; exit 1
fi

install -d -m 0755 /forensics
install -d -m 0750 -o root -g root "$ROOT"
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
for u in agent-ro agent-sftp; do id "$u" >/dev/null 2>&1 && usermod -aG "$GROUP" "$u"; done
chgrp "$GROUP" "$ROOT"
touch "$LOG"; chmod 0640 "$LOG"; chgrp "$GROUP" "$LOG"

# 1. Read-only in the kernel, whole disk and partitions.
for d in $(lsblk -nrpo NAME "$DEV"); do blockdev --setro "$d"; done
note "case=$CASE label=$LABEL device=$DEV serial=$(lsblk -dno SERIAL "$DEV" 2>/dev/null | tr -d ' ') size=$(blockdev --getsize64 "$DEV") setro=$(blockdev --getro "$DEV")"

# 2. Optional device hash.
if [ "$HASH" = 1 ]; then
  note "sha256 started for $DEV"
  sum=$(sha256sum "$DEV" | awk '{print $1}')
  note "sha256 $DEV $sum"
fi

# 3. Pick the largest NTFS partition (or the device itself).
# blkid -p probes the superblock itself (read-only); lsblk's FSTYPE comes from
# udev and is often empty for a volume attached minutes ago or in a container.
PART=$(for d in $(lsblk -nrpo NAME "$DEV"); do
  [ "$(blkid -p -o value -s TYPE "$d" 2>/dev/null)" = ntfs ] && echo "$(blockdev --getsize64 "$d") $d"
done | sort -rn | head -1 | awk '{print $2}')
[ -n "$PART" ] || { echo "no NTFS filesystem found on $DEV" >&2; exit 1; }
install -d -m 0750 -o root -g "$GROUP" "$MNT"
GID=$(getent group "$GROUP" | cut -d: -f3)
ntfs-3g "$PART" "$MNT" -o "ro,noexec,nodev,nosuid,show_sys_files,streams_interface=none,uid=0,gid=$GID,fmask=0337,dmask=0227"
mount | grep -F " $MNT " | grep -q "(ro" || { umount "$MNT"; echo "mount is not read-only; unmounted" >&2; exit 1; }
note "mounted $PART at $MNT read-only (ntfs-3g $(ntfs-3g --version 2>&1 | head -1 | awk '{print $2}'))"

# 4. Helper floor that allows /forensics/.
FLOOR=/etc/ssh-mcp/helper-policy.json
if [ ! -f "$FLOOR" ]; then
  install -d -m 0755 /etc/ssh-mcp
  install -m 0644 -o root -g root "$(dirname "$0")/helper-policy.json" "$FLOOR"
  note "installed $FLOOR"
elif ! grep -q '"/forensics/"' "$FLOOR"; then
  echo "warning: $FLOOR exists but does not allow /forensics/; ssh-mcp will not see the evidence" >&2
fi
echo "ok: $MNT. Tag this instance role=forensics so the sandbox mirrors /forensics/."
