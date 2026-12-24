#!/usr/bin/env bash
# Mount an evidence volume (Windows or Linux) read-only for ssh-mcp, on a
# forensic host that is already an ssh-mcp target (deploy/bootstrap-target.sh).
#
#   sudo ./mount-evidence.sh --case CASE --label c --device /dev/nvme1n1 [--source /dev/X] [--hash]
#   sudo ./mount-evidence.sh --case CASE --label c --unmount
#
# Filesystems: NTFS, ext2/3/4 and XFS, on a partition, the whole device, or an
# LVM logical volume. Without --source the largest supported filesystem on the
# device is mounted; --source picks one partition or LV (/dev/VG/LV) on it.
#
# What it does, in order:
#   1. sets the device and every partition read-only in the kernel
#      (blockdev --setro), before anything opens it; LVM volumes are activated
#      with metadata writes disabled and set read-only the same way;
#   2. optionally hashes the device (SHA-256) for the chain of custody;
#   3. mounts read-only, no exec, no devices, no setuid, without replaying a
#      journal (ext: noload; XFS: norecovery):
#        NTFS   ntfs-3g, files shown as root:ssh-mcp-evidence 0440;
#        ext/XFS the kernel mounts it under /var/lib/ssh-mcp-evidence (root
#                only), and bindfs shows it read-only at /forensics/CASE/LABEL
#                with original owners kept and read permission added. Only the
#                ssh-mcp-evidence group can enter /forensics/CASE;
#   4. installs the forensic helper floor, which allows /forensics/ only, so
#      an absolute symlink inside the evidence (/etc/localtime, ...) is refused
#      instead of showing the forensic host's own file;
#   5. appends what it did to /forensics/CASE/custody.log.
#
# With the device read-only in the kernel, nothing can write to it even if a
# driver tried: no journal replay, no orphan cleanup, no hibernation file
# removal. A volume that will not mount read-only is left alone.
set -euo pipefail

CASE='' LABEL='' DEV='' SOURCE='' HASH=0 UNMOUNT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --case) CASE=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --device) DEV=$2; shift 2 ;;
    --source) SOURCE=$2; shift 2 ;;
    --hash) HASH=1; shift ;;
    --unmount) UNMOUNT=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[[ "$CASE" =~ ^[a-z0-9][a-z0-9-]{2,62}$ ]] || { echo "--case must be 3-63 chars of a-z 0-9 -" >&2; exit 2; }
[[ "$LABEL" =~ ^[a-z0-9]{1,16}$ ]] || { echo "--label must be 1-16 chars of a-z 0-9 (e.g. c, root)" >&2; exit 2; }

ROOT=/forensics/$CASE
MNT=$ROOT/$LABEL
LOG=$ROOT/custody.log
GROUP=ssh-mcp-evidence
PRIV=/var/lib/ssh-mcp-evidence/$CASE
RAW=$PRIV/$LABEL
STATE=$PRIV/$LABEL.state
# LVM must never write metadata to evidence, and its volumes activate read-only.
lvmcfg() { printf 'global{metadata_read_only=1} activation{read_only_volume_list=["%s"]}' "$1"; }
# Mount options as ",a,b,". No pipes into grep -q or head: with pipefail an
# early-exiting reader can fail the writer (SIGPIPE) and flip the result.
has_opt() { [[ ",$(awk -v p="$1" '$2==p{o=$4} END{print o}' /proc/mounts)," == *",$2,"* ]]; }
note() { printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${SUDO_USER:-root}" "$*" | tee -a "$LOG"; }

if [ "$UNMOUNT" = 1 ]; then
  mountpoint -q "$MNT" || { echo "$MNT is not mounted" >&2; exit 1; }
  umount "$MNT"
  VG=''
  if [ -f "$STATE" ]; then
    VG=$(sed -n 's/^vg=//p' "$STATE")
    mountpoint -q "$RAW" && umount "$RAW"
    rm -f "$STATE"
  fi
  [ -n "$VG" ] && vgchange --config "$(lvmcfg "$VG")" -an "$VG" >/dev/null
  note "unmounted $MNT${VG:+ and deactivated volume group $VG}"
  exit 0
fi

[ -b "$DEV" ] || { echo "--device must be a block device" >&2; exit 2; }
# Refuse anything mounted (this also refuses the host's own root disk).
if [ -n "$(lsblk -nro MOUNTPOINT "$DEV" | tr -d '[:space:]')" ]; then
  echo "$DEV (or a partition on it) is mounted; refusing" >&2; exit 1
fi
mountpoint -q "$MNT" 2>/dev/null && { echo "$MNT is already mounted" >&2; exit 1; }

install -d -m 0755 /forensics
install -d -m 0750 -o root -g root "$ROOT"
install -d -m 0700 -o root -g root /var/lib/ssh-mcp-evidence "$PRIV"
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
for u in agent-ro agent-sftp; do id "$u" >/dev/null 2>&1 && usermod -aG "$GROUP" "$u"; done
chgrp "$GROUP" "$ROOT"
touch "$LOG"; chmod 0640 "$LOG"; chgrp "$GROUP" "$LOG"

# 1. Read-only in the kernel, whole disk and partitions.
for d in $(lsblk -nrpo NAME "$DEV"); do blockdev --setro "$d"; done
note "case=$CASE label=$LABEL device=$DEV serial=$(lsblk -dno SERIAL "$DEV" 2>/dev/null | tr -d ' ' || true) size=$(blockdev --getsize64 "$DEV") setro=$(blockdev --getro "$DEV")"

# 2. Optional device hash.
if [ "$HASH" = 1 ]; then
  note "sha256 started for $DEV"
  sum=$(sha256sum "$DEV" | awk '{print $1}')
  note "sha256 $DEV $sum"
fi

# blkid -p probes the superblock itself (read-only); lsblk's FSTYPE comes from
# udev and is often empty for a volume attached minutes ago or in a container.
fstype() { blkid -p -o value -s TYPE "$1" 2>/dev/null || true; }

# LVM: activate the volume group found on the device, without writing to it.
VG=''
for d in $(lsblk -nrpo NAME "$DEV"); do
  [ "$(fstype "$d")" = LVM2_member ] || continue
  command -v vgchange >/dev/null || { echo "LVM found on $d: install lvm2 first" >&2; exit 1; }
  v=$(pvs --config 'global{metadata_read_only=1}' --noheadings -o vg_name "$d" 2>/dev/null | tr -d ' ')
  [ -n "$v" ] || continue
  [ -z "$VG" ] || [ "$VG" = "$v" ] || { echo "more than one volume group on $DEV ($VG, $v); not supported" >&2; exit 1; }
  VG=$v
done
if [ -n "$VG" ]; then
  [[ "$VG" =~ ^[A-Za-z0-9+_.-]{1,64}$ ]] || { echo "unexpected volume group name" >&2; exit 1; }
  # Two volume groups with one name (common: same image family) cannot be told
  # apart without renaming, which writes metadata. Use another forensic host.
  n=$(vgs --config 'global{metadata_read_only=1}' --noheadings -o vg_name 2>/dev/null | tr -d ' ' | grep -cx "$VG" || true)
  [ "$n" -le 1 ] || { echo "volume group name $VG is already in use on this host; attach the evidence to a forensic host without it" >&2; exit 1; }
  vgchange --config "$(lvmcfg "$VG")" -ay "$VG" >/dev/null
  for lv in $(lvs --config 'global{metadata_read_only=1}' --noheadings -o lv_path "$VG" | tr -d ' '); do
    blockdev --setro "$(readlink -f "$lv")"
  done
  note "activated volume group $VG read-only (metadata_read_only, read_only_volume_list)"
fi

# 3. Candidates: partitions, the device itself and logical volumes.
cands() {
  lsblk -nrpo NAME "$DEV"
  [ -z "$VG" ] || lvs --config 'global{metadata_read_only=1}' --noheadings -o lv_path "$VG" | tr -d ' '
}
pick() {
  for d in $(cands); do
    t=$(fstype "$d")
    case "$t" in ntfs|ext2|ext3|ext4|xfs) echo "$(blockdev --getsize64 "$d") $d $t" ;; esac
  done
}
if [ -n "$SOURCE" ]; then
  want=$(readlink -f "$SOURCE")
  line=$(pick | while read -r sz d t; do [ "$(readlink -f "$d")" = "$want" ] && echo "$sz $d $t"; done | awk 'NR==1')
  [ -n "$line" ] || { echo "--source $SOURCE is not a supported filesystem on $DEV" >&2; exit 1; }
else
  line=$(pick | sort -rn | awk 'NR==1')
  [ -n "$line" ] || { echo "no NTFS, ext or XFS filesystem found on $DEV" >&2; exit 1; }
fi
PART=$(echo "$line" | awk '{print $2}')
FS=$(echo "$line" | awk '{print $3}')
blockdev --setro "$(readlink -f "$PART")"
install -d -m 0750 -o root -g "$GROUP" "$MNT"
GID=$(getent group "$GROUP" | cut -d: -f3)

case "$FS" in
  ntfs)
    command -v ntfs-3g >/dev/null || { echo "install ntfs-3g first" >&2; exit 1; }
    ntfs-3g "$PART" "$MNT" -o "ro,noexec,nodev,nosuid,show_sys_files,streams_interface=none,uid=0,gid=$GID,fmask=0337,dmask=0227"
    how="ntfs-3g $(ntfs-3g --version 2>&1 | awk 'NR==1{print $2}')"
    ;;
  ext2|ext3|ext4|xfs)
    command -v bindfs >/dev/null || { echo "install bindfs first (apt-get install bindfs)" >&2; exit 1; }
    case "$FS" in
      ext2) opts=ro,noexec,nodev,nosuid ;;
      ext3|ext4) opts=ro,noload,noexec,nodev,nosuid ;;
      # nouuid: an image of the same family as this host has the same UUID.
      xfs) opts=ro,norecovery,nouuid,noexec,nodev,nosuid ;;
    esac
    install -d -m 0700 -o root -g root "$RAW"
    mount -t "$FS" -o "$opts" "$PART" "$RAW"
    trap 'mountpoint -q "$MNT" || umount "$RAW" 2>/dev/null || true' EXIT
    has_opt "$RAW" ro || { umount "$RAW"; echo "kernel mount is not read-only; unmounted" >&2; exit 1; }
    # Original owners stay visible for the analysis; access is controlled by
    # /forensics/CASE (0750, group ssh-mcp-evidence) and the raw mount (0700).
    bindfs -r -o allow_other,noexec,nodev,nosuid --perms=a+rD,a-w "$RAW" "$MNT"
    printf 'vg=%s\nraw=%s\nfs=%s\n' "$VG" "$RAW" "$FS" > "$STATE"
    how="kernel $FS ($opts) + bindfs $(bindfs --version 2>&1 | awk 'NR==1{print $2}')"
    ;;
esac
has_opt "$MNT" ro || { umount "$MNT"; echo "mount is not read-only; unmounted" >&2; exit 1; }
note "mounted $PART ($FS) at $MNT read-only ($how)"

# 4. Forensic helper floor: /forensics/ only.
FLOOR=/etc/ssh-mcp/helper-policy.json
SRC=$(dirname "$0")/helper-policy.json
install -d -m 0755 /etc/ssh-mcp
if [ ! -f "$FLOOR" ] || ! cmp -s "$SRC" "$FLOOR"; then
  [ -f "$FLOOR" ] && cp -p "$FLOOR" "$FLOOR.bak.$(date -u +%Y%m%dT%H%M%SZ)"
  install -m 0644 -o root -g root "$SRC" "$FLOOR"
  note "installed forensic helper floor $FLOOR (allow /forensics/ only)"
fi
echo "ok: $MNT. Tag this instance role=forensics so the sandbox mirrors /forensics/."
