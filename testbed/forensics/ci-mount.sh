#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034  # checks are eval'd strings; M is used inside them
# CI check for deploy/forensics/mount-evidence.sh on a throwaway runner:
# build a small NTFS image with fake Windows artefacts (public sample logs,
# no real data), mount it the way an IR host would, and prove it is
# read-only, group-restricted and parseable.
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
apt-get -qq update && apt-get -qq install -y ntfs-3g >/dev/null

WORK=$(mktemp -d)
IMG=$WORK/evidence.img
truncate -s 64M "$IMG"
LOOP=$(losetup --find --show "$IMG")
trap 'umount "$WORK/rw" 2>/dev/null || true; umount /forensics/ci-case/c 2>/dev/null || true; blockdev --setrw "$LOOP" || true; losetup -d "$LOOP" || true' EXIT
blockdev --setrw "$LOOP"   # a reused loop device can keep the flag from an earlier run
mkntfs -Q -F -L ci "$LOOP" >/dev/null

# Populate it (read-write, once) like a Windows system volume.
mkdir -p "$WORK/rw" && ntfs-3g "$LOOP" "$WORK/rw"
mkdir -p "$WORK/rw/Windows/System32/config" "$WORK/rw/Windows/System32/winevt/Logs" "$WORK/rw/inetpub/logs/LogFiles/W3SVC1" \
  "$WORK/rw/Users/Administrator/AppData/Local/Google/Chrome/User Data/Default"
# sudo drops Go from PATH: the workflow passes the module dirs in.
: "${EVTX_DIR:?set EVTX_DIR}" "${HIVE_DIR:?set HIVE_DIR}"
EVTX=$EVTX_DIR/testdata/Security.evtx
HIVE=$HIVE_DIR/testdata/NTUSER.DAT
cp "$EVTX" "$WORK/rw/Windows/System32/winevt/Logs/Security.evtx"
cp "$HIVE" "$WORK/rw/Users/Administrator/NTUSER.DAT"
echo "fake hive" > "$WORK/rw/Windows/System32/config/SAM"
echo "fake" > "$WORK/rw/Users/Administrator/AppData/Local/Google/Chrome/User Data/Default/Login Data"
echo "2026-12-09 10:33:29 10.0.0.1 GET /x - 80 - 203.0.113.9 - 200 0 0 1" > "$WORK/rw/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log"
umount "$WORK/rw"

id agent-ro >/dev/null 2>&1 || useradd --system --no-create-home --home-dir / --shell /bin/sh agent-ro
id agent-sftp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir / --shell /bin/sh agent-sftp

bash deploy/forensics/mount-evidence.sh --case ci-case --label c --device "$LOOP" --hash
M=/forensics/ci-case/c
fail=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

check "kernel read-only on the device"   '[ "$(blockdev --getro "$LOOP")" = 1 ]'
check "mounted read-only"                'findmnt -no OPTIONS "$M" | grep -qw ro'
check "root cannot write"                '! touch "$M/inetpub/x" 2>/dev/null'
check "root cannot delete"               '! rm -f "$M/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log" 2>/dev/null && [ -f "$M/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log" ]'
check "agent-ro can read evidence"       'sudo -u agent-ro head -c 4 "$M/Windows/System32/winevt/Logs/Security.evtx" | grep -q ElfF'
check "others cannot read evidence"      '! sudo -u nobody cat "$M/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log" >/dev/null 2>&1'
check "no exec on evidence"              'findmnt -no OPTIONS "$M" | grep -qw noexec'
check "streams hidden"                   '! ls "$M/inetpub" | grep -q ":"'
check "custody log has the hash"         'grep -q "sha256 $LOOP [0-9a-f]\{64\}" /forensics/ci-case/custody.log'
check "helper floor installed"           'grep -q "/forensics/" /etc/ssh-mcp/helper-policy.json'
check "parser reads the event log"       'sudo -u agent-ro ssh-mcp-forensic evtx -id 4624 -limit 3 "$M/Windows/System32/winevt/Logs/Security.evtx" | grep -q "\"id\":4624"'
check "parser reads the user hive"       'sudo -u agent-ro ssh-mcp-forensic preset user "$M/Users/Administrator/NTUSER.DAT" | grep -q "CurrentVersion\\\\\\\\Run"'
check "second mount refused"             '! bash deploy/forensics/mount-evidence.sh --case ci-case --label c --device "$LOOP" 2>/dev/null'
check "bad case name refused"            '! bash deploy/forensics/mount-evidence.sh --case "../etc" --label c --device "$LOOP" 2>/dev/null'
bash deploy/forensics/mount-evidence.sh --case ci-case --label c --unmount
check "unmounted"                        '! mountpoint -q "$M"'
exit $fail
