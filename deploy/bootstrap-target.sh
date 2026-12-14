#!/usr/bin/env bash
# One-time, idempotent setup of an ssh-mcp target. Run as root (for example
# through SSM Run Command by an admin). It does not open any port.
#
#   CA_PUBKEY="ssh-ed25519 AAAA... ssh-mcp user CA" HELPER_URL=... HELPER_SHA256=... ./bootstrap-target.sh
#
# DOCKER_PROXY=1 also installs the read-only Docker proxy (docker_ps,
# docker_logs). It needs the two unit files next to this script.
#
# agent-ro, agent-sftp and ssh-mcp-docker get fixed uid == gid from
# SSH_MCP_ID_MIN-SSH_MCP_ID_MAX (default 61000-61183), skipping any id an
# account, group, process, subuid range or file under SSH_MCP_ID_SCAN_PATHS
# already uses. Accounts from an older bootstrap keep their ids and get a
# warning; MIGRATE_IDS=1 moves them (docs/deployment.md#uid-migration).
#
# Needs OpenSSH >= 8.2 (Include, ExposeAuthInfo). CI covers Amazon Linux 2023,
# Ubuntu 22.04/24.04/26.04 and Debian 12. Amazon Linux 2 (OpenSSH 7.4, EOL) is refused.
set -euo pipefail

: "${CA_PUBKEY:?set CA_PUBKEY to the ssh-mcp CA public key line}"
: "${HELPER_SRC:=}"          # local path to ssh-mcp-helper, or
: "${HELPER_URL:=}"          # URL to download it from
: "${HELPER_SHA256:?set HELPER_SHA256 to the expected helper checksum}"
HELPER=/usr/local/libexec/ssh-mcp-helper
DROPIN=/etc/ssh/sshd_config.d/50-ssh-mcp.conf

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

echo "==> users"
# Fixed UIDs/GIDs from a reserved range, never `useradd --system`'s next
# free system id: on a fresh Ubuntu that is 999, the default uid of redis,
# postgres and other processes inside containers. Container processes show
# up on the host under their numeric uid, so a shared uid would let agent-ro
# read what those containers write to bind mounts and their /proc entries.
# The default range sits above login.defs UID_MAX (60000, so normal useradd
# allocation is unaffected) and below systemd's DynamicUser range
# (61184-65519). Override it if your fleet uses these ids.
: "${SSH_MCP_ID_MIN:=61000}"
: "${SSH_MCP_ID_MAX:=61183}"
# Where container data usually lives; ids owning files here are skipped.
: "${SSH_MCP_ID_SCAN_PATHS:=/var/lib/docker/volumes /var/lib/containers/storage/volumes /srv /opt /data /mnt}"
case "$SSH_MCP_ID_MIN$SSH_MCP_ID_MAX" in *[!0-9]*) echo "SSH_MCP_ID_MIN/MAX must be numbers" >&2; exit 1;; esac
if [ "$SSH_MCP_ID_MIN" -lt 1000 ] || [ "$SSH_MCP_ID_MAX" -lt "$SSH_MCP_ID_MIN" ] || [ "$SSH_MCP_ID_MAX" -gt 4294967293 ]; then
  echo "bad id range $SSH_MCP_ID_MIN-$SSH_MCP_ID_MAX" >&2; exit 1
fi

# used_ids prints every uid/gid in the range that something already uses:
# accounts and groups, any process (real, effective, saved, fs ids), files
# under the scan paths, and /etc/subuid / subgid ranges (rootless and
# user-namespaced containers).
used_ids() {
  local lo=$SSH_MCP_ID_MIN hi=$SSH_MCP_ID_MAX p
  {
    getent passwd | cut -d: -f3 || true
    getent group | cut -d: -f3 || true
    cat /proc/[0-9]*/status 2>/dev/null | awk '/^(Uid|Gid):/ {print $2; print $3; print $4; print $5}' || true
    for p in $SSH_MCP_ID_SCAN_PATHS; do
      [ -d "$p" ] || continue
      find "$p" \( -uid +$((lo - 1)) -uid -$((hi + 1)) -printf '%U\n' \) , \
                \( -gid +$((lo - 1)) -gid -$((hi + 1)) -printf '%G\n' \) 2>/dev/null || true
    done
    for f in /etc/subuid /etc/subgid; do
      [ -r "$f" ] || continue
      awk -F: -v lo="$lo" -v hi="$hi" 'NF >= 3 {
        s = $2; e = $2 + $3 - 1
        if (s < lo) s = lo; if (e > hi) e = hi
        for (i = s; i <= e; i++) print i }' "$f" || true
    done
  } | awk -v lo="$lo" -v hi="$hi" '$1 ~ /^[0-9]+$/ && $1 >= lo && $1 <= hi' | sort -un
}

USED_IDS=""
alloc_id() {
  local id
  for id in $(seq "$SSH_MCP_ID_MIN" "$SSH_MCP_ID_MAX"); do
    case " $USED_IDS " in *" $id "*) continue;; esac
    getent passwd "$id" >/dev/null 2>&1 && continue   # also asks LDAP/SSSD
    getent group "$id" >/dev/null 2>&1 && continue
    USED_IDS="$USED_IDS $id"
    echo "$id"; return 0
  done
  echo "no free id in $SSH_MCP_ID_MIN-$SSH_MCP_ID_MAX; set SSH_MCP_ID_MIN/SSH_MCP_ID_MAX" >&2
  return 1
}

# foreign_pids prints processes running under uid $1 that are not part of
# an ssh-mcp session (sshd, the helper and its children, systemd --user).
foreign_pids() {
  local uid=$1 s pid
  for s in /proc/[0-9]*/status; do
    pid=${s#/proc/}; pid=${pid%/status}
    awk -v u="$uid" '/^Uid:/ { for (i = 2; i <= 5; i++) if ($i == u) f = 1 } END { exit !f }' "$s" 2>/dev/null || continue
    case "$(cat "/proc/$pid/comm" 2>/dev/null)" in
      ssh-mcp-helper|sshd|sshd-session|sshd-auth|sh|dash|bash|systemd|"(sd-pam)") ;;
      *) echo "$pid" ;;
    esac
  done
}

# ensure_account NAME SHELL: create NAME with a fresh id from the range
# (uid == gid), or check an existing account and migrate it on request.
ensure_account() {
  local name=$1 shell=$2 id cur
  if ! id "$name" >/dev/null 2>&1; then
    id=$(alloc_id) || exit 1
    USED_IDS="$USED_IDS $id"
    if getent group "$name" >/dev/null; then groupmod -g "$id" "$name"; else groupadd -g "$id" "$name"; fi
    # -r: no password aging or mail spool. useradd may warn that the uid
    # is outside SYS_UID_MAX; that is intended.
    useradd -r -u "$id" -g "$name" -M -d / -s "$shell" -c ssh-mcp "$name"
    echo "    $name: uid/gid $id"
    return
  fi
  cur=$(id -u "$name")
  if [ "$cur" -ge "$SSH_MCP_ID_MIN" ] && [ "$cur" -le "$SSH_MCP_ID_MAX" ] && [ -z "$(foreign_pids "$cur")" ]; then
    return
  fi
  if [ "${MIGRATE_IDS:-0}" != 1 ]; then
    echo "WARNING: $name has uid $cur, outside $SSH_MCP_ID_MIN-$SSH_MCP_ID_MAX or shared with other processes" >&2
    echo "         ($(foreign_pids "$cur" | wc -l) non-ssh-mcp processes run as uid $cur). Container processes" >&2
    echo "         with the same uid appear as $name. Re-run with MIGRATE_IDS=1; see docs/deployment.md#uid-migration." >&2
    return
  fi
  migrate_account "$name" "$cur"
}

# migrate_account NAME OLD_UID: move NAME to a fresh id from the range.
# usermod -u refuses while any process uses the old uid, and with a
# collision those are the containers' processes, which must keep running.
# So it runs in a private pid namespace where it sees no other process; the
# helper's own sessions are checked separately. usermod -u re-owns files
# only inside the home directory, and only when the home is owned by the
# user: ssh-mcp's accounts have home /, owned by root, so nothing on disk
# is touched (checked below). Files written by containers under the old
# uid stay theirs.
migrate_account() {
  local name=$1 old=$2 oldgid new
  oldgid=$(id -g "$name")
  if [ "$(stat -c %u /)" = "$old" ] || [ "$(getent passwd "$name" | cut -d: -f6)" != / ]; then
    echo "$name: unexpected home or / owned by uid $old; migrate by hand (docs/deployment.md#uid-migration)" >&2; exit 1
  fi
  if pgrep -u "$old" -x ssh-mcp-helper >/dev/null; then
    echo "$name: ssh-mcp sessions are running; retry when idle" >&2; exit 1
  fi
  new=$(alloc_id) || exit 1
  USED_IDS="$USED_IDS $new"
  echo "    migrating $name: uid $old -> $new, gid $oldgid -> $new"
  if [ "$(getent group "$name" | cut -d: -f3)" = "$oldgid" ]; then
    groupmod -g "$new" "$name"
  fi
  unshare --pid --fork --mount-proc usermod -u "$new" -g "$name" "$name"
  # Helper-owned paths: only the sockets under /run/ssh-mcp carry these
  # ids (group agent-ro); systemd recreates them on restart, and any left
  # over get the new ids here. Nothing else is chowned: other files with
  # the old ids belong to whoever shared them.
  if [ -d /run/ssh-mcp ]; then
    find /run/ssh-mcp -xdev -user "$old" -exec chown -h "$new" {} + 2>/dev/null || true
    find /run/ssh-mcp -xdev -group "$oldgid" -exec chgrp -h "$new" {} + 2>/dev/null || true
  fi
}

USED_IDS=" $(used_ids | tr '\n' ' ')"
if [ "${MIGRATE_IDS:-0}" = 1 ] && [ "${SKIP_RELOAD:-0}" != 1 ]; then
  # Stop what holds the old ids; started again below.
  systemctl stop ssh-mcp-docker-proxy.socket ssh-mcp-docker-proxy.service 2>/dev/null || true
fi
ensure_account agent-ro /bin/sh
ensure_account agent-sftp /bin/sh
# /bin/sh (not nologin) for both: sshd runs a ForceCommand through the login
# shell (only the built-in internal-sftp skips it), and nologin would print
# its banner instead of running the helper. ForceCommand below means no
# client command ever reaches that shell.
usermod -s /bin/sh agent-ro; usermod -s /bin/sh agent-sftp
# '*' = no usable password. Not 'passwd -l': sshd treats a '!' password as a
# locked account and refuses even certificate logins when PAM is off.
usermod -p '*' agent-ro; usermod -p '*' agent-sftp
for g in adm systemd-journal; do
  getent group "$g" >/dev/null && usermod -aG "$g" agent-ro && usermod -aG "$g" agent-sftp
done
# Neither account may have sudo rights.
if sudo -l -U agent-ro 2>/dev/null | grep -q "may run"; then echo "agent-ro has sudo rights; remove them" >&2; exit 1; fi

echo "==> helper"
tmp=$(mktemp)
if [ -n "$HELPER_SRC" ]; then cp "$HELPER_SRC" "$tmp"; else curl -fsSL "$HELPER_URL" -o "$tmp"; fi
echo "$HELPER_SHA256  $tmp" | sha256sum -c - >/dev/null || { echo "helper checksum mismatch" >&2; rm -f "$tmp"; exit 1; }
install -D -o root -g root -m 0755 "$tmp" "$HELPER"; rm -f "$tmp"

echo "==> sshd"
# Older sshd has no -V and exits non-zero, but prints its version in the
# usage text; "|| true" keeps pipefail from aborting silently.
ver=$( (sshd -V 2>&1 || true) | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p' | head -1)
read -r maj min <<<"${ver:-0 0}"
if [ "$maj" -lt 8 ] || { [ "$maj" -eq 8 ] && [ "$min" -lt 2 ]; }; then
  echo "OpenSSH $maj.$min is too old (need 8.2+ for Include and ExposeAuthInfo)" >&2; exit 1
fi
printf '%s\n' "$CA_PUBKEY" > /etc/ssh/ssh-mcp-ca.pub
chmod 0644 /etc/ssh/ssh-mcp-ca.pub
install -d -m 0755 /etc/ssh/ssh-mcp-principals
echo ssh-mcp-live > /etc/ssh/ssh-mcp-principals/agent-ro
echo ssh-mcp-sftp > /etc/ssh/ssh-mcp-principals/agent-sftp
chmod 0644 /etc/ssh/ssh-mcp-principals/*

backup=/etc/ssh/sshd_config.ssh-mcp-bak.$(date +%s)
cp -p /etc/ssh/sshd_config "$backup"
restore() { echo "sshd -t failed; restoring $backup" >&2; cp -p "$backup" /etc/ssh/sshd_config; rm -f "$DROPIN"; sshd -t; exit 1; }

if ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config; then
  sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
fi
install -d -m 0755 /etc/ssh/sshd_config.d
# Everything is scoped to the two agent users, so an existing
# TrustedUserCAKeys / AuthorizedPrincipalsFile for other users is untouched.
cat > "$DROPIN" <<'CONF'
# Managed by ssh-mcp bootstrap. Remove with remove-target.sh.
Match User agent-ro
    TrustedUserCAKeys /etc/ssh/ssh-mcp-ca.pub
    AuthorizedPrincipalsFile /etc/ssh/ssh-mcp-principals/%u
    AuthorizedKeysFile none
    ExposeAuthInfo yes
    ForceCommand /usr/local/libexec/ssh-mcp-helper
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PermitUserRC no

Match User agent-sftp
    TrustedUserCAKeys /etc/ssh/ssh-mcp-ca.pub
    AuthorizedPrincipalsFile /etc/ssh/ssh-mcp-principals/%u
    AuthorizedKeysFile none
    ExposeAuthInfo yes
    ForceCommand /usr/local/libexec/ssh-mcp-helper --sftp
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    AllowAgentForwarding no
    PermitTunnel no
    PermitUserRC no
CONF
chmod 0644 "$DROPIN"
sshd -t || restore
if [ "${SKIP_RELOAD:-0}" != 1 ]; then
  systemctl reload sshd 2>/dev/null || systemctl reload ssh
fi

if [ "${DOCKER_PROXY:-0}" = 1 ]; then
  echo "==> docker proxy"
  getent group docker >/dev/null || { echo "DOCKER_PROXY=1 but there is no docker group" >&2; exit 1; }
  ensure_account ssh-mcp-docker /usr/sbin/nologin
  usermod -aG docker ssh-mcp-docker
  here=$(cd "$(dirname "$0")" && pwd)
  install -m 0644 "$here/ssh-mcp-docker-proxy.socket" "$here/ssh-mcp-docker-proxy.service" /etc/systemd/system/
  if [ "${SKIP_RELOAD:-0}" != 1 ]; then
    systemctl daemon-reload
    systemctl enable --now ssh-mcp-docker-proxy.socket
  fi
fi

# MIGRATE_IDS=1 stopped the proxy before moving ids; start it again.
if [ "${MIGRATE_IDS:-0}" = 1 ] && [ "${SKIP_RELOAD:-0}" != 1 ] && [ -e /etc/systemd/system/ssh-mcp-docker-proxy.socket ]; then
  systemctl start ssh-mcp-docker-proxy.socket
fi

echo "==> done. Now tag the instance ssh-mcp=enabled and add its host key to the server's known_hosts:"
echo "    $(hostname)  -> $(awk '{print $1" "$2}' /etc/ssh/ssh_host_ed25519_key.pub)"
