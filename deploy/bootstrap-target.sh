#!/usr/bin/env bash
# One-time, idempotent setup of an ssh-mcp target. Run as root (for example
# through SSM Run Command by an admin). It does not open any port.
#
#   CA_PUBKEY="ssh-ed25519 AAAA... ssh-mcp user CA" HELPER_URL=... HELPER_SHA256=... ./bootstrap-target.sh
#
# DOCKER_PROXY=1 also installs the read-only Docker proxy (docker_ps,
# docker_logs). It needs the two unit files next to this script.
#
# ROOT_REPORT=1 installs the root helper for the runtime evidence tools
# (net_connections, proc_detail, persistence, incident_snapshot). It needs
# ssh-mcp-root-report.{socket,service} next to this script. Evidence tools
# still need incident mode in the server's policy.
#
# MEMORY_CAPTURE=1 (with ROOT_REPORT=1) also installs AVML for
# memory_capture: AVML_SRC or AVML_URL, and AVML_SHA256. Off by default.
#
# EVIDENCE_PATHS="opt srv var_www var_spool_cron home_ssh" (any subset)
# widens this host's path floor (/etc/ssh-mcp/helper-policy.json) for the
# sandbox mirror's evidence paths; the server must name them too
# (sandbox.evidence_paths). home_ssh allows only ~/.ssh/authorized_keys.
# The built-in deny list (private keys, .env, credentials) still applies,
# and agent-sftp reads with its own rights only. EVIDENCE_PATHS= (empty)
# removes a floor this script wrote. Off by default.
#
# SSHD=0 skips every sshd change, for hosts reached only through the
# check-in agent (install-agent.sh): no inbound port at all. The helper,
# its path floor, the CA key and the root helper are set up the same way.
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
id agent-ro   >/dev/null 2>&1 || useradd --system --shell /bin/sh --no-create-home --home-dir / agent-ro
id agent-sftp >/dev/null 2>&1 || useradd --system --shell /bin/sh --no-create-home --home-dir / agent-sftp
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

echo "==> CA"
# The helper (both routes) and the root helper verify each call's
# certificate against this key.
install -d -m 0755 /etc/ssh
printf '%s\n' "$CA_PUBKEY" > /etc/ssh/ssh-mcp-ca.pub
chmod 0644 /etc/ssh/ssh-mcp-ca.pub

if [ "${SSHD:-1}" = 1 ]; then
echo "==> sshd"
# Older sshd has no -V and exits non-zero, but prints its version in the
# usage text; "|| true" keeps pipefail from aborting silently.
ver=$( (sshd -V 2>&1 || true) | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p' | head -1)
read -r maj min <<<"${ver:-0 0}"
if [ "$maj" -lt 8 ] || { [ "$maj" -eq 8 ] && [ "$min" -lt 2 ]; }; then
  echo "OpenSSH $maj.$min is too old (need 8.2+ for Include and ExposeAuthInfo)" >&2; exit 1
fi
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
else
  echo "==> sshd: skipped (SSHD=0: this host is reached only through its check-in agent)"
fi

if [ "${DOCKER_PROXY:-0}" = 1 ]; then
  echo "==> docker proxy"
  getent group docker >/dev/null || { echo "DOCKER_PROXY=1 but there is no docker group" >&2; exit 1; }
  id ssh-mcp-docker >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --no-create-home --home-dir / ssh-mcp-docker
  usermod -aG docker ssh-mcp-docker
  here=$(cd "$(dirname "$0")" && pwd)
  install -m 0644 "$here/ssh-mcp-docker-proxy.socket" "$here/ssh-mcp-docker-proxy.service" /etc/systemd/system/
  if [ "${SKIP_RELOAD:-0}" != 1 ]; then
    systemctl daemon-reload
    systemctl enable --now ssh-mcp-docker-proxy.socket
  fi
fi

if [ "${EVIDENCE_PATHS+set}" = set ]; then
  echo "==> evidence paths: ${EVIDENCE_PATHS:-none}"
  floor=/etc/ssh-mcp/helper-policy.json
  marker=/etc/ssh-mcp/.helper-policy-by-bootstrap
  if [ -e "$floor" ] && [ ! -e "$marker" ]; then
    echo "$floor exists and was not written by this script; merge the evidence paths into it by hand" >&2
    exit 1
  fi
  allow='"/var/log/", "/etc/"'
  for p in $EVIDENCE_PATHS; do
    case "$p" in
      opt) allow="$allow, \"/opt/\"" ;;
      srv) allow="$allow, \"/srv/\"" ;;
      var_www) allow="$allow, \"/var/www/\"" ;;
      var_spool_cron) allow="$allow, \"/var/spool/cron/\"" ;;
      home_ssh) allow="$allow, \"/home/*/.ssh/authorized_keys\", \"/home/*/.ssh/authorized_keys2\"" ;;
      *) echo "EVIDENCE_PATHS: unknown \"$p\" (opt srv var_www var_spool_cron home_ssh)" >&2; exit 1 ;;
    esac
  done
  install -d -m 0755 /etc/ssh-mcp
  if [ -n "$EVIDENCE_PATHS" ]; then
    # Same deny list as the built-in floor; the helper adds it again anyway.
    tmp=$(mktemp /etc/ssh-mcp/.helper-policy.XXXXXX)
    printf '{"allow": [%s], "deny": []}\n' "$allow" > "$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$floor"
    : > "$marker"
  else
    rm -f "$floor" "$marker"
  fi
fi

if [ "${MEMORY_CAPTURE:-0}" = 1 ] && [ "${ROOT_REPORT:-0}" != 1 ]; then
  echo "MEMORY_CAPTURE=1 needs ROOT_REPORT=1" >&2
  exit 1
fi
if [ "${ROOT_REPORT:-0}" = 1 ]; then
  echo "==> root helper"
  here=$(cd "$(dirname "$0")" && pwd)
  install -m 0644 "$here/ssh-mcp-root-report.socket" "$here/ssh-mcp-root-report.service" /etc/systemd/system/
  if [ "${MEMORY_CAPTURE:-0}" = 1 ]; then
    : "${AVML_SHA256:?MEMORY_CAPTURE=1 needs AVML_SHA256}"
    tmp=$(mktemp)
    if [ -n "${AVML_SRC:-}" ]; then cp "$AVML_SRC" "$tmp"; else curl -fsSL --proto '=https' "${AVML_URL:?set AVML_SRC or AVML_URL}" -o "$tmp"; fi
    echo "$AVML_SHA256  $tmp" | sha256sum -c - >/dev/null || { echo "AVML checksum mismatch" >&2; rm -f "$tmp"; exit 1; }
    install -o root -g root -m 0755 "$tmp" /usr/local/libexec/ssh-mcp-avml; rm -f "$tmp"
    install -d -m 0755 /etc/systemd/system/ssh-mcp-root-report.service.d
    install -m 0644 "$here/ssh-mcp-root-report-memory.conf" /etc/systemd/system/ssh-mcp-root-report.service.d/memory.conf
  fi
  if [ "${SKIP_RELOAD:-0}" != 1 ]; then
    systemctl daemon-reload
    systemctl enable --now ssh-mcp-root-report.socket
  fi
fi

if [ "${SSHD:-1}" = 1 ]; then
  echo "==> done. Now tag the instance ssh-mcp=enabled and add its host key to the server's known_hosts:"
  echo "    $(hostname)  -> $(awk '{print $1" "$2}' /etc/ssh/ssh_host_ed25519_key.pub)"
else
  echo "==> done. Now install the check-in agent (install-agent.sh) with a join token for this host."
fi
