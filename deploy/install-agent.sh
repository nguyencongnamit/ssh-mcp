#!/usr/bin/env bash
# Install the ssh-mcp check-in agent on a Linux host (systemd). Run as root,
# for example through SSM Run Command or your configuration management. It
# opens no port. Run bootstrap-target.sh first (SSHD=0 for a host with no
# SSH route at all): the agent uses the same helper, CA key, path floor and,
# for the runtime evidence tools, root helper.
#
#   AGENT_SRC=./ssh-mcp-agent AGENT_SHA256=... \
#   SERVER_URL=https://ssh-mcp.example.internal:8445 SERVER_CA_FILE=./agent-ca.pem \
#   HOST_ID=i-0123456789abcdef0 JOIN_TOKEN=smja_... ./install-agent.sh
#
# Local policy (the host's floor; the server can ask for less, never more):
#   INCIDENT_MODE=1     allow incident_snapshot on this host     (default 0)
#   MEMORY_CAPTURE=1    allow memory_capture (needs INCIDENT_MODE=1) (default 0)
#   JOURNAL_HOURS=24    turn on the evidence journal ring buffer (default off)
#   JOURNAL_MAX_MB=64   its size cap
#   PROXY=http://proxy.internal:3128   HTTPS proxy for the agent
#   IDENTITY=auto|ec2|none             cloud identity at enrolment (default auto)
#   UPLOAD_CA_FILE=./ca.pem            extra CA for an S3-compatible evidence store
#   RELEASE_KEY_FILE=./release.pub     turn on self-update from releases signed by
#                                      this key (ssh-mcp agent-release keygen)
set -euo pipefail

: "${AGENT_SHA256:?set AGENT_SHA256 to the expected agent checksum}"
: "${AGENT_SRC:=}"
: "${AGENT_URL:=}"
: "${SERVER_URL:?set SERVER_URL (https://host:port of the agent listener)}"
: "${SERVER_CA_FILE:?set SERVER_CA_FILE to the agent CA certificate (PEM)}"
: "${HOST_ID:?set HOST_ID to the inventory ID of this host}"
: "${JOIN_TOKEN:=}"
AGENT=/usr/local/libexec/ssh-mcp-agent
CONF=/etc/ssh-mcp/agent.json
STATE=/var/lib/ssh-mcp-agent

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
id agent-ro >/dev/null 2>&1 || { echo "agent-ro does not exist: run bootstrap-target.sh first (SSHD=0 for an agent-only host)" >&2; exit 1; }
[ -s /etc/ssh/ssh-mcp-ca.pub ] || { echo "/etc/ssh/ssh-mcp-ca.pub missing: run bootstrap-target.sh first" >&2; exit 1; }
[ "${SKIP_START:-0}" = 1 ] || command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }
bool() { case "${1:-0}" in 1|true|yes) echo true;; *) echo false;; esac; }
INC=$(bool "${INCIDENT_MODE:-0}"); MEM=$(bool "${MEMORY_CAPTURE:-0}")
[ "$MEM" = false ] || [ "$INC" = true ] || { echo "MEMORY_CAPTURE=1 needs INCIDENT_MODE=1" >&2; exit 1; }

echo "==> binary"
tmp=$(mktemp)
if [ -n "$AGENT_SRC" ]; then cp "$AGENT_SRC" "$tmp"; else curl -fsSL "$AGENT_URL" -o "$tmp"; fi
echo "$AGENT_SHA256  $tmp" | sha256sum -c - >/dev/null || { echo "agent checksum mismatch" >&2; rm -f "$tmp"; exit 1; }
install -D -o root -g root -m 0755 "$tmp" "$AGENT"; rm -f "$tmp"

echo "==> configuration (root-owned: the agent cannot change its own floor)"
install -d -o root -g root -m 0755 /etc/ssh-mcp
install -o root -g root -m 0644 "$SERVER_CA_FILE" /etc/ssh-mcp/agent-ca.pem
upload_ca=""
if [ -n "${UPLOAD_CA_FILE:-}" ]; then
  install -o root -g root -m 0644 "$UPLOAD_CA_FILE" /etc/ssh-mcp/agent-upload-ca.pem
  upload_ca='"upload_ca": "/etc/ssh-mcp/agent-upload-ca.pem",'
fi
journal='"journal": {"enabled": false},'
if [ -n "${JOURNAL_HOURS:-}" ]; then
  journal=$(printf '"journal": {"enabled": true, "hours": %d, "max_mb": %d},' "$JOURNAL_HOURS" "${JOURNAL_MAX_MB:-64}")
fi
release=""
if [ -n "${RELEASE_KEY_FILE:-}" ]; then
  install -o root -g root -m 0644 "$RELEASE_KEY_FILE" /etc/ssh-mcp/agent-release.pub
  release='"release_key": "/etc/ssh-mcp/agent-release.pub",'
fi
proxy=""
[ -z "${PROXY:-}" ] || proxy=$(printf '"proxy": "%s",' "$PROXY")
umask 022
cat > "$CONF.tmp" <<JSON
{
  "server": "$SERVER_URL",
  "server_ca": "/etc/ssh-mcp/agent-ca.pem",
  "host": "$HOST_ID",
  "state_dir": "$STATE",
  $proxy $upload_ca $release $journal
  "identity": "${IDENTITY:-auto}",
  "incident_mode": $INC,
  "memory_capture": $MEM
}
JSON
chown root:root "$CONF.tmp"; chmod 0644 "$CONF.tmp"; mv "$CONF.tmp" "$CONF"
"$AGENT" check -config "$CONF" >/dev/null

echo "==> state and join token"
install -d -o agent-ro -g agent-ro -m 0700 "$STATE"
if [ -n "$JOIN_TOKEN" ]; then
  (umask 077; printf '%s\n' "$JOIN_TOKEN" > "$STATE/join-token")
  chown agent-ro:agent-ro "$STATE/join-token"
fi

echo "==> service"
install -o root -g root -m 0644 "$(dirname "$0")/ssh-mcp-agent.service" /etc/systemd/system/ssh-mcp-agent.service
if [ -n "${RELEASE_KEY_FILE:-}" ]; then
  install -o root -g root -m 0644 "$(dirname "$0")/ssh-mcp-agent-update.service" "$(dirname "$0")/ssh-mcp-agent-update.timer" /etc/systemd/system/
fi
rm -f /etc/ssh-mcp/agent.disabled
if [ "${SKIP_START:-0}" != 1 ]; then
  systemctl daemon-reload
  systemctl enable --now ssh-mcp-agent.service
  [ -z "${RELEASE_KEY_FILE:-}" ] || systemctl enable --now ssh-mcp-agent-update.timer
  sleep 3
  systemctl --no-pager --lines=5 status ssh-mcp-agent.service || true
fi
echo "Done. Kill switch: touch /etc/ssh-mcp/agent.disabled && systemctl stop ssh-mcp-agent"
