#!/bin/bash
# Install the ssh-mcp check-in agent on macOS (launchd). Run as root, for
# example through your MDM. It opens no port.
#
#   AGENT_SRC=./ssh-mcp-agent AGENT_SHA256=... SSH_CA_FILE=./ssh-mcp-ca.pub \
#   SERVER_URL=https://ssh-mcp.example.internal:8445 SERVER_CA_FILE=./agent-ca.pem \
#   HOST_ID=mac-0123456789 JOIN_TOKEN=smja_... ./install-agent.sh
#
# The agent runs as its own hidden user (_sshmcpagent: no shell, no home, no
# password, not an admin) from a launchd daemon, and runs the macOS tools
# (host_overview, ps, listening_ports, read_file, tail_file, list_dir) with
# fixed system commands. Its configuration and floor are root-owned; it can
# read what that user can read: logs, /etc, the launchd job definitions.
# Files in user homes are behind TCC (Full Disk Access) and are not granted.
#
#   PROXY=http://proxy.internal:3128   HTTPS proxy for the agent
#   RELEASE_KEY_FILE=./release.pub     self-update from releases signed by this
#                                      key (a root launchd job, hourly)
#   SKIP_START=1                       install without loading the daemon
set -euo pipefail

: "${AGENT_SHA256:?set AGENT_SHA256 to the expected agent checksum}"
: "${AGENT_SRC:?set AGENT_SRC to the agent binary (darwin/arm64 or amd64)}"
: "${SERVER_URL:?set SERVER_URL (https://host:port of the agent listener)}"
: "${SERVER_CA_FILE:?set SERVER_CA_FILE to the agent CA certificate (PEM)}"
: "${SSH_CA_FILE:?set SSH_CA_FILE to the ssh-mcp CA public key (tasks carry certificates it signs)}"
: "${HOST_ID:?set HOST_ID to the inventory ID of this host}"
: "${JOIN_TOKEN:=}"
USER_NAME=_sshmcpagent
LABEL=org.ssh-mcp.agent
AGENT=/usr/local/libexec/ssh-mcp-agent
ETC=/etc/ssh-mcp
CONF=$ETC/agent.json
STATE=/var/db/ssh-mcp-agent
LOG=/var/log/ssh-mcp-agent.log

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo "this installer is for macOS" >&2; exit 1; }
case "$SERVER_URL" in https://*) ;; *) echo "SERVER_URL must be https://host:port" >&2; exit 1;; esac

echo "==> binary"
sum=$(shasum -a 256 "$AGENT_SRC" | awk '{print $1}')
[ "$sum" = "$(echo "$AGENT_SHA256" | tr 'A-F' 'a-f')" ] || { echo "agent checksum mismatch ($sum)" >&2; exit 1; }
install -d -o root -g wheel -m 0755 /usr/local/libexec
install -o root -g wheel -m 0755 "$AGENT_SRC" "$AGENT"

echo "==> user $USER_NAME (hidden, no shell, no home, no password)"
if ! dscl . -read "/Users/$USER_NAME" >/dev/null 2>&1; then
  # A free ID below 500 (system range) used by neither a user nor a group.
  id=300
  while dscl . -search /Users UniqueID "$id" | grep -q . || dscl . -search /Groups PrimaryGroupID "$id" | grep -q .; do
    id=$((id + 1)); [ "$id" -lt 500 ] || { echo "no free system ID" >&2; exit 1; }
  done
  dscl . -create "/Groups/$USER_NAME"
  dscl . -create "/Groups/$USER_NAME" PrimaryGroupID "$id"
  dscl . -create "/Groups/$USER_NAME" Password '*'
  dscl . -create "/Users/$USER_NAME"
  dscl . -create "/Users/$USER_NAME" UniqueID "$id"
  dscl . -create "/Users/$USER_NAME" PrimaryGroupID "$id"
  dscl . -create "/Users/$USER_NAME" UserShell /usr/bin/false
  dscl . -create "/Users/$USER_NAME" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$USER_NAME" RealName "ssh-mcp agent"
  dscl . -create "/Users/$USER_NAME" Password '*'
  dscl . -create "/Users/$USER_NAME" IsHidden 1
fi
if dseditgroup -o checkmember -m "$USER_NAME" admin >/dev/null 2>&1; then
  echo "$USER_NAME is an admin: refusing" >&2; exit 1
fi

echo "==> configuration (root-owned: the agent cannot change its own floor)"
install -d -o root -g wheel -m 0755 "$ETC"
install -o root -g wheel -m 0644 "$SERVER_CA_FILE" "$ETC/agent-ca.pem"
install -o root -g wheel -m 0644 "$SSH_CA_FILE" "$ETC/ssh-mcp-ca.pub"
release=""
rm -f "$ETC/agent-release.pub"
if [ -n "${RELEASE_KEY_FILE:-}" ]; then
  install -o root -g wheel -m 0644 "$RELEASE_KEY_FILE" "$ETC/agent-release.pub"
  release="\"release_key\": \"$ETC/agent-release.pub\","
fi
proxy=""
[ -z "${PROXY:-}" ] || proxy="\"proxy\": \"$PROXY\","
umask 022
cat > "$CONF.tmp" <<JSON
{
  "server": "$SERVER_URL",
  "server_ca": "$ETC/agent-ca.pem",
  "ssh_ca": "$ETC/ssh-mcp-ca.pub",
  "host": "$HOST_ID",
  "state_dir": "$STATE",
  $proxy $release
  "identity": "${IDENTITY:-auto}",
  "journal": {"enabled": false},
  "incident_mode": false,
  "memory_capture": false
}
JSON
chown root:wheel "$CONF.tmp"; chmod 0644 "$CONF.tmp"; mv "$CONF.tmp" "$CONF"
"$AGENT" check -config "$CONF" >/dev/null

echo "==> state, log and join token"
install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$STATE"
touch "$LOG"; chown "$USER_NAME:$USER_NAME" "$LOG"; chmod 0640 "$LOG"
if [ -n "$JOIN_TOKEN" ]; then
  (umask 077; printf '%s\n' "$JOIN_TOKEN" > "$STATE/join-token")
  chown "$USER_NAME:$USER_NAME" "$STATE/join-token"
fi

echo "==> launchd daemon $LABEL"
plist=/Library/LaunchDaemons/$LABEL.plist
launchctl bootout "system/$LABEL" 2>/dev/null || true
cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$AGENT</string><string>run</string><string>-config</string><string>$CONF</string></array>
  <key>UserName</key><string>$USER_NAME</string>
  <key>GroupName</key><string>$USER_NAME</string>
  <key>RunAtLoad</key><true/>
  <!-- Restart on a failure only: stopped, disabled and revoked exit 0. -->
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
  <!-- Standard, not Background: Background throttles the agent's own disk and
       network so much that a start (and the kill switch check) can stall. -->
  <key>ProcessType</key><string>Standard</string>
  <key>Nice</key><integer>5</integer>
  <key>Umask</key><integer>63</integer>
  <key>WorkingDirectory</key><string>/</string>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
  <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>256</integer></dict>
</dict>
</plist>
PLIST
chown root:wheel "$plist"; chmod 0644 "$plist"

uplist=/Library/LaunchDaemons/$LABEL-update.plist
launchctl bootout "system/$LABEL-update" 2>/dev/null || true
rm -f "$uplist"
if [ -n "${RELEASE_KEY_FILE:-}" ]; then
  cat > "$uplist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- Applies a signed release the agent parked; rolls back unless it checks in. Root. -->
  <key>Label</key><string>$LABEL-update</string>
  <key>ProgramArguments</key>
  <array><string>$AGENT</string><string>update</string><string>-config</string><string>$CONF</string></array>
  <key>StartInterval</key><integer>3600</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/var/log/ssh-mcp-agent-update.log</string>
  <key>StandardErrorPath</key><string>/var/log/ssh-mcp-agent-update.log</string>
</dict>
</plist>
PLIST
  chown root:wheel "$uplist"; chmod 0644 "$uplist"
fi

rm -f "$ETC/agent.disabled"
if [ "${SKIP_START:-0}" != 1 ]; then
  launchctl bootstrap system "$plist"
  [ ! -f "$uplist" ] || launchctl bootstrap system "$uplist"
  sleep 2
  launchctl print "system/$LABEL" | grep -E '^\s*(state|pid|last exit code) =' || true
fi
echo "Done. Kill switch: touch $ETC/agent.disabled && launchctl bootout system/$LABEL"
