#!/bin/bash
# Remove the ssh-mcp check-in agent from macOS: launchd jobs, binary,
# configuration, state, log and the _sshmcpagent user. Revoke the agent on
# the server too.
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
LABEL=org.ssh-mcp.agent
for l in "$LABEL" "$LABEL-update"; do
  launchctl bootout "system/$l" 2>/dev/null
  rm -f "/Library/LaunchDaemons/$l.plist"
done
rm -f /usr/local/libexec/ssh-mcp-agent /usr/local/libexec/ssh-mcp-agent.prev /usr/local/libexec/.ssh-mcp-agent-new-*
for f in agent.json agent-ca.pem ssh-mcp-ca.pub agent-release.pub helper-policy.json agent.disabled; do rm -f "/etc/ssh-mcp/$f"; done
rmdir /etc/ssh-mcp 2>/dev/null
rm -rf /var/db/ssh-mcp-agent
rm -f /var/log/ssh-mcp-agent.log /var/log/ssh-mcp-agent-update.log
if dscl . -read /Users/_sshmcpagent >/dev/null 2>&1; then dscl . -delete /Users/_sshmcpagent; fi
if dscl . -read /Groups/_sshmcpagent >/dev/null 2>&1; then dscl . -delete /Groups/_sshmcpagent; fi
echo "ssh-mcp-agent removed."
