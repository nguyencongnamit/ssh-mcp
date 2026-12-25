#!/usr/bin/env bash
# Remove the ssh-mcp check-in agent: service, binary, configuration, state
# (client key and certificate, nonce store, evidence journal). Revoke the
# agent on the server too (console Agents page or `ssh-mcp agent revoke`).
# The helper, agent-ro and the root helper stay: remove them with
# remove-target.sh.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
systemctl disable --now ssh-mcp-agent-update.timer 2>/dev/null || true
systemctl disable --now ssh-mcp-agent.service 2>/dev/null || true
rm -f /etc/systemd/system/ssh-mcp-agent.service
systemctl daemon-reload 2>/dev/null || true
rm -f /usr/local/libexec/ssh-mcp-agent /usr/local/libexec/ssh-mcp-agent.prev
rm -f /etc/ssh-mcp/agent.json /etc/ssh-mcp/agent-ca.pem /etc/ssh-mcp/agent-upload-ca.pem /etc/ssh-mcp/agent.disabled /etc/ssh-mcp/agent-release.pub
rm -rf /var/lib/ssh-mcp-agent
rm -f /etc/systemd/system/ssh-mcp-agent-update.service /etc/systemd/system/ssh-mcp-agent-update.timer
echo "ssh-mcp-agent removed."
