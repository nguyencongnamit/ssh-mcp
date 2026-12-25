#!/usr/bin/env bash
# Reverse bootstrap-target.sh. Untag the instance first: that alone cuts
# access at the IAM layer.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
rm -f /etc/ssh/sshd_config.d/50-ssh-mcp.conf /etc/ssh/ssh-mcp-ca.pub
rm -rf /etc/ssh/ssh-mcp-principals
sshd -t && { systemctl reload sshd 2>/dev/null || systemctl reload ssh; }
pkill -u agent-ro 2>/dev/null || true
pkill -u agent-sftp 2>/dev/null || true
userdel agent-ro 2>/dev/null || true
userdel agent-sftp 2>/dev/null || true
if [ -e /etc/systemd/system/ssh-mcp-docker-proxy.socket ]; then
  systemctl disable --now ssh-mcp-docker-proxy.socket ssh-mcp-docker-proxy.service 2>/dev/null || true
  rm -f /etc/systemd/system/ssh-mcp-docker-proxy.socket /etc/systemd/system/ssh-mcp-docker-proxy.service
  systemctl daemon-reload
  userdel ssh-mcp-docker 2>/dev/null || true
fi
if [ -e /etc/systemd/system/ssh-mcp-root-report.socket ]; then
  systemctl disable --now ssh-mcp-root-report.socket ssh-mcp-root-report.service 2>/dev/null || true
  rm -f /etc/systemd/system/ssh-mcp-root-report.socket /etc/systemd/system/ssh-mcp-root-report.service
  rm -rf /etc/systemd/system/ssh-mcp-root-report.service.d
  systemctl daemon-reload
fi
rm -f /usr/local/libexec/ssh-mcp-avml /run/ssh-mcp/root.sock
rm -f /usr/local/libexec/ssh-mcp-helper
if [ -e /etc/ssh-mcp/.helper-policy-by-bootstrap ]; then
  rm -f /etc/ssh-mcp/helper-policy.json /etc/ssh-mcp/.helper-policy-by-bootstrap
fi
echo "removed"
