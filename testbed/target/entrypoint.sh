#!/bin/sh
# Test bed target: start the root helper (its systemd unit's job on a real
# host), plant the fake intrusion, start the check-in agent when AGENT_HOST
# is set, then sshd in the foreground (or, with NO_SSHD=1, only the agent).
set -eu
/usr/local/libexec/ssh-mcp-helper --root-report /run/ssh-mcp/root.sock &
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /run/ssh-mcp/root.sock ] && break; sleep 0.2; done
/usr/local/sbin/testbed-implant
if [ -n "${AGENT_HOST:-}" ]; then
  a=/usr/local/share/testbed/agent
  AGENT_SRC=$a/ssh-mcp-agent AGENT_SHA256="$(sha256sum $a/ssh-mcp-agent | cut -d' ' -f1)" \
    SERVER_URL=https://server:8445 SERVER_CA_FILE=$a/agent-ca.pem UPLOAD_CA_FILE=$a/s3-ca.pem \
    HOST_ID="$AGENT_HOST" IDENTITY=none INCIDENT_MODE="${AGENT_INCIDENT:-0}" MEMORY_CAPTURE="${AGENT_MEMORY:-0}" \
    JOURNAL_HOURS="${AGENT_JOURNAL_HOURS:-}" SKIP_START=1 bash $a/install-agent.sh >/dev/null
  # systemd's job on a real host: run as agent-ro with no capabilities and
  # no way to gain any; restart on failure, never after exit status 3
  # (stopped, disabled or revoked). Waits for its join token (up.sh).
  supervise() {
    while :; do
      st=0
      setpriv --reuid agent-ro --regid agent-ro --init-groups --no-new-privs --bounding-set=-all --inh-caps=-all \
        /usr/local/libexec/ssh-mcp-agent run -config /etc/ssh-mcp/agent.json >>/var/log/ssh-mcp-agent.log 2>&1 || st=$?
      [ "$st" = 3 ] && { echo "agent exited 3: not restarting" >>/var/log/ssh-mcp-agent.log; return 0; }
      sleep 2
    done
  }
  if [ "${NO_SSHD:-0}" = 1 ]; then
    supervise
    exec sleep infinity
  fi
  supervise &
fi
exec /usr/sbin/sshd -D -e
