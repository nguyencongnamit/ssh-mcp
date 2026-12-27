#!/bin/bash
# Installs the macOS agent with the real installer, checks the launchd job
# runs it as _sshmcpagent, runs every macOS tool as that user (agentprobe),
# checks the kill switch, then uninstalls and checks everything is gone.
# CI runs it on GitHub's macOS runners; it changes the machine it runs on,
# so run it only on a throwaway host.
set -euo pipefail
WORK=${1:?work directory}
mkdir -p "$WORK"
fail=0
expect() { if eval "$2"; then echo "pass $1"; else echo "FAIL $1"; fail=1; fi; }

go build -trimpath -o "$WORK/ssh-mcp-agent" ./cmd/ssh-mcp-agent
go build -trimpath -o "$WORK/agentprobe" ./testbed/macos/agentprobe
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/ca.key" -out "$WORK/agent-ca.pem" \
  -days 1 -subj "/CN=throwaway agent CA" 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$WORK/ssh-ca" -C throwaway
openssl genpkey -algorithm ed25519 -out "$WORK/release.key" 2>/dev/null
openssl pkey -in "$WORK/release.key" -pubout -out "$WORK/release.pub"

echo "== install"
sudo AGENT_SRC="$WORK/ssh-mcp-agent" AGENT_SHA256="$(shasum -a 256 "$WORK/ssh-mcp-agent" | awk '{print $1}')" \
  SERVER_URL=https://127.0.0.1:9 SERVER_CA_FILE="$WORK/agent-ca.pem" SSH_CA_FILE="$WORK/ssh-ca.pub" \
  HOST_ID=mac-0c1c1c1c1c1c IDENTITY=none JOIN_TOKEN=smja_throwaway RELEASE_KEY_FILE="$WORK/release.pub" \
  ./deploy/macos/install-agent.sh
expect "user exists, hidden, no shell" '[ "$(dscl . -read /Users/_sshmcpagent UserShell | awk "{print \$2}")" = /usr/bin/false ]'
expect "user is not an admin" '! dseditgroup -o checkmember -m _sshmcpagent admin >/dev/null 2>&1'
expect "config root-owned" '[ "$(stat -f %Su:%Lp /etc/ssh-mcp/agent.json)" = root:644 ]'
expect "state dir agent-only" '[ "$(sudo stat -f %Su:%Lp /var/db/ssh-mcp-agent)" = _sshmcpagent:700 ]'
expect "join token readable only by the agent" '[ "$(sudo stat -f %Su:%Lp /var/db/ssh-mcp-agent/join-token)" = _sshmcpagent:600 ]'
expect "job runs as _sshmcpagent" 'sudo launchctl print system/org.ssh-mcp.agent | grep -q "username = _sshmcpagent"'
expect "update job registered (root)" 'sudo launchctl print system/org.ssh-mcp.agent-update >/dev/null'
sleep 5
echo "-- agent log"; sudo tail -5 /var/log/ssh-mcp-agent.log | sed 's/^/   /'
# No server answers at 127.0.0.1:9: the agent ran (as its user) and failed to enrol.
expect "agent ran and logged" 'sudo test -s /var/log/ssh-mcp-agent.log'
expect "agent cannot write its config dir" '! sudo -u _sshmcpagent touch /etc/ssh-mcp/x 2>/dev/null'
expect "agent cannot write its binary" '! sudo -u _sshmcpagent touch /usr/local/libexec/ssh-mcp-agent 2>/dev/null'

echo "== every macOS tool as _sshmcpagent"
cp "$WORK/agentprobe" /tmp/agentprobe; chmod 755 /tmp/agentprobe
if (cd / && sudo -u _sshmcpagent /tmp/agentprobe _sshmcpagent); then echo "pass every tool as _sshmcpagent"; else echo "FAIL every tool as _sshmcpagent"; fail=1; fi
rm -f /tmp/agentprobe

echo "== kill switch"
sudo launchctl print system/org.ssh-mcp.agent | grep -E '^\s*(state|last exit code|runs|pid) =' | sed 's/^/   before: /'
sudo touch /etc/ssh-mcp/agent.disabled
sudo -u _sshmcpagent test -e /etc/ssh-mcp/agent.disabled && echo "   the agent's user sees the kill switch file"
sudo launchctl kickstart -k system/org.ssh-mcp.agent || echo "   kickstart failed: $?"
# Wait for the kicked instance (and any spawn launchd had already scheduled) to exit.
for _ in $(seq 1 30); do
  st=$(sudo launchctl print system/org.ssh-mcp.agent)
  if echo "$st" | grep -q "state = not running"; then break; fi
  sleep 2
done
echo "$st" | grep -E '^\s*(state|last exit code|runs|pid) =' | sed 's/^/   after: /' || true
echo "-- agent log"; sudo tail -8 /var/log/ssh-mcp-agent.log | sed 's/^/   /' || true
pid=$(echo "$st" | awk '/^\tpid = /{print $3}')
if [ -n "$pid" ]; then
  echo "-- still running: pid $pid"; ps -o pid,user,stat,etime,command -p "$pid" | sed 's/^/   /' || true
  sudo sample "$pid" 1 -mayDie 2>/dev/null | head -40 | sed 's/^/   /' || true
fi
# Stays down: launchd does not bring it back.
sleep 35
st2=$(sudo launchctl print system/org.ssh-mcp.agent)
echo "$st2" | grep -E '^\s*(state|last exit code|runs) =' | sed 's/^/   35 s later: /' || true
expect "disabled agent exits 0" 'echo "$st" | grep -q "state = not running" && echo "$st" | grep -q "last exit code = 0"'
expect "and stays down" 'echo "$st2" | grep -q "state = not running"'

echo "== uninstall"
sudo ./deploy/macos/uninstall-agent.sh
expect "jobs removed" '! sudo launchctl print system/org.ssh-mcp.agent >/dev/null 2>&1 && ! sudo launchctl print system/org.ssh-mcp.agent-update >/dev/null 2>&1'
expect "plists removed" '[ ! -e /Library/LaunchDaemons/org.ssh-mcp.agent.plist ] && [ ! -e /Library/LaunchDaemons/org.ssh-mcp.agent-update.plist ]'
expect "user and group removed" '! dscl . -read /Users/_sshmcpagent >/dev/null 2>&1 && ! dscl . -read /Groups/_sshmcpagent >/dev/null 2>&1'
expect "files removed" '[ ! -e /usr/local/libexec/ssh-mcp-agent ] && [ ! -e /etc/ssh-mcp ] && [ ! -e /var/db/ssh-mcp-agent ]'
[ "$fail" = 0 ] || { echo "checks failed"; exit 1; }
echo "all checks passed"
