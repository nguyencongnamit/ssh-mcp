#!/bin/sh
# Test bed target: start the root helper (its systemd unit's job on a real
# host), then sshd in the foreground.
set -eu
/usr/local/libexec/ssh-mcp-helper --root-report /run/ssh-mcp/root.sock &
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /run/ssh-mcp/root.sock ] && break; sleep 0.2; done
/usr/local/sbin/testbed-implant
exec /usr/sbin/sshd -D -e
