#!/usr/bin/env bash
# Runs inside a throwaway copy of the target image (see TestUIDMigration):
# recreates agent-ro the way bootstraps before fixed ids did, with a
# "container process" sharing its uid, then checks that the bootstrap warns,
# and that MIGRATE_IDS=1 moves the account without touching that process
# or its files. Needs CAP_SYS_ADMIN (usermod runs in a private pid namespace).
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }

boot() {
  CA_PUBKEY="$(cat /etc/ssh/ssh-mcp-ca.pub)" HELPER_SRC=/usr/local/libexec/ssh-mcp-helper \
  HELPER_SHA256="$(sha256sum /usr/local/libexec/ssh-mcp-helper | cut -d' ' -f1)" \
  SKIP_RELOAD=1 env "$@" bash /deploy/bootstrap-target.sh
}

# An old-style agent-ro: next free system uid, as `useradd --system` gave it.
userdel agent-ro
getent group agent-ro >/dev/null && groupdel agent-ro
useradd --system --shell /bin/sh --no-create-home --home-dir / agent-ro
old=$(id -u agent-ro); oldgid=$(id -g agent-ro)
echo "legacy agent-ro uid $old gid $oldgid"
[ "$old" -lt 1000 ] || fail "expected a system uid, got $old"

# A container process and a bind-mounted file with the same numeric uid.
setpriv --reuid "$old" --regid "$oldgid" --clear-groups sleep 600 &
victim=$!
mkdir -p /srv/redis-data && touch /srv/redis-data/dump.rdb && chown "$old:$oldgid" /srv/redis-data/dump.rdb
sleep 0.5

out=$(boot 2>&1) || fail "bootstrap without MIGRATE_IDS failed: $out"
echo "$out" | grep -q "WARNING: agent-ro has uid $old" || fail "no warning: $out"
[ "$(id -u agent-ro)" = "$old" ] || fail "uid changed without MIGRATE_IDS"

out=$(boot MIGRATE_IDS=1 2>&1) || fail "migration failed: $out"
echo "$out"
new=$(id -u agent-ro)
[ "$new" -ge 61000 ] && [ "$new" -le 61183 ] || fail "agent-ro uid $new not in the reserved range"
[ "$(id -g agent-ro)" = "$new" ] || fail "gid $(id -g agent-ro) != uid $new"
kill -0 "$victim" || fail "the container process was killed"
[ "$(awk '/^Uid:/ {print $2}' "/proc/$victim/status")" = "$old" ] || fail "the container process changed uid"
[ "$(stat -c %u /srv/redis-data/dump.rdb)" = "$old" ] || fail "container files were chowned"
[ "$(stat -c %u /)" = 0 ] || fail "/ changed owner"
id -nG agent-ro | grep -qw adm || fail "lost supplementary groups"

# Idempotent: a second run keeps the new id and warns no more.
out=$(boot MIGRATE_IDS=1 2>&1) || fail "second run failed: $out"
[ "$(id -u agent-ro)" = "$new" ] || fail "second run moved agent-ro again"
if echo "$out" | grep -q WARNING; then fail "second run warned: $out"; fi
kill "$victim"
echo "uid migration ok: $old -> $new"
