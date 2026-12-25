#!/bin/sh
# Test bed only: plant a fake intrusion for the runtime evidence e2e tests
# (testbed/e2e/evidence_test.go). Run as root by the target's entrypoint.
# Every piece is harmless: the preloaded library is the C library every
# program loads anyway, the crontab is never run (no cron daemon), and the
# "beacon" only holds an idle connection to the test bed's bastion.
set -eu

# Persistence: a user crontab, an authorized key and an ld.so.preload line.
if [ -d /etc/apt ]; then spool=/var/spool/cron/crontabs; else spool=/var/spool/cron; fi
mkdir -p "$spool"
printf '@reboot /tmp/.kworkerd -c "exec 3<>/dev/tcp/10.247.71.10/22"\n' > "$spool/svc-backup"
chown svc-backup "$spool/svc-backup"; chmod 0600 "$spool/svc-backup"

install -d -o svc-backup -m 0700 /home/svc-backup/.ssh
install -o svc-backup -m 0600 /usr/local/share/testbed/implant.pub /home/svc-backup/.ssh/authorized_keys

for lib in /lib/x86_64-linux-gnu/libc.so.6 /lib/aarch64-linux-gnu/libc.so.6 /lib64/libc.so.6 /usr/lib64/libc.so.6; do
  if [ -e "$lib" ]; then echo "$lib" > /etc/ld.so.preload; break; fi
done

# A running implant: a copy of bash under /var/tmp, deleted once started,
# holding an outbound connection to the bastion's port 4444 (reconnecting
# if it drops), with a token in its environment.
cp "$(command -v bash)" /var/tmp/.kworkerd
env -i PATH=/usr/bin:/bin BEACON_TOKEN=testbed-not-a-secret \
  /var/tmp/.kworkerd -c 'while :; do read -r -t 86400 <>/dev/tcp/10.247.71.10/4444; sleep 2; done' >/dev/null 2>&1 &
sleep 0.5
rm -f /var/tmp/.kworkerd
