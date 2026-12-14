#!/usr/bin/env bash
# Fabricated fixtures for the collector tools (auth_summary, authorized_keys,
# reboot_required). Every name, address and key is invented; addresses are
# from the documentation ranges (RFC 5737). Runs at image build time, so the
# log timestamps are relative to the build.
set -euo pipefail

# Two accounts with authorized keys: alice's are world-readable (agent-ro can
# read them), bob's home is private (only the root report service can).
for u in alice bob; do
  id "$u" >/dev/null 2>&1 || useradd -m -s /bin/sh "$u"
  install -d -o "$u" -g "$u" -m 0700 "/home/$u/.ssh"
  ssh-keygen -q -t ed25519 -N '' -C "$u@example.test" -f "/tmp/$u-key"
  { printf 'from="203.0.113.0/24",no-pty '; cat "/tmp/$u-key.pub"; } > "/home/$u/.ssh/authorized_keys"
  rm -f "/tmp/$u-key" "/tmp/$u-key.pub"
  chown "$u:$u" "/home/$u/.ssh/authorized_keys"
done
chmod 0755 /home/alice /home/alice/.ssh && chmod 0644 /home/alice/.ssh/authorized_keys
chmod 0750 /home/bob && chmod 0600 /home/bob/.ssh/authorized_keys

# auth.log on Debian/Ubuntu, secure on the RHEL family; one current file in
# RFC 3339 format and one gzipped rotation in classic syslog format.
if [ -e /etc/debian_version ]; then log=/var/log/auth.log; else log=/var/log/secure; fi
iso() { date -u -d "$1" +%Y-%m-%dT%H:%M:%S.000000+00:00; }
classic() { date -d "$1" '+%b %e %H:%M:%S'; }
{
  echo "$(iso '-3 hours') target sshd[101]: Accepted publickey for alice from 203.0.113.10 port 50000 ssh2: ED25519 SHA256:fixture"
  echo "$(iso '-2 hours') target sshd[102]: Failed password for invalid user admin from 198.51.100.7 port 4444 ssh2"
  echo "$(iso '-2 hours') target sshd[103]: message repeated 5 times: [ Failed password for root from 198.51.100.7 port 4445 ssh2]"
  echo "$(iso '-90 minutes') target sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"
  echo "$(iso '-1 hour') target useradd[200]: new user: name=dave, UID=1990, GID=1990, home=/home/dave, shell=/bin/sh, from=/dev/pts/0"
} > "$log"
{
  echo "$(classic '-2 days') target sshd[90]: Accepted password for bob from 192.0.2.20 port 40000 ssh2"
  echo "$(classic '-2 days') target sshd[91]: Failed publickey for bob from 192.0.2.21 port 40001 ssh2"
} | gzip -c > "$log.1.gz"
touch -d '-2 days' "$log.1.gz"
chown root:adm "$log" "$log.1.gz" && chmod 0640 "$log" "$log.1.gz"

# A pending reboot, as update-notifier writes it on Ubuntu.
mkdir -p /run
printf '*** System restart required ***\n' > /run/reboot-required
printf 'linux-image-fixture\nlibc6\n' > /run/reboot-required.pkgs
