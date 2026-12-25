#!/bin/sh
# Test bed stand-in for AVML (installed by bootstrap as ssh-mcp-avml with
# MEMORY_CAPTURE=1). A container has no /proc/kcore to read, so this emits
# 8 MiB of fixed bytes with a LiME-like magic instead. It accepts only the
# argv the root helper uses.
set -eu
[ "$#" -eq 2 ] && [ "$1" = "--compress" ] && [ "$2" = "/dev/stdout" ] || { echo "fake-avml: unexpected arguments: $*" >&2; exit 1; }
printf 'EMiL\001\000\000\000testbed-fake-memory-image\n'
i=0
while [ "$i" -lt 2048 ]; do
  head -c 4096 /dev/zero | tr '\000' 'M'
  i=$((i + 1))
done
