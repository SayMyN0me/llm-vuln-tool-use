#!/usr/bin/env bash
set -euo pipefail
export PATH=/tmp/arvo-runtime-20261107/root/usr/bin:/tmp/arvo-runtime-20261107/root/usr/sbin:$PATH
test "$(id -u)" = 0
mkdir -p /tmp/arvo-docker-data-20261107 /tmp/arvo-docker-exec-20261107
exec dockerd --host unix:///tmp/arvo-docker-20261107.sock \
  --data-root /tmp/arvo-docker-data-20261107 \
  --exec-root /tmp/arvo-docker-exec-20261107 \
  --pidfile /tmp/arvo-docker-20261107.pid \
  --bridge none --iptables=false --ip6tables=false --ip-forward=false \
  --ip-masq=false --userland-proxy=false --storage-driver overlay2
