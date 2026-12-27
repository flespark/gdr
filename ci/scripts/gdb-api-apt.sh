#!/usr/bin/env bash
# Install distro gdb-multiarch + python3 inside a minimal Debian/Ubuntu
# container and verify GDR's GDB Python API surface.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update -qq

if ! apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    gdb-multiarch python3; then
    # NOTE: CNB bind-mounts the host's /etc/localtime into job containers. On
    # Ubuntu 24.04, libpython3.12-stdlib depends on tzdata and tzdata.postinst
    # runs `mv /etc/localtime.dpkg-new /etc/localtime`, which fails with EBUSY
    # on a mountpoint regardless of rw/overlayfs permissions. Skip only that
    # postinst when /etc/localtime is confirmed to be a mountpoint.
    grep -q ' /etc/localtime ' /proc/mounts
    test -f /var/lib/dpkg/info/tzdata.postinst
    printf '#!/bin/sh\nexit 0\n' >/var/lib/dpkg/info/tzdata.postinst
    dpkg --configure -a
fi

exec python3 ci/test.py compat-gdb api --gdb gdb-multiarch "$@"
