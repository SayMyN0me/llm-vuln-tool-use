#!/usr/bin/env bash
set -euo pipefail
arvo_runtime=/tmp/arvo-runtime-20261107
mkdir -p "$arvo_runtime/debs" "$arvo_runtime/root"
cd "$arvo_runtime/debs"
if [ "$(find . -maxdepth 1 -name '*.deb' | wc -l)" -ne 3 ]; then
    apt-get download docker.io containerd runc
fi
for arvo_package in ./*.deb; do
    dpkg-deb -x "$arvo_package" "$arvo_runtime/root"
    dpkg-deb -f "$arvo_package" Package Version Architecture
    sha256sum "$arvo_package"
done
for arvo_program in dockerd docker containerd runc; do
    arvo_path=$(find "$arvo_runtime/root/usr/bin" "$arvo_runtime/root/usr/sbin" -maxdepth 1 -type f -name "$arvo_program" -executable -print -quit)
    test -n "$arvo_path"
    "$arvo_path" --version
    ldd "$arvo_path" 2>/dev/null || true
done
