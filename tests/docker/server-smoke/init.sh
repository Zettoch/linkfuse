#!/bin/sh
# PID 1 of the server smoke test's container (see Dockerfile.server). The container is
# privileged and shares the kernel with every other container and WSL distro, so it could
# change global kernel settings. Before systemd starts, every folder in /proc/sys except net is
# made read-only (a read-only bind mount over itself). The network settings belong to the
# container and stay writable: the install script turns on net.ipv4.ip_forward.
set -eu
for dir in /proc/sys/*; do
    case "${dir}" in
        /proc/sys/net) continue ;;
    esac
    mount --bind "${dir}" "${dir}"
    mount -o remount,bind,ro "${dir}"
done
exec /sbin/init "$@"
