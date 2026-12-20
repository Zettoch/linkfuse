#!/usr/bin/env bash
# Packs a built linkfuse-server into the archive that people download. It builds nothing and
# changes nothing but the output folder.
#
#   bash scripts/package-server.sh <program> <x86_64|aarch64> <third-party file> <out folder>
#
# <third-party file> is the licence texts of the crates (see about.toml). The archive is
# linkfuse-server-<version>-linux-<arch>.tar.gz, with one folder of that name inside. Its path is
# the last line of the output. Needs GNU tar, readelf and objdump (binutils).
#
# The files belong to root inside the archive, so unpacking it with sudo leaves no file that
# belongs to some other user. Their time is that of the last commit (or SOURCE_DATE_EPOCH), so
# packing the same files twice gives the same archive.

set -euo pipefail

# The oldest system the program must run on: Ubuntu 22.04 (glibc 2.35).
readonly MAX_GLIBC="2.35"

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 4 ] || fail "usage: bash package-server.sh <program> <x86_64|aarch64> <third-party file> <out folder>"
PROGRAM="$1"
ARCH="$2"
THIRD_PARTY="$3"
OUT="$4"
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

case "${ARCH}" in
    x86_64) MACHINE="Advanced Micro Devices X86-64" ;;
    aarch64) MACHINE="AArch64" ;;
    *) fail "unknown processor ${ARCH}: use x86_64 or aarch64." ;;
esac
for tool in tar gzip readelf objdump; do
    command -v "${tool}" >/dev/null || fail "${tool} is missing."
done

readonly FILES=(
    "${PROGRAM}:linkfuse-server:0755"
    "${REPO}/scripts/server-install.sh:server-install.sh:0755"
    "${REPO}/scripts/linkfuse-server.service:linkfuse-server.service:0644"
    "${REPO}/LICENSE-MIT:LICENSE-MIT:0644"
    "${REPO}/LICENSE-APACHE:LICENSE-APACHE:0644"
    "${THIRD_PARTY}:THIRD-PARTY-LICENSES.txt:0644"
)
for entry in "${FILES[@]}"; do
    file="${entry%:*:*}"
    if [ -L "${file}" ] || [ ! -f "${file}" ] || [ ! -s "${file}" ]; then
        fail "${file} is missing, empty or a link."
    fi
done

header="$(readelf -h -- "${PROGRAM}" 2>/dev/null)" || fail "${PROGRAM} is not a Linux program."
machine="$(printf '%s\n' "${header}" | sed -n 's/^ *Machine: *//p')"
[ "${machine}" = "${MACHINE}" ] || fail "${PROGRAM} is for ${machine:-an unknown processor}, not for ${ARCH}."

# The newest glibc version that a symbol of the program asks for. A libc.so.6 that is older
# refuses to start it.
symbols="$(objdump -T -- "${PROGRAM}")" || fail "could not read the symbols of ${PROGRAM}."
glibc="$(printf '%s\n' "${symbols}" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -uV | tail -n 1 || true)"
[ -n "${glibc}" ] || fail "${PROGRAM} names no glibc version: is it the right build?"
if [ "$(printf '%s\n%s\n' "${glibc}" "${MAX_GLIBC}" | sort -V | tail -n 1)" != "${MAX_GLIBC}" ]; then
    fail "${PROGRAM} needs glibc ${glibc}, newer than ${MAX_GLIBC} (Ubuntu 22.04). Build it on Ubuntu 22.04."
fi

VERSION="$(sed -n 's/^version = "\([0-9A-Za-z.+-]*\)"\r\{0,1\}$/\1/p' "${REPO}/Cargo.toml" | head -n 1)"
[ -n "${VERSION}" ] || fail "found no version in ${REPO}/Cargo.toml."
TIME="${SOURCE_DATE_EPOCH:-$(git -C "${REPO}" log -1 --format=%ct)}"
[[ "${TIME}" =~ ^[0-9]+$ ]] || fail "could not read the time of the last commit."

NAME="linkfuse-server-${VERSION}-linux-${ARCH}"
TEMP="$(mktemp -d)"
trap 'rm -rf -- "${TEMP}"' EXIT
mkdir -- "${TEMP}/${NAME}"
for entry in "${FILES[@]}"; do
    rest="${entry#"${entry%:*:*}":}"
    install -m "${rest#*:}" -- "${entry%:*:*}" "${TEMP}/${NAME}/${rest%:*}"
done
chmod 0755 -- "${TEMP}/${NAME}"

mkdir -p -- "${OUT}"
OUT="$(cd -- "${OUT}" && pwd)"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${TIME}" -C "${TEMP}" -cf - "${NAME}" |
    gzip -n -9 >"${TEMP}/archive.tar.gz"
mv -f -- "${TEMP}/archive.tar.gz" "${OUT}/${NAME}.tar.gz"
printf '%s\n' "${OUT}/${NAME}.tar.gz"
