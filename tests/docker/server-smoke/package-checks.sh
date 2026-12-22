#!/usr/bin/env bash
# Tests two checks of scripts/server-install.sh: which processor a program is for, and whether
# another user could change it. See README.md in this folder.
#
#   bash tests/docker/server-smoke/package-checks.sh
#
# The functions are cut out of the install script and run on files in a temp folder. getent is a
# function with made-up users. It needs no root and no Docker, but real Unix permissions (so not
# Git Bash).
#
# Exit code: 0 when every check passed, 1 when one failed, 2 when the test could not run.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT="${HERE}/../../../scripts/server-install.sh"

die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

TEMP="$(mktemp -d "${TMPDIR:-/tmp}/linkfuse-package.XXXXXX")" || die "could not make a temp folder."
trap 'rm -rf -- "${TEMP}"' EXIT
TEMP="$(cd -- "${TEMP}" && pwd -P)"

for name in elf_machine group_has_others writable_by_others; do
    body="$(sed -n "/^${name}() {\$/,/^}\$/p" "${SCRIPT}")"
    [ -n "${body}" ] || die "could not find ${name} in ${SCRIPT}."
    eval "${body}"
done

failed=0
# check <what> <expected> <got>
check() {
    if [ "$2" = "$3" ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: expected '$2', got '$3'"
        failed=1
    fi
}

# --- elf_machine ---------------------------------------------------------------------------

# elf <class> <byte order> <e_machine's low byte, octal>: the start of an ELF file.
elf() {
    # shellcheck disable=SC2059 # the escapes are the point
    printf "\\177ELF\\$1\\$2\\1\\0\\0\\0\\0\\0\\0\\0\\0\\0\\3\\0\\$3\\0\\1\\0\\0\\0" >"${TEMP}/program"
}
elf 2 1 076
check "an x86_64 program" x86_64 "$(elf_machine "${TEMP}/program")"
elf 2 1 267
check "an arm64 program" aarch64 "$(elf_machine "${TEMP}/program")"
elf 1 1 050
check "a 32-bit ARM program" unknown "$(elf_machine "${TEMP}/program")"
printf '#!/bin/sh\necho linkfuse-server 0.0.0\n' >"${TEMP}/program"
check "a shell script" unknown "$(elf_machine "${TEMP}/program")"
printf 'ELF' >"${TEMP}/program"
check "a file of 3 bytes" unknown "$(elf_machine "${TEMP}/program")"
: >"${TEMP}/program"
check "an empty file" unknown "$(elf_machine "${TEMP}/program")"

# --- writable_by_others --------------------------------------------------------------------

ME="$(id -un)"
GID="$(id -g)"
readonly ME GID
# The members of this user's group, and other users whose own group it is.
MEMBERS="" SHARED_WITH=""
# shellcheck disable=SC2329 # called by the functions under test
getent() {
    case "$*" in
        "group ${GID}") printf 'mine:x:%s:%s\n' "${GID}" "${MEMBERS}" ;;
        passwd)
            printf 'root:x:0:0:root:/root:/bin/sh\n%s:x:1:%s::/:/bin/sh\n' "${ME}" "${GID}"
            printf 'other:x:2:99999::/:/bin/sh\n'
            [ -z "${SHARED_WITH}" ] || printf '%s:x:3:%s::/:/bin/sh\n' "${SHARED_WITH}" "${GID}"
            ;;
        "group "*) return 2 ;;
        *) die "unexpected: getent $*" ;;
    esac
}

readonly DIR="${TEMP}/a/b" FILE="${TEMP}/a/b/linkfuse-server"
mkdir -p -- "${DIR}"
: >"${FILE}"
# modes <folder a> <folder b> <file>
modes() { chmod "$1" "${TEMP}/a" && chmod "$2" "${DIR}" && chmod "$3" "${FILE}"; }
# found: what the check says about the file: the path others can change, or "none".
found() { writable_by_others "${FILE}" || echo none; }

modes 0755 0755 0755
check "only the owner can write" none "$(found)"
modes 0755 0757 0755
check "a folder others can write" "${DIR}" "$(found)"
modes 0757 0755 0755
check "a folder further up that others can write" "${TEMP}/a" "$(found)"
modes 0755 1777 0755
check "a folder like /tmp" none "$(found)"
modes 0755 1777 0757
check "a file others can write, in a folder like /tmp" "${FILE}" "$(found)"
modes 0755 0755 0757
check "a file others can write" "${FILE}" "$(found)"
modes 0775 0775 0775
check "group-writable, the group has only the owner (as on Ubuntu)" none "$(found)"
MEMBERS="${ME},root"
check "the owner and root in the group are fine" none "$(found)"
MEMBERS="${ME},eve"
check "another member in the group" "${FILE}" "$(found)"
modes 0775 0755 0755
check "another member in the group of a folder further up" "${TEMP}/a" "$(found)"
MEMBERS="" SHARED_WITH="eve"
check "another user whose own group it is" "${TEMP}/a" "$(found)"
modes 0755 0755 0755
check "a shared group that can't write" none "$(found)"
exit "${failed}"
