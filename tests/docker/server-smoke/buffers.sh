#!/usr/bin/env bash
# Tests the socket buffer block of scripts/server-install.sh against a fake sysctl. See README.md
# in this folder.
#
#   bash tests/docker/server-smoke/buffers.sh
#
# net.core.rmem_max and wmem_max belong to the whole machine, and a container can't change them.
# So the block is cut out of the install script and runs in a temp folder that stands for "/":
# its /proc/sys, /etc, /run, /usr and /lib are folders there, and sysctl is a function that reads
# and writes them. Nothing outside the temp folder changes. It needs no root and no Docker. As
# root the read-only case is skipped (root may write every file).
#
# Exit code: 0 when every check passed, 1 when one failed, 2 when the test could not run.

set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT="${HERE}/../../../scripts/server-install.sh"
readonly MIB4=4194304 MIB8=8388608 LOW=212992
readonly RMEM="net.core.rmem_max = ${MIB4}" WMEM="net.core.wmem_max = ${MIB4}"

die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

TEMP="$(mktemp -d "${TMPDIR:-/tmp}/linkfuse-buffers.XXXXXX")" || die "could not make a temp folder."
trap 'rm -rf -- "${TEMP}"' EXIT
ROOT="${TEMP}/root"

# The block and the two constants it uses, with every absolute path moved under ROOT.
block="$(sed -n '/^buffer_lines=""$/,/^# Loaded by the service/p' "${SCRIPT}")"
names="$(grep -E '^readonly (BUFFER_SYSCTL_FILE|SOCKET_BUFFER)=' "${SCRIPT}")"
case "${block}" in
    *'sysctl -q -w '*'# Loaded by the service'*) ;;
    *) die "could not find the socket buffer block in ${SCRIPT}." ;;
esac
{
    # shellcheck disable=SC2016 # these lines are for the script that runs the block
    printf '%s\n' 'set -euo pipefail' \
        'say() { printf "%s\n" "$*"; }' \
        'sysctl() {' \
        '    local key' \
        '    case "$*" in' \
        '        "-n net.core."?mem_max) cat -- "${ROOT}/proc/sys/${2//.//}" ;;' \
        '        "-q -w net.core."?mem_max=*)' \
        '            key="${3%%=*}"' \
        '            printf "%s\n" "${3#*=}" >"${ROOT}/proc/sys/${key//.//}"' \
        '            printf "%s\n" "$3" >>"${WRITES}" ;;' \
        '        *) echo "unexpected: sysctl $*" >&2; return 99 ;;' \
        '    esac' \
        '}'
    printf '%s\n' "${names}" "${block}" |
        sed -E "s#(^|[ \"])/(proc|etc|run|usr|lib)/#\\1${ROOT}/\\2/#g"
} >"${TEMP}/block.sh"
readonly FILE="${ROOT}/etc/sysctl.d/10-linkfuse-buffers.conf"
readonly CORE="${ROOT}/proc/sys/net/core"

# machine <rmem_max> <wmem_max>: a fresh machine with these limits.
machine() {
    rm -rf -- "${ROOT}"
    mkdir -p -- "${CORE}" "${ROOT}/etc/sysctl.d"
    limits "$1" "$2"
}
limits() {
    printf '%s\n' "$1" >"${CORE}/rmem_max"
    printf '%s\n' "$2" >"${CORE}/wmem_max"
}
# An administrator's own file, read after LinkFuse's: it wins at the next start.
admin() { printf '%s\n' "$1" >"${ROOT}/etc/sysctl.d/99-admin.conf"; }

# run_block: runs the block, as one run of the install script does.
code=0
run_block() {
    : >"${TEMP}/writes"
    [ ! -e "${FILE}" ] || touch -d 2000-01-01 -- "${FILE}"
    code=0
    ROOT="${ROOT}" WRITES="${TEMP}/writes" bash "${TEMP}/block.sh" >"${TEMP}/out" 2>&1 || code=$?
}

failed=0
# check <what> <limits after> <keys set> <the file's lines> <keys with a note>: all after the last
# run. The lists are separated by commas; an empty one is none.
check() {
    local got want
    got="exit ${code}; limits $(cat "${CORE}/rmem_max")/$(cat "${CORE}/wmem_max")"
    got+="; set: $(cut -d= -f1 "${TEMP}/writes" | paste -sd, -)"
    got+="; file: $({ cat "${FILE}" 2>/dev/null || true; } | paste -sd, -)"
    got+="; notes: $(sed -n 's/^Note: \([a-z._]*\) is .*/\1/p' "${TEMP}/out" | paste -sd, -)"
    want="exit 0; limits $2; set: $3; file: $4; notes: $5"
    if [ "${got}" = "${want}" ]; then
        printf 'PASS %s: %s\n' "$1" "${got}"
    else
        printf 'FAIL %s: %s (want %s)\n' "$1" "${got}" "${want}"
        sed 's/^/    /' "${TEMP}/out"
        failed=1
    fi
}
# unchanged <what>: the last run did not write the file (`run_block` gave it an old time).
unchanged() {
    if [ "$(date -r "${FILE}" +%Y)" = 2000 ]; then
        printf 'PASS %s\n' "$1"
    else
        printf 'FAIL %s\n' "$1"
        failed=1
    fi
}

machine "${LOW}" "${LOW}"
run_block
check "the defaults: both limits are raised and kept" "${MIB4}/${MIB4}" \
    net.core.rmem_max,net.core.wmem_max "${RMEM},${WMEM}" ""
run_block
check "a second run changes nothing" "${MIB4}/${MIB4}" "" "${RMEM},${WMEM}" ""
unchanged "a second run does not write the file"

limits "${LOW}" "${MIB8}"
run_block
check "a limit lowered since is raised, alone" "${MIB4}/${MIB8}" net.core.rmem_max "${RMEM},${WMEM}" ""

limits "${LOW}" "${LOW}"
admin "net.core.rmem_max = ${LOW}"
run_block
check "an administrator's newer file wins over a line the script wrote" "${LOW}/${MIB4}" \
    net.core.wmem_max "${RMEM},${WMEM}" net.core.rmem_max
unchanged "the script's own file stays as it is then"

machine "${LOW}" "${LOW}"
admin "net/core/rmem_max=${LOW}"
run_block
check "an administrator's file on a fresh machine is left alone" "${LOW}/${MIB4}" \
    net.core.wmem_max "${WMEM}" net.core.rmem_max

machine "${MIB8}" "${MIB4}"
run_block
check "limits that are high enough: no file" "${MIB8}/${MIB4}" "" "" ""

machine "${LOW}" "${LOW}"
chmod 0444 -- "${CORE}/rmem_max" "${CORE}/wmem_max"
if [ -w "${CORE}/rmem_max" ]; then
    echo "SKIP limits that can't be changed: this user may write every file"
else
    run_block
    check "limits that can't be changed are left, with a note" "${LOW}/${LOW}" "" "" \
        net.core.rmem_max,net.core.wmem_max
fi
exit "${failed}"
