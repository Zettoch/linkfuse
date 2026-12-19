#!/usr/bin/env bash
# Tests the ping range and socket buffer blocks of scripts/server-install.sh against a fake
# sysctl. See README.md in this folder.
#
#   bash tests/docker/server-smoke/buffers.sh
#
# net.core.rmem_max and wmem_max belong to the whole machine, and a container can't change them.
# So the blocks are cut out of the install script and run in a temp folder that stands for "/":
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
readonly COMMENT="# Written by the LinkFuse install script. Put your own values in another file."

die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

TEMP="$(mktemp -d "${TMPDIR:-/tmp}/linkfuse-buffers.XXXXXX")" || die "could not make a temp folder."
trap 'rm -rf -- "${TEMP}"' EXIT
ROOT="${TEMP}/root"

# The blocks and the constants they use, with every absolute path moved under ROOT. The group
# linkfuse is 990 here.
block="$(sed -n '/^buffer_lines=""$/,/^# Loaded by the service/p' "${SCRIPT}")"
# shellcheck disable=SC2016 # sed looks for this text in the script
ping_block="$(sed -n '/^ping_low=""$/,/^fi$/p; /^if \[ "${ping_low}" -gt /,/^fi$/p' "${SCRIPT}")"
names="$(grep -E '^readonly (BUFFER_SYSCTL_FILE|PING_SYSCTL_FILE|SOCKET_BUFFER|BUFFER_COMMENT)=' "${SCRIPT}")"
case "${block}" in
    *'sysctl -q -w '*'# Loaded by the service'*) ;;
    *) die "could not find the socket buffer block in ${SCRIPT}." ;;
esac
case "${ping_block}" in
    *'sysctl -n net.ipv4.ping_group_range'*'sysctl -q -p '*'without the group'*) ;;
    *) die "could not find the ping range block in ${SCRIPT}." ;;
esac
{
    # shellcheck disable=SC2016 # these lines are for the script that runs the block
    printf '%s\n' 'set -euo pipefail' \
        'say() { printf "%s\n" "$*"; }' \
        'fail() { printf "Error: %s\n" "$*" >&2; exit 1; }' \
        'SERVICE_USER=linkfuse SERVICE_GID=990' \
        'sysctl() {' \
        '    local key' \
        '    case "$*" in' \
        '        "-n net.ipv4.ping_group_range") cat -- "${ROOT}/proc/sys/net/ipv4/ping_group_range" ;;' \
        '        "-q -"[wp]" "*) [ -z "${REFUSED:-}" ] || { echo "sysctl: permission denied" >&2; return 1; } ;;&' \
        '        "-q -p "*/10-linkfuse-ping.conf)' \
        '            sed "s/.* = //" "$3" >"${ROOT}/proc/sys/net/ipv4/ping_group_range" ;;' \
        '        "-n net.core."?mem_max) cat -- "${ROOT}/proc/sys/${2//.//}" ;;' \
        '        "-q -w net.core."?mem_max=*)' \
        '            key="${3%%=*}"' \
        '            printf "%s\n" "${3#*=}" >"${ROOT}/proc/sys/${key//.//}"' \
        '            printf "%s\n" "$3" >>"${WRITES}" ;;' \
        '        *) echo "unexpected: sysctl $*" >&2; return 99 ;;' \
        '    esac' \
        '}'
    printf '%s\n' "${names}" "${ping_block}" "${block}" |
        sed -E "s#(^|[ \"])/(proc|etc|run|usr|lib)/#\\1${ROOT}/\\2/#g"
} >"${TEMP}/block.sh"
readonly FILE="${ROOT}/etc/sysctl.d/10-linkfuse-buffers.conf"
readonly CORE="${ROOT}/proc/sys/net/core"
readonly PING_FILE="${ROOT}/etc/sysctl.d/10-linkfuse-ping.conf"
readonly PING_RANGE="${ROOT}/proc/sys/net/ipv4/ping_group_range"

# machine <rmem_max> <wmem_max>: a fresh machine with these limits, where every group may ping.
machine() {
    rm -rf -- "${ROOT}"
    mkdir -p -- "${CORE}" "${PING_RANGE%/*}" "${ROOT}/etc/sysctl.d"
    printf '0\t2147483647\n' >"${PING_RANGE}"
    limits "$1" "$2"
}
limits() {
    printf '%s\n' "$1" >"${CORE}/rmem_max"
    printf '%s\n' "$2" >"${CORE}/wmem_max"
}
# admin <line> [name]: an administrator's own file, by default one read after LinkFuse's.
admin() { printf '%s\n' "$1" >"${ROOT}/etc/sysctl.d/${2:-99-admin.conf}"; }

# run_block: runs the blocks, as one run of the install script does. With REFUSED=yes the fake
# sysctl refuses every write.
code=0
REFUSED=""
run_block() {
    : >"${TEMP}/writes"
    [ -L "${FILE}" ] || [ ! -e "${FILE}" ] || touch -d 2000-01-01 -- "${FILE}"
    code=0
    ROOT="${ROOT}" WRITES="${TEMP}/writes" REFUSED="${REFUSED}" bash "${TEMP}/block.sh" >"${TEMP}/out" 2>&1 || code=$?
}

failed=0
# check <what> <limits after> <keys set> <the file's lines> <keys with a note>: all after the last
# run. The lists are separated by commas; an empty one is none. The file must also start with the
# script's comment, unless HAND=yes (a file changed by hand). The note about such a file is "file".
HAND=""
check() {
    local got want file="$4"
    [ -z "${file}" ] || [ -n "${HAND}" ] || file="${COMMENT},${file}"
    got="exit ${code}; limits $(cat "${CORE}/rmem_max")/$(cat "${CORE}/wmem_max")"
    got+="; set: $(cut -d= -f1 "${TEMP}/writes" | paste -sd, -)"
    got+="; file: $({ cat "${FILE}" 2>/dev/null || true; } | paste -sd, -)"
    got+="; notes: $(sed -nE -e 's/^Note: ([a-z0-9._]+) (is|can.t) .*/\1/p' \
        -e 's#^Note: .*/10-linkfuse-buffers[.]conf was changed by hand.*#file#p' "${TEMP}/out" | paste -sd, -)"
    want="exit 0; limits $2; set: $3; file: ${file}; notes: $5"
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
check "a key an administrator's newer file sets leaves the script's file" "${LOW}/${MIB4}" \
    net.core.wmem_max "${WMEM}" net.core.rmem_max

# The administrator's file comes before the script's in the order: at the next start the
# script's would win.
machine "${LOW}" "${LOW}"
run_block
limits "${MIB8}" "${MIB8}"
admin "net.core.rmem_max = ${MIB8}" 10-admin.conf
run_block
check "a high limit in an administrator's file leaves the script's file too" "${MIB8}/${MIB8}" \
    "" "${WMEM}" ""
admin "$(printf 'net.core.rmem_max = %s\nnet.core.wmem_max = %s' "${MIB8}" "${MIB8}")" 10-admin.conf
run_block
check "no key left: the script's file goes" "${MIB8}/${MIB8}" "" "" ""
if [ -e "${FILE}" ]; then
    echo "FAIL the empty file is still there"
    failed=1
fi

# The script's own file, changed by hand: it stays as it is.
machine "${LOW}" "${LOW}"
run_block
HAND=yes
limits "${MIB8}" "${MIB8}"
raised="net.core.rmem_max = ${MIB8},net.core.wmem_max = ${MIB8}"
printf '%s\n' "${raised/,/$'\n'}" >"${FILE}"
run_block
check "values raised by hand in the script's file stay" "${MIB8}/${MIB8}" "" "${raised}" file
unchanged "a file changed by hand is not written"
limits "${LOW}" "${LOW}"
printf '%s\n' "net.core.rmem_max = ${MIB8}" >"${FILE}"
run_block
check "a limit missing in a file changed by hand is raised, but not written" "${LOW}/${MIB4}" \
    net.core.wmem_max "net.core.rmem_max = ${MIB8}" net.core.rmem_max,file
limits "${MIB4}" "${MIB4}"
printf '%s\n' "${COMMENT}" "${RMEM}" "${WMEM}" "vm.swappiness = 10" >"${FILE}"
admin "$(printf '%s\n%s' "${RMEM}" "${WMEM}")"
run_block
check "a line of another setting in the script's file stays" "${MIB4}/${MIB4}" "" \
    "${COMMENT},${RMEM},${WMEM},vm.swappiness = 10" file
HAND=""

# A file of an earlier version, without the comment, is the script's own.
machine "${MIB4}" "${MIB4}"
printf '%s\n' "${RMEM}" "${WMEM}" >"${FILE}"
run_block
check "a file without the comment gets it" "${MIB4}/${MIB4}" "" "${RMEM},${WMEM}" ""

# An administrator can switch the file off with a link to /dev/null.
machine "${MIB8}" "${MIB8}"
ln -s /dev/null "${FILE}" 2>/dev/null || true
if [ -L "${FILE}" ]; then
    run_block
    check "a link in place of the script's file stays" "${MIB8}/${MIB8}" "" "" file
    [ -L "${FILE}" ] || { echo "FAIL the link is gone"; failed=1; }
else
    echo "SKIP a link in place of the script's file: no links here"
fi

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

# A refused write (a locked-down kernel, a container with a writable-looking /proc) stops
# nothing: each gets a note, and the script goes on.
machine "${LOW}" "${LOW}"
printf '1\t0\n' >"${PING_RANGE}"
REFUSED=yes
run_block
check "refused writes get a note, and the script goes on" "${LOW}/${LOW}" "" "${RMEM},${WMEM}" \
    net.ipv4.ping_group_range,net.core.rmem_max,net.core.wmem_max
REFUSED=""
run_block
check "the next run sets them" "${MIB4}/${MIB4}" net.core.rmem_max,net.core.wmem_max \
    "${RMEM},${WMEM}" ""
if [ "$(cat "${PING_RANGE}")" = "990 990" ] \
    && [ "$(cat "${PING_FILE}")" = "net.ipv4.ping_group_range = 990 990" ]; then
    echo "PASS the ping range is set to the one group"
else
    echo "FAIL the ping range is $(cat "${PING_RANGE}")"
    failed=1
fi
exit "${failed}"
